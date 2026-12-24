from __future__ import annotations

import argparse
import asyncio
import signal
import sys
import webbrowser
from pathlib import Path

from gpt_guard.config import Config, DEFAULT_GPT_DOMAINS
from gpt_guard.lan import LanSyncService
from gpt_guard.probe import EgressProber
from gpt_guard.proxy import GuardProxyServer
from gpt_guard.state import GuardState
from gpt_guard.sync_client import ServerSyncClient
from gpt_guard.web import WebDashboardServer
from gpt_guard.winproxy import WindowsProxyManager


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="GPT Guard — NAS 局域网 GPT 出口管控面板、带锁代理转发与客户端同步"
    )
    p.add_argument("--role", choices=("server", "client"), default=None, help="运行角色: server (NAS服务端) 或 client (客户端)")
    p.add_argument("--data-dir", type=Path, default=Path(__file__).resolve().parent / "data")
    p.add_argument("--device-name", type=str, default=None, help="覆盖本机设备名称")
    p.add_argument("--upstream", type=str, default=None, help="覆盖上游代理，如 http://127.0.0.1:7897")
    p.add_argument("--server-url", type=str, default=None, help="客户端模式：NAS 服务端地址，如 https://192.0.2.10:18889")
    p.add_argument("--nas-host", type=str, default=None, help="服务端模式：对外公布的 NAS 局域网 IP（留空自动识别）")
    p.add_argument("--room", type=str, default=None, help="覆盖局域网联机房间口令")
    p.add_argument("--proxy-host", type=str, default=None, help="门卫代理监听地址（服务端默认 0.0.0.0）")
    p.add_argument("--proxy-port", type=int, default=None, help="门卫代理监听端口，默认 18888")
    p.add_argument("--ui-host", type=str, default=None, help="Web 面板监听地址（服务端默认 0.0.0.0）")
    p.add_argument("--ui-port", type=int, default=None, help="Web 面板监听端口，默认 18889")
    p.add_argument("--lan-port", type=int, default=None, help="局域网同步 UDP 端口，默认 18890")
    p.add_argument("--coordinator", action="store_true", help="仅作为协调节点运行（关闭代理转发和探测）")
    p.add_argument("--open-ui", action="store_true", help="启动后自动在浏览器打开控制面板")
    return p


async def run_app(args: argparse.Namespace) -> None:
    data_dir: Path = args.data_dir
    data_dir.mkdir(parents=True, exist_ok=True)
    config_path = data_dir / "config.json"
    state_path = data_dir / "state.json"
    backup_path = data_dir / "win_proxy_backup.json"

    if not config_path.is_file():
        raise RuntimeError("缺少配置，不启动代理。请先在管理机执行 prepare.py 或使用 NAS 下发的客户端。")
    cfg = Config.load(config_path)
    if args.role:
        cfg.role = args.role
        if args.role == "client" and not args.proxy_host:
            cfg.proxy_host = "127.0.0.1"
        if args.role == "client" and not args.ui_host:
            cfg.ui_host = "127.0.0.1"
        if args.role == "server" and not args.proxy_host:
            cfg.proxy_host = "0.0.0.0"
        if args.role == "server" and not args.ui_host:
            cfg.ui_host = "0.0.0.0"
    if args.device_name:
        cfg.device_name = args.device_name
    if args.upstream:
        cfg.upstream_proxy = args.upstream
    if args.server_url is not None:
        cfg.server_url = args.server_url.strip().rstrip("/")
    if args.nas_host is not None:
        cfg.nas_advertised_host = args.nas_host.strip()
    if args.room:
        cfg.room_key = args.room
    if args.proxy_host:
        cfg.proxy_host = args.proxy_host
    if args.proxy_port:
        cfg.proxy_port = args.proxy_port
    if args.ui_host:
        cfg.ui_host = args.ui_host
    if args.ui_port:
        cfg.ui_port = args.ui_port
    if args.lan_port:
        cfg.lan_port = args.lan_port
    if args.coordinator:
        cfg.coordinator_only = True
    if cfg.fixed_node:
        cfg.lan_enabled = False
        cfg.allow_when_unlocked = False
        cfg.client_forward_mode = "via_nas"
        if cfg.role == "server" and not cfg.upstream_proxy.startswith("http://"):
            raise ValueError("固定节点缺少独立 HTTP 代理")
    if cfg.guard_all or cfg.gpt_domains != DEFAULT_GPT_DOMAINS:
        raise RuntimeError("请使用 ChatGPT 专用分流配置")
    if not (cfg.lan_cidr and cfg.nas_certificate and cfg.fixed_node and cfg.pinned_ipv4):
        raise RuntimeError("缺少指定网络、证书或出口地址")
    if cfg.role == "server":
        if not cfg.admin_token or cfg.upstream_proxy != "http://127.0.0.1:19871":
            raise RuntimeError("管理员口令或独立上游未配置")
        cfg.ui_host = cfg.proxy_host = cfg.nas_advertised_host
    else:
        if (cfg.server_url != f"https://{cfg.nas_advertised_host}:18889"
                or cfg.upstream_proxy != f"http://{cfg.nas_advertised_host}:18888"):
            raise RuntimeError("NAS 地址或协议不符")
        cfg.ui_host = cfg.proxy_host = "127.0.0.1"
    cfg.save(config_path)

    state = GuardState(cfg, state_path)
    if cfg.fixed_node and cfg.role == "server" and cfg.pinned_ipv4 and not state.lock.golden_ip:
        state.set_lock(cfg.pinned_ipv4, cfg.pinned_country)
    prober = EgressProber(state)
    lan = LanSyncService(state)
    proxy = GuardProxyServer(state, prober)
    winproxy = WindowsProxyManager(backup_path)
    sync_client = ServerSyncClient(state, prober, config_path) if cfg.role == "client" else None
    web = WebDashboardServer(state, prober, lan, winproxy, config_path, sync_client=sync_client)

    guard_addr = f"{'127.0.0.1' if cfg.proxy_host == '0.0.0.0' else cfg.proxy_host}:{cfg.proxy_port}"

    await proxy.start()
    await web.start()

    ui_url = f"http://{'127.0.0.1' if cfg.ui_host == '0.0.0.0' else cfg.ui_host}:{cfg.ui_port}"
    if cfg.role == "server": ui_url = ui_url.replace("http://","https://")
    print("=" * 64)
    print(f"  GPT Guard 已启动 · 角色: {cfg.role.upper()} · 设备: {cfg.device_name}")
    print(f"  控制面板: {ui_url} (监听 {cfg.ui_host}:{cfg.ui_port})")
    if not cfg.coordinator_only:
        print(f"  门卫代理: http://{cfg.proxy_host}:{cfg.proxy_port}  -->  上游: {cfg.upstream_proxy}")
    else:
        print("  运行模式: 仅协调节点 (Coordinator Only)")
    if cfg.role == "client" and cfg.server_url:
        print(f"  连接服务端: {cfg.server_url}")
    print(f"  UDP 同步: {cfg.lan_enabled}")
    print("  按 Ctrl+C 停止服务")
    print("=" * 64)

    if args.open_ui:
        try:
            webbrowser.open(ui_url)
        except Exception:
            pass

    stop_event = asyncio.Event()

    def _handle_signal(*_a) -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle_signal)
        except Exception:
            pass

    tasks = [
        asyncio.create_task(prober.run_forever()),
        asyncio.create_task(lan.run_forever()),
    ]
    if sync_client is not None:
        tasks.append(asyncio.create_task(sync_client.run_forever()))

    try:
        await stop_event.wait()
    finally:
        print("\n[GPT Guard] 正在优雅退出...")
        prober.stop()
        lan.stop()
        if sync_client is not None:
            sync_client.stop()
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await proxy.stop()
        await web.stop()



def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = build_arg_parser()
    args = parser.parse_args()
    try:
        asyncio.run(run_app(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
