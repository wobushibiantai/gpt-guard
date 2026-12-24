from __future__ import annotations

import asyncio
from .trusted_lan import listen, client_context
import hmac
import json
import socket
from urllib.request import build_opener, ProxyHandler
import time
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import urlsplit

from .lan import LanSyncService
from .chat_window import open_chat
from .packager import (
    build_windows_client_zip,
    generate_connect_pac_bat,
    generate_disconnect_pac_bat,
    generate_pac_script,
)
from .probe import EgressProber
from .state import GuardState, PeerInfo
from .sync_client import ServerSyncClient
from .upstream import UpstreamError, parse_upstream_url
from .winproxy import WindowsProxyManager

UI_HTML_PATH = Path(__file__).with_name("ui.html")


def _detect_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


class WebDashboardServer:
    """Zero-dependency async HTTP API + NAS hub downloads + embedded dashboard UI."""

    def __init__(
        self,
        state: GuardState,
        prober: EgressProber,
        lan: LanSyncService,
        winproxy: WindowsProxyManager,
        config_path: Path,
        sync_client: Optional[ServerSyncClient] = None,
    ):
        self.state = state
        self.prober = prober
        self.lan = lan
        self.winproxy = winproxy
        self.config_path = config_path
        self.sync_client = sync_client
        self._server: Optional[asyncio.AbstractServer] = None

    async def start(self) -> None:
        cfg = self.state.config
        self._server = await listen(cfg, self._handle_client, cfg.ui_host,
                                    cfg.ui_port, self.state.state_path.parent)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def _guard_proxy_addr(self) -> str:
        host = self.state.config.proxy_host
        if host == "0.0.0.0":
            host = "127.0.0.1"
        return f"{host}:{self.state.config.proxy_port}"

    def _resolve_advertised_host(self, headers: Dict[str, str]) -> str:
        if self.state.config.nas_advertised_host.strip():
            return self.state.config.nas_advertised_host.strip()
        host_hdr = headers.get("host", "").strip()
        if host_hdr:
            if host_hdr.startswith("["):
                end = host_hdr.find("]")
                if end > 0:
                    return host_hdr[1:end]
            h = host_hdr.rsplit(":", 1)[0].strip()
            if h and h not in ("0.0.0.0", "127.0.0.1", "localhost"):
                return h
        return _detect_lan_ip()

    def _check_admin_auth(self, headers: Dict[str, str]) -> bool:
        expected = self.state.config.admin_token.strip()
        if not expected:
            return True
        provided = headers.get("x-admin-token", "").strip()
        return hmac.compare_digest(provided, expected)

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: str,
        content_type: str,
        body: bytes,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        hdrs = [
            f"HTTP/1.1 {status}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Cache-Control: no-store",
            "Connection: close",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                hdrs.append(f"{k}: {v}")
        resp = ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + body
        writer.write(resp)
        await writer.drain()

    async def _send_json(
        self, writer: asyncio.StreamWriter, payload: dict, status: str = "200 OK"
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        await self._send_response(writer, status, "application/json; charset=utf-8", body)

    def _build_status_payload(self, headers: Dict[str, str]) -> dict:
        snap = self.state.snapshot()
        cfg = self.state.config
        nas_host = self._resolve_advertised_host(headers)
        if cfg.fixed_node:
            snap["win_proxy"] = {"supported": False}
        else:
            snap["win_proxy"] = self.winproxy.status(self._guard_proxy_addr())
        snap["guard_proxy_addr"] = self._guard_proxy_addr()
        snap["lan_endpoints"] = {
            "nas_host": nas_host,
            "ui_url": f"http://{nas_host}:{cfg.ui_port}",
            "proxy_addr": f"{nas_host}:{cfg.proxy_port}",
            "proxy_url": f"http://{nas_host}:{cfg.proxy_port}",
            "pac_url": f"http://{nas_host}:{cfg.ui_port}/proxy.pac",
            "windows_zip_url": "/download/windows-client.zip",
            "connect_pac_bat_url": "/download/connect-nas-pac.bat",
            "disconnect_pac_bat_url": "/download/disconnect-nas-pac.bat",
        }
        if cfg.lan_cidr:
            snap["lan_endpoints"] = {"nas_host":cfg.nas_advertised_host,
                "ui_url":f"https://{cfg.nas_advertised_host}:18889",
                "windows_zip_url":"/download/windows-client.zip"}
        return snap

    def _validate_upstream(self, new_up: str) -> None:
        cfg = self.state.config
        scheme, host, port, _, _ = parse_upstream_url(new_up)
        if (
            scheme != "direct"
            and host in ("127.0.0.1", "localhost", cfg.proxy_host)
            and port == cfg.proxy_port
        ):
            raise UpstreamError("上游代理不能指向 GPT Guard 自身的监听端口（会导致死循环）")

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            req_line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not req_line:
                return
            parts = req_line.decode("latin-1", errors="replace").strip().split(" ")
            if len(parts) < 2:
                return
            method, raw_path = parts[0].upper(), parts[1]
            path = urlsplit(raw_path).path

            headers: Dict[str, str] = {}
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=10.0)
                if not line or line in (b"\r\n", b"\n"):
                    break
                decoded = line.decode("latin-1", errors="replace")
                if ":" in decoded:
                    k, v = decoded.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            content_length = 0
            if "content-length" in headers:
                try:
                    content_length = int(headers["content-length"])
                except ValueError:
                    content_length = 0

            body_bytes = b""
            if 0 < content_length <= 2 * 1024 * 1024:
                body_bytes = await asyncio.wait_for(
                    reader.readexactly(content_length), timeout=10.0
                )

            peername = writer.get_extra_info("peername")
            client_ip = peername[0] if isinstance(peername, tuple) and peername else "unknown"

            if self.state.config.role == "server" and client_ip in self.state.config.management_ips and path=="/api/client/heartbeat":
                await self._send_json(writer, {"error":"此地址仅用于管理"}, status="403 Forbidden")
                return

            # --- Public GET routes (LAN self-service dashboard & downloads) ---
            if method == "GET" and path in ("/", "/index.html"):
                html = UI_HTML_PATH.read_bytes()
                await self._send_response(writer, "200 OK", "text/html; charset=utf-8", html)
                return

            if method == "GET" and path == "/api/status":
                await self._send_json(writer, self._build_status_payload(headers))
                return

            if self.state.config.lan_cidr and (path == "/proxy.pac" or path.startswith("/download/")):
                if (self.state.config.role != "server" or path != "/download/windows-client.zip"
                        or not self._check_admin_auth(headers)):
                    await self._send_json(writer, {"error":"仅管理员可下载受管客户端"}, status="403 Forbidden")
                    return

            if method == "GET" and path == "/proxy.pac":
                nas_host = self._resolve_advertised_host(headers)
                pac = generate_pac_script(
                    nas_host, self.state.config.proxy_port, self.state.config.gpt_domains
                )
                await self._send_response(
                    writer,
                    "200 OK",
                    "application/x-ns-proxy-autoconfig; charset=utf-8",
                    pac.encode("utf-8"),
                )
                return

            if method == "GET" and path == "/download/windows-client.zip":
                nas_host = self._resolve_advertised_host(headers)
                cfg = self.state.config
                zip_bytes = build_windows_client_zip(self.state, nas_host, cfg.ui_port)
                self.state.add_event("info", "DOWNLOAD", f"局域网设备 {client_ip} 下载了 Windows 客户端包")
                await self._send_response(
                    writer,
                    "200 OK",
                    "application/zip",
                    zip_bytes,
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="gpt-guard-windows-client.zip"'
                    },
                )
                return

            if method == "GET" and path == "/download/connect-nas-pac.bat":
                nas_host = self._resolve_advertised_host(headers)
                pac_url = f"http://{nas_host}:{self.state.config.ui_port}/proxy.pac"
                ui_url = f"http://{nas_host}:{self.state.config.ui_port}"
                bat = generate_connect_pac_bat(pac_url, ui_url)
                self.state.add_event("info", "DOWNLOAD", f"局域网设备 {client_ip} 下载了一键 PAC 接入脚本")
                await self._send_response(
                    writer,
                    "200 OK",
                    "application/octet-stream",
                    bat,
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="connect-nas-pac.bat"'
                    },
                )
                return

            if method == "GET" and path == "/download/disconnect-nas-pac.bat":
                bat = generate_disconnect_pac_bat()
                await self._send_response(
                    writer,
                    "200 OK",
                    "application/octet-stream",
                    bat,
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="disconnect-nas-pac.bat"'
                    },
                )
                return

            # --- Client HTTP Heartbeat endpoint (LAN clients report & pull authoritative lock) ---
            if self.state.config.lan_cidr and self.state.config.role == "client" and path == "/api/client/heartbeat":
                await self._send_json(writer, {"error":"仅 NAS 接收心跳"}, status="403 Forbidden")
                return
            if method == "POST" and path == "/api/client/heartbeat":
                data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                req_room = str(data.get("room_key", ""))
                if not hmac.compare_digest(req_room, self.state.config.room_key):
                    await self._send_json(
                        writer, {"error": "房间口令不匹配"}, status="403 Forbidden"
                    )
                    return

                dev_id = str(data.get("device_id", "")).strip()
                if dev_id and dev_id != self.state.device_id:
                    peer = PeerInfo(
                        device_id=dev_id,
                        device_name=str(data.get("device_name", client_ip)),
                        lan_ip=client_ip,
                        current_ip=data.get("current_ip"),
                        current_loc=str(data.get("current_loc", "")),
                        status=str(data.get("status", "UNKNOWN")),
                        blocked_count=int(data.get("blocked_count", 0)),
                        allowed_count=int(data.get("allowed_count", 0)),
                        coordinator_only=False,
                        last_seen=time.time(),
                        lock_version=int(data.get("lock_version", 0)),
                        role="client",
                        forward_mode=str(data.get("forward_mode", self.state.config.client_forward_mode)),
                        source="http",
                    )
                    self.state.update_peer(peer)

                await self._send_json(
                    writer,
                    {
                        "ok": True,
                        "server_name": self.state.config.device_name,
                        "server_proxy_port": self.state.config.proxy_port,
                        "fixed_node": self.state.config.fixed_node,
                        "guard_all": self.state.config.guard_all,
                        "client_forward_mode": self.state.config.client_forward_mode,
                        "gpt_domains": self.state.config.gpt_domains,
                        "lock": self.state.lock.to_dict(),
                        "server_time": time.time(),
                    },
                )
                return

            if self.state.config.fixed_node and method == "POST":
                if path not in ("/api/probe", "/api/sync-now", "/api/kill-switch", "/api/open-chat"):
                    await self._send_json(writer, {"error": "固定线路模式禁止修改上游或解锁"}, status="403 Forbidden")
                    return
                if path == "/api/kill-switch" and self.state.config.role != "server":
                    await self._send_json(writer, {"error":"请在 NAS 操作"}, status="403 Forbidden")
                    return
                if path == "/api/open-chat" and (client_ip != "127.0.0.1" or self.state.config.role != "client"):
                    await self._send_json(writer, {"error":"只允许本机客户端操作"}, status="403 Forbidden")
                    return
                if headers.get("x-guard-ui") != "1":
                    await self._send_json(writer, {"error":"请从控制台操作"}, status="403 Forbidden")
                    return

            if method == "POST" and path == "/api/open-chat" and self.state.config.fixed_node:
                if client_ip != "127.0.0.1" or not self.state.config.lan_cidr:
                    await self._send_json(writer, {"error":"仅客户端本机可用"},status="403 Forbidden")
                    return
                try:
                    open_chat(self.state)
                except (OSError, RuntimeError) as exc:
                    await self._send_json(writer, {"error":str(exc)},status="400 Bad Request")
                    return
                await self._send_json(writer,{"ok":True})
                return

            # --- One-click Sync (allowed for any LAN user / client) ---
            if method == "POST" and path == "/api/sync-now":
                if self.state.config.role == "client" and self.sync_client is not None:
                    ok = await self.sync_client.sync_once(trigger_probe_on_change=False)
                    await self.prober.probe_once()
                    if not ok:
                        await self._send_json(
                            writer,
                            {"error": f"连接服务端失败: {self.state.server_error or '未配置服务端地址'}"},
                            status="502 Bad Gateway",
                        )
                        return
                    self.state.add_event("info", "SYNC", "已完成一次手动一键同步服务端 IP")
                else:
                    # Server pushes authoritative state to all LAN peers immediately
                    if not self.state.config.coordinator_only:
                        await self.prober.probe_once()
                    self.state.bump_sync_version()
                    await self.lan.broadcast_burst("lock_update")
                    self.state.add_event("info", "SYNC-ALL", "服务端已向全网推送最新基准 IP 与转发策略")
                await self._send_json(writer, self._build_status_payload(headers))
                return

            # --- Probe now ---
            if method == "POST" and path == "/api/probe":
                await self.prober.probe_once()
                self.lan.broadcast_now("heartbeat")
                await self._send_json(writer, self._build_status_payload(headers))
                return

            # --- Admin-protected mutating actions (open if admin_token is blank) ---
            if not self._check_admin_auth(headers):
                await self._send_json(
                    writer,
                    {"error": "需要管理员口令（请在页面顶部输入管理口令）"},
                    status="401 Unauthorized",
                )
                return

            if method == "POST" and path == "/api/lock":
                data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                manual_ip = str(data.get("ip", "")).strip()
                if manual_ip:
                    self.state.set_lock(manual_ip, str(data.get("loc", "")).strip())
                else:
                    if not self.state.probe.ok or not self.state.probe.ip:
                        await self.prober.probe_once()
                    if not self.state.probe.ok or not self.state.probe.ip:
                        await self._send_json(
                            writer,
                            {
                                "error": f"当前未能探测到有效出口 IP: {self.state.probe.error or '未知错误'}"
                            },
                            status="400 Bad Request",
                        )
                        return
                    self.state.set_lock(self.state.probe.ip, self.state.probe.loc)

                await self.lan.broadcast_burst("lock_update")
                await self._send_json(writer, self._build_status_payload(headers))
                return

            if method == "POST" and path == "/api/unlock":
                self.state.set_lock(None, "")
                await self.lan.broadcast_burst("lock_update")
                await self._send_json(writer, self._build_status_payload(headers))
                return

            if method == "POST" and path == "/api/kill-switch":
                data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                enabled = bool(data.get("enabled", not self.state.lock.kill_switch))
                self.state.set_kill_switch(enabled)
                await self.lan.broadcast_burst("lock_update")
                await self._send_json(writer, self._build_status_payload(headers))
                return

            if method == "POST" and path == "/api/presets":
                data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                action = str(data.get("action", "")).strip().lower()
                cfg = self.state.config

                if action == "add":
                    name = str(data.get("name", "")).strip()
                    url = str(data.get("url", "")).strip()
                    if not name or not url:
                        await self._send_json(
                            writer, {"error": "预设名称和代理地址不能为空"}, status="400 Bad Request"
                        )
                        return
                    try:
                        self._validate_upstream(url)
                    except UpstreamError as exc:
                        await self._send_json(writer, {"error": str(exc)}, status="400 Bad Request")
                        return
                    cfg.upstream_presets = [p for p in cfg.upstream_presets if p.get("name") != name]
                    cfg.upstream_presets.append({"name": name, "url": url})
                    cfg.save(self.config_path)
                    self.state.add_event("info", "PRESET", f"已保存上游代理预设: {name} ({url})")

                elif action == "delete":
                    name = str(data.get("name", "")).strip()
                    cfg.upstream_presets = [p for p in cfg.upstream_presets if p.get("name") != name]
                    cfg.save(self.config_path)
                    self.state.add_event("info", "PRESET", f"已删除上游代理预设: {name}")

                elif action == "select":
                    url = str(data.get("url", "")).strip()
                    auto_lock = bool(data.get("auto_lock", False))
                    try:
                        self._validate_upstream(url)
                    except UpstreamError as exc:
                        await self._send_json(writer, {"error": str(exc)}, status="400 Bad Request")
                        return
                    cfg.upstream_proxy = url
                    cfg.save(self.config_path)
                    self.state.add_event("info", "FORWARD", f"服务端已切换上游代理转发至: {url}")
                    res = await self.prober.probe_once()
                    if auto_lock and res.ok and res.ip:
                        self.state.set_lock(res.ip, res.loc)
                        await self.lan.broadcast_burst("lock_update")
                else:
                    await self._send_json(
                        writer, {"error": "无效的预设操作"}, status="400 Bad Request"
                    )
                    return

                await self._send_json(writer, self._build_status_payload(headers))
                return

            if method == "POST" and path == "/api/config":
                data = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                cfg = self.state.config
                old_upstream = cfg.upstream_proxy
                mode_changed = False

                if "upstream_proxy" in data:
                    new_up = str(data["upstream_proxy"]).strip()
                    try:
                        self._validate_upstream(new_up)
                    except UpstreamError as exc:
                        await self._send_json(
                            writer, {"error": str(exc)}, status="400 Bad Request"
                        )
                        return
                    cfg.upstream_proxy = new_up

                if "device_name" in data and str(data["device_name"]).strip():
                    cfg.device_name = str(data["device_name"]).strip()
                if "room_key" in data and str(data["room_key"]).strip():
                    cfg.room_key = str(data["room_key"]).strip()
                if "server_url" in data:
                    cfg.server_url = str(data["server_url"]).strip().rstrip("/")
                if "nas_advertised_host" in data:
                    cfg.nas_advertised_host = str(data["nas_advertised_host"]).strip()
                if "client_forward_mode" in data and data["client_forward_mode"] in ("via_nas", "local_upstream"):
                    if cfg.client_forward_mode != data["client_forward_mode"]:
                        cfg.client_forward_mode = data["client_forward_mode"]
                        mode_changed = True
                if "admin_token" in data:
                    cfg.admin_token = str(data["admin_token"]).strip()
                if "probe_interval_sec" in data:
                    cfg.probe_interval_sec = max(5, min(300, int(data["probe_interval_sec"])))
                if "allow_when_unlocked" in data:
                    cfg.allow_when_unlocked = bool(data["allow_when_unlocked"])
                if "static_peers" in data and isinstance(data["static_peers"], list):
                    cfg.static_peers = [str(x).strip() for x in data["static_peers"] if str(x).strip()]
                if "gpt_domains" in data and isinstance(data["gpt_domains"], list):
                    domains = [str(x).strip().lower() for x in data["gpt_domains"] if str(x).strip()]
                    if domains:
                        cfg.gpt_domains = domains

                cfg.save(self.config_path)
                self.state.add_event("info", "CONFIG", "配置已保存并热生效")
                if mode_changed and cfg.role == "server":
                    self.state.bump_sync_version()
                    await self.lan.broadcast_burst("lock_update")
                if cfg.upstream_proxy != old_upstream and not cfg.coordinator_only:
                    self.prober.trigger_soon()
                self.lan.broadcast_now("heartbeat")
                await self._send_json(writer, self._build_status_payload(headers))
                return

            await self._send_json(writer, {"error": "Not Found"}, status="404 Not Found")
        except Exception as exc:
            try:
                await self._send_json(
                    writer, {"error": f"服务器内部错误: {exc}"}, status="500 Internal Server Error"
                )
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
