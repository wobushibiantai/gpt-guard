"""NAS deployment checks. No settings are changed and no listener is left running."""
import asyncio
import json
from pathlib import Path
import ssl
import socket
import zipfile
import io
import tempfile
from gpt_guard.config import Config, DEFAULT_GPT_DOMAINS
from gpt_guard.probe import EgressProber
from gpt_guard.state import GuardState
from gpt_guard.trusted_lan import lan_device, allowed_peer
from gpt_guard.packager import build_windows_client_zip

async def main(folder=Path("/app/data")):
    cfg = Config(**json.loads((folder/"config.json").read_text("utf-8")))
    if (not cfg.fixed_node or cfg.guard_all or cfg.lan_enabled or cfg.allow_when_unlocked
        or cfg.gpt_domains != DEFAULT_GPT_DOMAINS or cfg.upstream_proxy!="http://127.0.0.1:19871"
        or not cfg.admin_token or not cfg.room_key or cfg.role!="server"):
        raise RuntimeError("专用线路设置不符合要求")
    nic=lan_device(cfg)
    if any(allowed_peer(cfg, addr) for addr in cfg.management_ips):
        raise RuntimeError("管理电脑地址未被排除")
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,nic.encode()+b'\0')
        listener.bind((cfg.nas_advertised_host,0))
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder/"nas.crt",folder/"nas.key")
    if (folder/"nas.crt").read_text("utf-8") != cfg.nas_certificate:
        raise RuntimeError("客户端证书与 NAS 不一致")
    print("LAN", nic, cfg.lan_cidr)
    with tempfile.TemporaryDirectory() as tmp:
        state=GuardState(cfg,Path(tmp)/"state.json")
        state.set_lock(cfg.pinned_ipv4,cfg.pinned_country)
        prober=EgressProber(state)
        for i in range(3):
            probe=await prober.probe_once()
            print("probe",i+1,probe.ip,probe.loc,probe.colo,probe.latency_ms,probe.error)
            if not state.evaluate_access()[0]:
                raise RuntimeError("出口地址或地区不符，取消切换")
        with zipfile.ZipFile(io.BytesIO(build_windows_client_zip(state,cfg.nas_advertised_host,cfg.ui_port))) as z:
            if z.testzip() or "gpt-guard-client/Clash-ChatGPT.js" not in z.namelist():
                raise RuntimeError("客户端打包失败")
            for name in z.namelist():
                if cfg.admin_token.encode() in z.read(name) or (folder/"nas.key").read_bytes().strip() in z.read(name):
                    raise RuntimeError("客户端包含不应分发的密钥")
        print("READY")

if __name__=="__main__":
    asyncio.run(main())
