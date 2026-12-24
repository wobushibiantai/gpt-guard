from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, ProxyHandler, HTTPSHandler, HTTPRedirectHandler
from .trusted_lan import client_context

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


from .probe import EgressProber
from .config import DEFAULT_GPT_DOMAINS
from .state import GuardState, LockState


class ServerSyncClient:
    """
    HTTP heartbeat & authoritative sync loop used when role == 'client'.
    Works reliably across Docker NAT / VLANs / Wi-Fi AP isolation where UDP broadcast may be blocked.
    """

    def __init__(self, state: GuardState, prober: EgressProber, config_path: Path):
        self.state = state
        self.prober = prober
        self.config_path = config_path
        self._stop_event = asyncio.Event()
        self._wakeup_event = asyncio.Event()
        self._interval = 3.0

    def _http_post_sync(self, url: str, payload: dict, timeout: float = 5.0) -> dict:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "User-Agent": "gpt-guard-client/0.2",
            },
            method="POST",
        )
        ctx = client_context(self.state.config)
        if ctx and urlsplit(url).scheme != "https":
            raise ValueError("仅允许 HTTPS 心跳")
        with build_opener(ProxyHandler({}),HTTPSHandler(context=ctx),NoRedirect()).open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw)

    async def sync_once(self, trigger_probe_on_change: bool = True) -> bool:
        cfg = self.state.config
        base = (cfg.server_url or "").strip().rstrip("/")
        if cfg.role != "client" or not base:
            return False

        _, status_code, _ = self.state.evaluate_access()
        payload = {
            "device_id": self.state.device_id,
            "device_name": cfg.device_name,
            "room_key": cfg.room_key,
            "current_ip": self.state.probe.ip if self.state.probe.ok else None,
            "current_loc": self.state.probe.loc if self.state.probe.ok else "",
            "status": status_code,
            "blocked_count": self.state.blocked_count,
            "allowed_count": self.state.allowed_count,
            "lock_version": self.state.lock.version,
            "forward_mode": cfg.client_forward_mode,
        }

        try:
            resp = await asyncio.to_thread(
                self._http_post_sync,
                f"{base}/api/client/heartbeat",
                payload,
                5.0,
            )
            if cfg.fixed_node:
                if cfg.lan_cidr and (resp.get("gpt_domains") != DEFAULT_GPT_DOMAINS or resp.get("guard_all") is not False):
                    raise ValueError("NAS 未启用 ChatGPT 专用分流")
                host = urlsplit(base).hostname
                if resp.get("fixed_node") != cfg.fixed_node:
                    raise ValueError("服务端节点不匹配")
                if not (resp.get("ok") and resp.get("client_forward_mode") == "via_nas"
                        and f"http://{host}:{resp.get('server_proxy_port')}" == self.state.fixed_upstream
                        and (resp.get("lock") or {}).get("golden_ip") == cfg.pinned_ipv4):
                    raise ValueError("NAS 返回的固定线路不匹配")
            self.state.server_connected = True
            self.state.server_last_sync = time.time()
            self.state.server_error = ""

            server_name = str(resp.get("server_name", "NAS服务端"))
            server_proxy_port = int(resp.get("server_proxy_port", 18888))
            self.state.server_proxy_port = server_proxy_port

            lock_data = resp.get("lock")
            if isinstance(lock_data, dict):
                remote_lock = LockState.from_dict(lock_data)
                self.state.merge_remote_lock(remote_lock, server_name, force=True)

            # Sync GPT domains from server
            srv_domains = resp.get("gpt_domains")
            config_changed = False
            if isinstance(srv_domains, list) and srv_domains:
                cleaned = [str(x).strip().lower() for x in srv_domains if str(x).strip()]
                if cleaned and cleaned != cfg.gpt_domains:
                    cfg.gpt_domains = cleaned
                    config_changed = True

            # Sync server-decided forwarding mode
            srv_mode = str(resp.get("client_forward_mode", "")).strip()
            upstream_changed = False
            if srv_mode in ("via_nas", "local_upstream"):
                if cfg.client_forward_mode != srv_mode:
                    cfg.client_forward_mode = srv_mode
                    config_changed = True
                if srv_mode == "via_nas":
                    parsed = urlsplit(base)
                    nas_host = parsed.hostname
                    if nas_host:
                        nas_upstream = f"http://{nas_host}:{server_proxy_port}"
                        if cfg.upstream_proxy != nas_upstream:
                            cfg.upstream_proxy = nas_upstream
                            config_changed = True
                            upstream_changed = True
                            self.state.add_event(
                                "info",
                                "SYNC",
                                f"已按服务端策略切换为 NAS 统一代理转发: {nas_upstream}",
                            )

            if config_changed:
                cfg.save(self.config_path)

            if upstream_changed and trigger_probe_on_change:
                await self.prober.probe_once()

            return True
        except Exception as exc:
            prev_ok = self.state.server_connected
            self.state.server_connected = False
            self.state.enforce()
            self.state.server_error = str(exc)
            if prev_ok:
                self.state.add_event("warn", "SERVER", f"与 NAS 服务端同步失败: {exc}")
            return False

    def trigger_soon(self) -> None:
        self._wakeup_event.set()

    def stop(self) -> None:
        self._stop_event.set()
        self._wakeup_event.set()

    async def run_forever(self) -> None:
        if self.state.config.role != "client":
            return
        while not self._stop_event.is_set():
            if self.state.config.server_url:
                await self.sync_once()
            self._wakeup_event.clear()
            try:
                await asyncio.wait_for(self._wakeup_event.wait(), timeout=self._interval)
            except asyncio.TimeoutError:
                pass
