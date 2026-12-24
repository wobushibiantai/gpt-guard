from __future__ import annotations

import asyncio
import ssl
import time
from typing import Dict

from .fixed import FixedRoute
from .trusted_lan import client_context
from .state import GuardState, ProbeResult
from .upstream import open_tunnel


def parse_cf_trace(body: str) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for line in body.splitlines():
        line = line.strip()
        if "=" in line:
            k, v = line.split("=", 1)
            result[k.strip()] = v.strip()
    return result


class EgressProber:
    """
    Probes https://chatgpt.com/cdn-cgi/trace through the exact same upstream proxy
    used by GPT traffic, ensuring the detected egress IP reflects the real GPT route.
    """

    def __init__(self, state: GuardState):
        self.state = state
        self.route = FixedRoute(state.config)
        self._lock = asyncio.Lock()
        self._stop_event = asyncio.Event()
        self._wakeup_event = asyncio.Event()

    async def probe_once(self) -> ProbeResult:
        async with self._lock:
            if not self.state.config.fixed_node:
                return await self._do_probe()
            try:
                return await asyncio.wait_for(self._do_probe(), self.state.config.probe_timeout_sec)
            except asyncio.TimeoutError:
                result = ProbeResult(ok=False, error="检测超时", checked_at=time.time())
                self.state.update_probe(result)
                return result

    async def ensure_fresh_probe(self) -> ProbeResult:
        if not self.state.probe_is_stale() and self.state.probe.ok:
            return self.state.probe
        return await self.probe_once()

    async def _do_probe(self) -> ProbeResult:
        cfg = self.state.config
        if cfg.coordinator_only:
            return ProbeResult(ok=False, error="coordinator_only", checked_at=time.time())

        start = time.monotonic()
        timeout = float(cfg.probe_timeout_sec)
        writer = None
        try:
            reader, writer = await open_tunnel(
                cfg.upstream_proxy,
                await self.route.destination(cfg.probe_host),
                cfg.probe_port,
                timeout=timeout, tls=client_context(cfg),
            )

            if cfg.probe_use_tls:
                ssl_ctx = ssl.create_default_context()
                await asyncio.wait_for(
                    writer.start_tls(ssl_ctx, server_hostname=cfg.probe_host),
                    timeout=timeout,
                )

            req = (
                f"GET {cfg.probe_path} HTTP/1.1\r\n"
                f"Host: {cfg.probe_host}\r\n"
                f"User-Agent: gpt-guard/0.1\r\n"
                f"Accept: text/plain\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(req)
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            async def read_response():
                head = await reader.readuntil(b"\r\n\r\n")
                body = bytearray()
                while len(body) < 32768:
                    data = await reader.read(4096)
                    if not data:
                        break
                    body.extend(data)
                    if b"\nip=" in body and b"\nloc=" in body and body.endswith(b"\n"):
                        break
                return head + body
            raw = await asyncio.wait_for(read_response(), timeout=timeout)
            if not raw:
                raise RuntimeError("探测返回空响应")

            sep = b"\r\n\r\n"
            if sep not in raw:
                raise RuntimeError("探测响应格式异常")
            head_bytes, body_bytes = raw.split(sep, 1)
            status_line = head_bytes.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            parts = status_line.split(" ")
            if len(parts) < 2 or not parts[1].startswith("2"):
                raise RuntimeError(f"探测端点返回异常状态: {status_line}")

            body_text = body_bytes.decode("utf-8", errors="replace")
            fields = parse_cf_trace(body_text)
            ip = fields.get("ip", "").strip()
            if not ip:
                raise RuntimeError("响应中未找到 ip 字段")

            latency_ms = int((time.monotonic() - start) * 1000)
            res = ProbeResult(
                ok=True,
                ip=ip,
                loc=fields.get("loc", ""),
                colo=fields.get("colo", ""),
                error="",
                checked_at=time.time(),
                latency_ms=latency_ms,
            )
            self.state.update_probe(res)
            return res
        except Exception as exc:
            latency_ms = int((time.monotonic() - start) * 1000)
            res = ProbeResult(
                ok=False,
                ip=None,
                loc="",
                colo="",
                error=str(exc),
                checked_at=time.time(),
                latency_ms=latency_ms,
            )
            self.state.update_probe(res)
            return res
        finally:
            if writer is not None:
                writer.close()
                # Do not wait for the remote TLS close handshake.

    def trigger_soon(self) -> None:
        self._wakeup_event.set()

    def stop(self) -> None:
        self._stop_event.set()
        self._wakeup_event.set()

    async def run_forever(self) -> None:
        while not self._stop_event.is_set():
            if not self.state.config.coordinator_only:
                await self.probe_once()
            interval = max(5, int(self.state.config.probe_interval_sec))
            self._wakeup_event.clear()
            try:
                await asyncio.wait_for(self._wakeup_event.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass
