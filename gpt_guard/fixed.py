"""IPv4-only resolution via the dedicated node. Preserve the TLS hostname at the client."""
import asyncio
import http.client
import ipaddress
import json
import ssl
import time
from urllib.parse import quote, urlsplit
from .upstream import UpstreamError


def _lookup(upstream, host, timeout):
    url = urlsplit(upstream)
    if url.scheme != "http" or not url.hostname or not url.port or url.username:
        raise UpstreamError("固定线路需要独立的 HTTP 上游")
    conn = http.client.HTTPSConnection(url.hostname, url.port, timeout=timeout,
                                       context=ssl.create_default_context())
    conn.set_tunnel("1.1.1.1", 443)
    try:
        conn.request("GET", "/dns-query?name=" + quote(host, safe="") + "&type=A",
                     headers={"Host": "1.1.1.1", "Accept": "application/dns-json"})
        response = conn.getresponse()
        if response.status != 200:
            raise UpstreamError("加密 DNS 无响应")
        payload = json.loads(response.read(65536))
        if payload.get("Status") == 0:
            for record in payload.get("Answer", []):
                if record.get("type") == 1:
                    ip = ipaddress.IPv4Address(record["data"])
                    if ip.is_global and not ip.is_multicast:
                        return str(ip), min(300, max(0, int(record["TTL"])))
        raise UpstreamError("没有可用的公网 IPv4 地址")
    finally:
        conn.close()


class FixedRoute:
    def __init__(self, config):
        self.config = config
        self.cache = {}
        self.limiter = asyncio.Semaphore(16)

    async def destination(self, host):
        cfg = self.config
        if not cfg.fixed_node or cfg.role == "client":
            return host
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            if ip.version == 4 and ip.is_global and not ip.is_multicast:
                return str(ip)
            raise UpstreamError("固定线路仅允许公网 IPv4")
        key = cfg.upstream_proxy, host
        if key in self.cache and self.cache[key][1] > time.monotonic():
            return self.cache[key][0]
        try:
            async with self.limiter:
                address, ttl = await asyncio.to_thread(_lookup, *key, cfg.probe_timeout_sec)
        except Exception as exc:
            raise UpstreamError(f"固定线路域名解析失败 ({host})") from exc
        if len(self.cache) >= 1024:
            self.cache.pop(next(iter(self.cache)))
        self.cache[key] = address, time.monotonic() + ttl
        return address
