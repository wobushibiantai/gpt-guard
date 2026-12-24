from __future__ import annotations

import asyncio
import base64
import ipaddress
import struct
from typing import Optional, Tuple
from urllib.parse import urlparse


class UpstreamError(Exception):
    pass


def parse_upstream_url(url: str) -> Tuple[str, str, int, Optional[str], Optional[str]]:
    """Parse proxy URL like http://127.0.0.1:7890 or socks5://user:pass@127.0.0.1:10808."""
    raw = (url or "").strip()
    if not raw or raw.lower() == "direct":
        return "direct", "", 0, None, None
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "http").lower()
    if scheme not in ("http", "socks5", "socks5h", "direct"):
        raise UpstreamError(f"不支持的上游代理协议: {scheme}")
    if scheme == "direct":
        return "direct", "", 0, None, None
    host = parsed.hostname
    port = parsed.port
    if not host or not port:
        raise UpstreamError(f"无效的上游代理地址: {url}")
    return scheme, host, port, parsed.username, parsed.password


async def open_tunnel(
    upstream_url: str,
    target_host: str,
    target_port: int,
    timeout: float = 10.0,
    tls=None,
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a TCP tunnel to (target_host, target_port) through the configured upstream proxy."""
    scheme, proxy_host, proxy_port, username, password = parse_upstream_url(upstream_url)

    if tls is not None and scheme != "http":
        raise UpstreamError("受管代理必须使用加密隧道")
    if scheme == "direct":
        try:
            return await asyncio.wait_for(
                asyncio.open_connection(target_host, target_port), timeout=timeout
            )
        except Exception as exc:
            raise UpstreamError(f"直连 {target_host}:{target_port} 失败: {exc}") from exc

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy_host, proxy_port, ssl=tls), timeout=timeout
        )
    except Exception as exc:
        raise UpstreamError(
            f"无法连接上游代理 {scheme}://{proxy_host}:{proxy_port}: {exc}"
        ) from exc

    try:
        if scheme == "http":
            await _http_connect_handshake(
                reader, writer, target_host, target_port, username, password, timeout
            )
        else:
            await _socks5_handshake(
                reader, writer, target_host, target_port, username, password, timeout
            )
        return reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def _http_connect_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
    username: Optional[str],
    password: Optional[str],
    timeout: float,
) -> None:
    host_header = f"{target_host}:{target_port}"
    lines = [
        f"CONNECT {host_header} HTTP/1.1",
        f"Host: {host_header}",
        "Proxy-Connection: Keep-Alive",
    ]
    if username is not None:
        token = base64.b64encode(f"{username}:{password or ''}".encode("utf-8")).decode("ascii")
        lines.append(f"Proxy-Authorization: Basic {token}")
    req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    writer.write(req)
    await asyncio.wait_for(writer.drain(), timeout=timeout)

    status_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
    if not status_line:
        raise UpstreamError("上游 HTTP 代理关闭了连接")
    parts = status_line.decode("latin-1", errors="replace").strip().split(" ", 2)
    if len(parts) < 2 or not parts[1].startswith("2"):
        raise UpstreamError(f"上游 HTTP 代理拒绝 CONNECT: {status_line.decode('latin-1', errors='replace').strip()}")

    # Consume response headers until empty line
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if not line or line in (b"\r\n", b"\n"):
            break


async def _socks5_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
    username: Optional[str],
    password: Optional[str],
    timeout: float,
) -> None:
    if username is not None:
        writer.write(b"\x05\x02\x00\x02")
    else:
        writer.write(b"\x05\x01\x00")
    await asyncio.wait_for(writer.drain(), timeout=timeout)

    resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    if resp[0] != 0x05:
        raise UpstreamError("上游不是有效的 SOCKS5 服务")
    method = resp[1]
    if method == 0xFF:
        raise UpstreamError("上游 SOCKS5 拒绝了认证方式")
    if method == 0x02:
        if username is None:
            raise UpstreamError("上游 SOCKS5 需要用户名和密码认证")
        u = username.encode("utf-8")
        p = (password or "").encode("utf-8")
        writer.write(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        auth_resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if auth_resp[1] != 0x00:
            raise UpstreamError("上游 SOCKS5 认证失败")

    # Build CONNECT request (remote DNS via ATYP=0x03 for domains)
    try:
        ip_obj = ipaddress.ip_address(target_host)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            addr_payload = b"\x01" + ip_obj.packed
        else:
            addr_payload = b"\x04" + ip_obj.packed
    except ValueError:
        host_bytes = target_host.encode("idna")
        addr_payload = b"\x03" + bytes([len(host_bytes)]) + host_bytes

    req = b"\x05\x01\x00" + addr_payload + struct.pack("!H", target_port)
    writer.write(req)
    await asyncio.wait_for(writer.drain(), timeout=timeout)

    head = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
    if head[0] != 0x05 or head[1] != 0x00:
        raise UpstreamError(f"上游 SOCKS5 建连失败，错误码: {head[1]}")
    atyp = head[3]
    if atyp == 0x01:
        await asyncio.wait_for(reader.readexactly(4 + 2), timeout=timeout)
    elif atyp == 0x04:
        await asyncio.wait_for(reader.readexactly(16 + 2), timeout=timeout)
    elif atyp == 0x03:
        ln = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
        await asyncio.wait_for(reader.readexactly(ln + 2), timeout=timeout)
    else:
        raise UpstreamError(f"上游 SOCKS5 返回未知地址类型: {atyp}")
