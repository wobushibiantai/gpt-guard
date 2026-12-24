from __future__ import annotations

import asyncio
from .trusted_lan import listen, client_context
from typing import Optional, Tuple
from urllib.parse import urlsplit

from .probe import EgressProber
from .state import GuardState
from .upstream import UpstreamError, open_tunnel, parse_upstream_url


def _parse_host_port(raw: str, default_port: int) -> Tuple[str, int]:
    raw = raw.strip()
    if raw.startswith("["):
        # IPv6 literal [::1]:443
        end = raw.find("]")
        host = raw[1:end]
        rest = raw[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if ":" in raw:
        host, port_s = raw.rsplit(":", 1)
        try:
            return host, int(port_s)
        except ValueError:
            return raw, default_port
    return raw, default_port


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except Exception:
            pass


async def _relay_bidirectional(
    r1: asyncio.StreamReader,
    w1: asyncio.StreamWriter,
    r2: asyncio.StreamReader,
    w2: asyncio.StreamWriter,
) -> None:
    t1 = asyncio.create_task(_pipe(r1, w2))
    t2 = asyncio.create_task(_pipe(r2, w1))
    done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
    # Give the other direction a tiny grace moment to flush EOF, then clean up
    for task in pending:
        try:
            await asyncio.wait_for(task, timeout=1.0)
        except Exception:
            task.cancel()


class GuardProxyServer:
    """
    Local HTTP/HTTPS (CONNECT) guard proxy.
    - Non-GPT domains: transparent passthrough to configured upstream proxy.
    - GPT domains: strictly verifies egress IP == LAN Golden IP before opening tunnel.
      Zero bytes are sent to OpenAI if mismatched or unverified.
    """

    def __init__(self, state: GuardState, prober: EgressProber):
        self.state = state
        self.prober = prober
        self.watchdog = None
        self._server: Optional[asyncio.AbstractServer] = None

    async def start(self) -> None:
        if self.state.config.coordinator_only:
            return
        cfg = self.state.config
        self._server = await listen(cfg, self._handle_client, cfg.proxy_host,
                                    cfg.proxy_port, self.state.state_path.parent)
        if cfg.fixed_node:
            self.watchdog = asyncio.create_task(self._watch())
        self.state.add_event(
            "info",
            "PROXY",
            f"门卫代理已启动: {cfg.proxy_host}:{cfg.proxy_port} → 上游 {cfg.upstream_proxy}",
        )

    async def _watch(self):
        while True:
            self.state.enforce()
            await asyncio.sleep(0.25)

    async def stop(self) -> None:
        if self.watchdog:
            self.watchdog.cancel()
            await asyncio.gather(self.watchdog, return_exceptions=True)
        for writer in tuple(self.state.tunnels):
            writer.close()
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def _is_loop_to_self(self, upstream_url: str) -> bool:
        try:
            scheme, host, port, _, _ = parse_upstream_url(upstream_url)
            if scheme == "direct":
                return False
            local_hosts = {"127.0.0.1", "localhost", self.state.config.proxy_host}
            return host in local_hosts and port == self.state.config.proxy_port
        except Exception:
            return False

    async def _send_error(
        self,
        writer: asyncio.StreamWriter,
        status: str,
        body: str,
    ) -> None:
        body_bytes = body.encode("utf-8")
        resp = (
            f"HTTP/1.1 {status}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            "Connection: close\r\n"
            "X-GPT-Guard: blocked\r\n\r\n"
        ).encode("ascii") + body_bytes
        try:
            writer.write(resp)
            await writer.drain()
        except Exception:
            pass

    async def _check_gpt_allowed(self, target_host: str, target_port: int) -> Tuple[bool, str]:
        if self.state.config.fixed_node and not self.state.config.guard_all and not self.state.config.matches_gpt_domain(target_host):
            return False, "请通过分流规则接入，专用端口仅支持 GPT 域名"
        if not self.state.config.fixed_node and not self.state.config.matches_gpt_domain(target_host):
            self.state.passthrough_count += 1
            return True, ""

        # Block until we have a fresh probe if stale/never checked
        if not self.state.config.fixed_node and self.state.probe_is_stale():
            await self.prober.ensure_fresh_probe()

        allowed, status_code, reason = self.state.evaluate_access()
        if allowed:
            self.state.allowed_count += 1
            return True, reason

        self.state.blocked_count += 1
        self.state.add_event(
            "block",
            f"{target_host}:{target_port}",
            f"已拦截 [{status_code}] — {reason}",
        )
        return False, reason

    async def _connect(self, host, port, client):
        cfg = self.state.config
        target = await self.prober.route.destination(host) if cfg.fixed_node else host
        if cfg.fixed_node and not self.state.evaluate_access()[0]:
            raise UpstreamError("线路已阻断")
        reader, writer = await open_tunnel(cfg.upstream_proxy, target, port, timeout=15.0, tls=client_context(cfg))
        if cfg.fixed_node:
            if not self.state.evaluate_access()[0]:
                writer.close()
                raise UpstreamError("线路已阻断")
            self.state.tunnels.update((client, writer))
        return reader, writer

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        upstream_writer: Optional[asyncio.StreamWriter] = None
        try:
            request_line = await asyncio.wait_for(client_reader.readline(), timeout=15.0)
            if not request_line:
                return
            line_str = request_line.decode("latin-1", errors="replace").strip()
            parts = line_str.split(" ")
            if len(parts) < 3:
                await self._send_error(client_writer, "400 Bad Request", "Malformed HTTP request")
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]

            # Read headers
            header_lines = []
            host_header = ""
            while True:
                hline = await asyncio.wait_for(client_reader.readline(), timeout=15.0)
                if not hline or hline in (b"\r\n", b"\n"):
                    break
                header_lines.append(hline)
                h_decoded = hline.decode("latin-1", errors="replace")
                if h_decoded.lower().startswith("host:"):
                    host_header = h_decoded.split(":", 1)[1].strip()

            if self._is_loop_to_self(self.state.config.upstream_proxy):
                await self._send_error(
                    client_writer,
                    "502 Bad Gateway",
                    "GPT Guard 配置错误: 上游代理不能指向门卫自身端口",
                )
                return

            if method == "CONNECT":
                target_host, target_port = _parse_host_port(target, 443)
                ok, reason = await self._check_gpt_allowed(target_host, target_port)
                if not ok:
                    await self._send_error(
                        client_writer,
                        "403 Forbidden",
                        f"[GPT Guard 已阻断本次连接]\n目标: {target_host}:{target_port}\n原因: {reason}\n",
                    )
                    return

                upstream_reader, upstream_writer = await self._connect(
                    target_host, target_port, client_writer
                )
                client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_writer.drain()
                await _relay_bidirectional(
                    client_reader, client_writer, upstream_reader, upstream_writer
                )
            else:
                # Plain HTTP proxy request
                parsed = urlsplit(target)
                if parsed.hostname:
                    target_host = parsed.hostname
                    target_port = parsed.port or 80
                    path = parsed.path or "/"
                    if parsed.query:
                        path += "?" + parsed.query
                elif host_header:
                    target_host, target_port = _parse_host_port(host_header, 80)
                    path = target
                else:
                    await self._send_error(client_writer, "400 Bad Request", "Missing Host header")
                    return

                ok, reason = await self._check_gpt_allowed(target_host, target_port)
                if not ok:
                    await self._send_error(
                        client_writer,
                        "403 Forbidden",
                        f"[GPT Guard 已阻断本次连接]\n目标: {target_host}:{target_port}\n原因: {reason}\n",
                    )
                    return

                upstream_reader, upstream_writer = await self._connect(
                    target_host, target_port, client_writer
                )

                # Reconstruct origin-form HTTP request over tunnel
                forwarded_headers = []
                has_host = False
                for hl in header_lines:
                    hl_low = hl.lower()
                    if hl_low.startswith(b"proxy-connection:"):
                        continue
                    if hl_low.startswith(b"host:"):
                        has_host = True
                    forwarded_headers.append(hl)
                if not has_host:
                    host_val = (
                        f"{target_host}:{target_port}" if target_port != 80 else target_host
                    )
                    forwarded_headers.insert(0, f"Host: {host_val}\r\n".encode("ascii"))

                req_head = (
                    f"{method} {path} {version}\r\n".encode("latin-1")
                    + b"".join(forwarded_headers)
                    + b"\r\n"
                )
                upstream_writer.write(req_head)
                await upstream_writer.drain()
                await _relay_bidirectional(
                    client_reader, client_writer, upstream_reader, upstream_writer
                )
        except UpstreamError as exc:
            await self._send_error(client_writer, "502 Bad Gateway", f"上游代理错误: {exc}")
        except asyncio.TimeoutError:
            pass
        except Exception:
            pass
        finally:
            self.state.tunnels.discard(upstream_writer)
            self.state.tunnels.discard(client_writer)
            if upstream_writer is not None:
                upstream_writer.close()
                try:
                    await upstream_writer.wait_closed()
                except Exception:
                    pass
            client_writer.close()
            try:
                await client_writer.wait_closed()
            except Exception:
                pass
