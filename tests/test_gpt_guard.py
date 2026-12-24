from __future__ import annotations

import asyncio
import io
import json
import socket
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import List, Tuple

from gpt_guard.config import Config
from gpt_guard.lan import LanSyncService
from gpt_guard.probe import EgressProber
from gpt_guard.proxy import GuardProxyServer
from gpt_guard.state import GuardState
from gpt_guard.sync_client import ServerSyncClient
from gpt_guard.web import WebDashboardServer
from gpt_guard.winproxy import WindowsProxyManager


def _free_port(udp: bool = False) -> int:
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class MockUpstreamHTTPProxy:
    """
    Simulated upstream HTTP proxy that intercepts CONNECT requests and serves:
    - chatgpt.com:/cdn-cgi/trace -> returns configurable egress IP
    - chatgpt.com / api.openai.com -> records reached count and returns 200 OK
    - example.com -> returns 200 OK passthrough response
    """

    def __init__(self, egress_ip: str = "203.0.113.10", loc: str = "US"):
        self.egress_ip = egress_ip
        self.loc = loc
        self.gpt_hits: List[str] = []
        self.other_hits: List[str] = []
        self.port = _free_port()
        self._server = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", self.port)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await reader.readline()
            if not line:
                return
            parts = line.decode("latin-1").strip().split(" ")
            method, target = parts[0], parts[1]
            while True:
                h = await reader.readline()
                if not h or h in (b"\r\n", b"\n"):
                    break

            if method != "CONNECT":
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                await writer.drain()
                return

            host = target.split(":", 1)[0]
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()

            # Read tunneled HTTP request
            inner_line = await reader.readline()
            if not inner_line:
                return
            inner_parts = inner_line.decode("latin-1").strip().split(" ")
            path = inner_parts[1] if len(inner_parts) > 1 else "/"
            while True:
                ih = await reader.readline()
                if not ih or ih in (b"\r\n", b"\n"):
                    break

            if path == "/cdn-cgi/trace":
                body = f"fl=123f\nh={host}\nip={self.egress_ip}\nloc={self.loc}\ncolo=SJC\n".encode("utf-8")
            elif host in ("chatgpt.com", "api.openai.com"):
                self.gpt_hits.append(f"{host}{path}")
                body = f"GPT_OK:{host}:{self.egress_ip}".encode("utf-8")
            else:
                self.other_hits.append(f"{host}{path}")
                body = f"OTHER_OK:{host}".encode("utf-8")

            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            writer.write(resp)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class MockUpstreamSocks5Proxy:
    """Simulated upstream SOCKS5 proxy serving /cdn-cgi/trace."""

    def __init__(self, egress_ip: str = "198.51.100.55", loc: str = "JP"):
        self.egress_ip = egress_ip
        self.loc = loc
        self.port = _free_port()
        self._server = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", self.port)

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readexactly(2)
            nmethods = head[1]
            await reader.readexactly(nmethods)
            writer.write(b"\x05\x00")
            await writer.drain()

            req = await reader.readexactly(4)
            atyp = req[3]
            if atyp == 0x01:
                await reader.readexactly(4)
                host = "127.0.0.1"
            elif atyp == 0x03:
                ln = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(ln)).decode("utf-8")
            else:
                await reader.readexactly(16)
                host = "::1"
            await reader.readexactly(2)

            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", self.port))
            await writer.drain()

            inner = await reader.readline()
            while True:
                h = await reader.readline()
                if not h or h in (b"\r\n", b"\n"):
                    break
            body = f"ip={self.egress_ip}\nloc={self.loc}\ncolo=NRT\n".encode("utf-8")
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + body
            )
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def send_via_proxy(proxy_port: int, target_host: str, target_port: int = 443, path: str = "/test") -> Tuple[int, str]:
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    try:
        req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n".encode("ascii")
        writer.write(req)
        await writer.drain()
        status_line = (await reader.readline()).decode("latin-1").strip()
        code = int(status_line.split(" ")[1])
        headers = {}
        while True:
            hl = await reader.readline()
            if not hl or hl in (b"\r\n", b"\n"):
                break
            k, _, v = hl.decode("latin-1").partition(":")
            headers[k.strip().lower()] = v.strip()

        if code != 200:
            body = (await reader.read(4096)).decode("utf-8", errors="replace")
            return code, body

        inner = f"GET {path} HTTP/1.1\r\nHost: {target_host}\r\nConnection: close\r\n\r\n".encode("ascii")
        writer.write(inner)
        await writer.drain()
        resp = (await reader.read(8192)).decode("utf-8", errors="replace")
        body = resp.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in resp else resp
        return 200, body
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def http_api(port: int, method: str, path: str, payload: dict | None = None) -> Tuple[int, dict]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        body = json.dumps(payload).encode("utf-8") if payload is not None else b""
        req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Content-Type: application/json\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body
        writer.write(req)
        await writer.drain()
        raw = await reader.read(65536)
        head, _, resp_body = raw.partition(b"\r\n\r\n")
        status_code = int(head.split(b"\r\n", 1)[0].split(b" ")[1])
        return status_code, json.loads(resp_body.decode("utf-8"))
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def http_raw(port: int, method: str, path: str, extra_headers: dict | None = None) -> Tuple[int, bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        hdrs = [f"{method} {path} HTTP/1.1", f"Host: 192.0.2.50:{port}", "Connection: close"]
        if extra_headers:
            for k, v in extra_headers.items():
                hdrs.append(f"{k}: {v}")
        req = ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii")
        writer.write(req)
        await writer.drain()
        raw = await reader.read()
        head, _, resp_body = raw.partition(b"\r\n\r\n")
        status_code = int(head.split(b"\r\n", 1)[0].split(b" ")[1])
        return status_code, resp_body
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


class TestGptGuardEndToEnd(unittest.IsolatedAsyncioTestCase):
    async def test_block_allow_drift_and_passthrough(self) -> None:
        upstream = MockUpstreamHTTPProxy(egress_ip="203.0.113.10", loc="US")
        await upstream.start()

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            cfg = Config(
                device_name="PC-ALPHA",
                gpt_domains=["chatgpt.com","openai.com"],  # legacy custom rules
                proxy_host="127.0.0.1",
                proxy_port=_free_port(),
                ui_host="127.0.0.1",
                ui_port=_free_port(),
                upstream_proxy=f"http://127.0.0.1:{upstream.port}",
                lan_enabled=False,
                probe_use_tls=False,
                probe_interval_sec=60,
            )
            cfg_path = data_dir / "config.json"
            cfg.save(cfg_path)

            state = GuardState(cfg, data_dir / "state.json")
            prober = EgressProber(state)
            lan = LanSyncService(state)
            proxy = GuardProxyServer(state, prober)
            winproxy = WindowsProxyManager(data_dir / "backup.json")
            web = WebDashboardServer(state, prober, lan, winproxy, cfg_path)

            await proxy.start()
            await web.start()
            try:
                # 1. Non-GPT traffic must pass through even before lock
                code, body = await send_via_proxy(cfg.proxy_port, "example.com", 443, "/hello")
                self.assertEqual(code, 200)
                self.assertEqual(body, "OTHER_OK:example.com")

                # 2. GPT traffic MUST be blocked when unlocked (zero hits reach upstream)
                code, body = await send_via_proxy(cfg.proxy_port, "chatgpt.com", 443, "/backend-api")
                self.assertEqual(code, 403)
                self.assertIn("GPT Guard", body)
                self.assertEqual(len(upstream.gpt_hits), 0)

                # 3. Lock current IP via Web API -> GPT traffic should now be allowed
                api_code, snap = await http_api(cfg.ui_port, "POST", "/api/lock", {})
                self.assertEqual(api_code, 200)
                self.assertEqual(snap["lock"]["golden_ip"], "203.0.113.10")
                self.assertTrue(snap["allowed"])

                code, body = await send_via_proxy(cfg.proxy_port, "chatgpt.com", 443, "/backend-api")
                self.assertEqual(code, 200)
                self.assertEqual(body, "GPT_OK:chatgpt.com:203.0.113.10")
                self.assertEqual(len(upstream.gpt_hits), 1)

                # 4. Egress IP drifts! Re-probe -> GPT & subdomain MUST be blocked immediately
                upstream.egress_ip = "198.51.100.77"
                api_code, snap = await http_api(cfg.ui_port, "POST", "/api/probe")
                self.assertEqual(api_code, 200)
                self.assertFalse(snap["allowed"])
                self.assertEqual(snap["status_code"], "BLOCKED_MISMATCH")

                code, body = await send_via_proxy(cfg.proxy_port, "api.openai.com", 443, "/v1/models")
                self.assertEqual(code, 403)
                self.assertIn("不一致", body)
                self.assertEqual(len(upstream.gpt_hits), 1)  # Still 1, zero leakage!

                # 5. Prevent self-loop upstream configuration via API
                api_code, err = await http_api(
                    cfg.ui_port,
                    "POST",
                    "/api/config",
                    {"upstream_proxy": f"http://127.0.0.1:{cfg.proxy_port}"},
                )
                self.assertEqual(api_code, 400)
                self.assertIn("死循环", err["error"])
            finally:
                await proxy.stop()
                await web.stop()
                await upstream.stop()

    async def test_lan_sync_two_devices_and_room_isolation(self) -> None:
        up_a = MockUpstreamHTTPProxy(egress_ip="203.0.113.10", loc="US")
        up_b = MockUpstreamHTTPProxy(egress_ip="198.51.100.99", loc="SG")  # Different exit IP!
        await up_a.start()
        await up_b.start()

        port_a = _free_port(udp=True)
        port_b = _free_port(udp=True)
        port_intruder = _free_port(udp=True)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cfg_a = Config(
                device_name="WIN-DESK",
                proxy_port=_free_port(),
                ui_port=_free_port(),
                upstream_proxy=f"http://127.0.0.1:{up_a.port}",
                room_key="secret-room-42",
                lan_port=port_a,
                static_peers=[f"127.0.0.1:{port_b}"],
                probe_use_tls=False,
            )
            cfg_b = Config(
                device_name="WIN-LAPTOP",
                proxy_port=_free_port(),
                ui_port=_free_port(),
                upstream_proxy=f"http://127.0.0.1:{up_b.port}",
                room_key="secret-room-42",
                lan_port=port_b,
                static_peers=[f"127.0.0.1:{port_a}"],
                probe_use_tls=False,
            )
            cfg_intruder = Config(
                device_name="STRANGER-PC",
                proxy_port=_free_port(),
                ui_port=_free_port(),
                upstream_proxy=f"http://127.0.0.1:{up_b.port}",
                room_key="wrong-room-key",
                lan_port=port_intruder,
                static_peers=[f"127.0.0.1:{port_a}", f"127.0.0.1:{port_b}"],
                probe_use_tls=False,
            )

            st_a = GuardState(cfg_a, t / "a.json")
            st_b = GuardState(cfg_b, t / "b.json")
            st_x = GuardState(cfg_intruder, t / "x.json")

            pr_a, pr_b = EgressProber(st_a), EgressProber(st_b)
            lan_a = LanSyncService(st_a, bind_host="127.0.0.1")
            lan_b = LanSyncService(st_b, bind_host="127.0.0.1")
            lan_x = LanSyncService(st_x, bind_host="127.0.0.1")
            proxy_b = GuardProxyServer(st_b, pr_b)

            await lan_a.start()
            await lan_b.start()
            await lan_x.start()
            await proxy_b.start()
            try:
                await pr_a.probe_once()
                await pr_b.probe_once()

                # Device A locks its egress IP and broadcasts
                st_a.set_lock(st_a.probe.ip, st_a.probe.loc)
                await lan_a.broadcast_burst("lock_update")
                await asyncio.sleep(0.25)

                # Device B must receive Golden IP from A
                self.assertEqual(st_b.lock.golden_ip, "203.0.113.10")
                self.assertIn(st_a.device_id, st_b.peers)

                # Because B's IP is 198.51.100.99 != 203.0.113.10, B MUST block GPT!
                code, body = await send_via_proxy(cfg_b.proxy_port, "chatgpt.com", 443, "/")
                self.assertEqual(code, 403)
                self.assertEqual(len(up_b.gpt_hits), 0)

                # Now switch B's upstream to the matching IP -> B MUST allow GPT!
                up_b.egress_ip = "203.0.113.10"
                await pr_b.probe_once()
                code, body = await send_via_proxy(cfg_b.proxy_port, "chatgpt.com", 443, "/")
                self.assertEqual(code, 200)
                self.assertEqual(body, "GPT_OK:chatgpt.com:203.0.113.10")

                # Intruder with wrong room_key tries to hijack lock -> MUST be ignored
                st_x.set_lock("1.2.3.4", "XX")
                st_x.lock.version = st_a.lock.version + 99999
                await lan_x.broadcast_burst("lock_update")
                await asyncio.sleep(0.2)
                self.assertEqual(st_a.lock.golden_ip, "203.0.113.10")
                self.assertEqual(st_b.lock.golden_ip, "203.0.113.10")
                self.assertNotIn(st_x.device_id, st_a.peers)
            finally:
                lan_a.stop()
                lan_b.stop()
                lan_x.stop()
                await proxy_b.stop()
                await up_a.stop()
                await up_b.stop()

    async def test_socks5_upstream_probe(self) -> None:
        socks = MockUpstreamSocks5Proxy(egress_ip="198.51.100.55", loc="JP")
        await socks.start()
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(
                upstream_proxy=f"socks5://127.0.0.1:{socks.port}",
                probe_use_tls=False,
                lan_enabled=False,
            )
            state = GuardState(cfg, Path(tmp) / "s.json")
            prober = EgressProber(state)
            res = await prober.probe_once()
            self.assertTrue(res.ok, res.error)
            self.assertEqual(res.ip, "198.51.100.55")
            self.assertEqual(res.loc, "JP")
        await socks.stop()

    async def test_server_hub_download_pac_presets_killswitch_and_http_client_sync(self) -> None:
        up_line1 = MockUpstreamHTTPProxy(egress_ip="203.0.113.10", loc="US")
        up_line2 = MockUpstreamHTTPProxy(egress_ip="198.51.100.88", loc="SG")
        await up_line1.start()
        await up_line2.start()

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. Start NAS Server Hub
            srv_cfg = Config(
                role="server",
                device_name="NAS-HUB",
                proxy_host="127.0.0.1",
                proxy_port=_free_port(),
                ui_host="127.0.0.1",
                ui_port=_free_port(),
                upstream_proxy=f"http://127.0.0.1:{up_line1.port}",
                client_forward_mode="via_nas",
                room_key="nas-home-room",
                lan_enabled=False,
                probe_use_tls=False,
            )
            srv_cfg_path = t / "srv_config.json"
            srv_cfg.save(srv_cfg_path)
            srv_state = GuardState(srv_cfg, t / "srv_state.json")
            srv_prober = EgressProber(srv_state)
            srv_lan = LanSyncService(srv_state)
            srv_proxy = GuardProxyServer(srv_state, srv_prober)
            srv_web = WebDashboardServer(
                srv_state, srv_prober, srv_lan, WindowsProxyManager(t / "s_bak.json"), srv_cfg_path
            )

            # 2. Start a Client linked via HTTP to NAS Server
            cli_cfg = Config(
                role="client",
                device_name="WIN-CLIENT-1",
                proxy_host="127.0.0.1",
                proxy_port=_free_port(),
                ui_host="127.0.0.1",
                ui_port=_free_port(),
                server_url=f"http://127.0.0.1:{srv_cfg.ui_port}",
                upstream_proxy="http://127.0.0.1:9",  # Intentionally invalid; should auto-switch to NAS proxy!
                room_key="nas-home-room",
                lan_enabled=False,
                probe_use_tls=False,
            )
            cli_cfg_path = t / "cli_config.json"
            cli_cfg.save(cli_cfg_path)
            cli_state = GuardState(cli_cfg, t / "cli_state.json")
            cli_prober = EgressProber(cli_state)
            cli_lan = LanSyncService(cli_state)
            cli_sync = ServerSyncClient(cli_state, cli_prober, cli_cfg_path)
            cli_proxy = GuardProxyServer(cli_state, cli_prober)
            cli_web = WebDashboardServer(
                cli_state,
                cli_prober,
                cli_lan,
                WindowsProxyManager(t / "c_bak.json"),
                cli_cfg_path,
                sync_client=cli_sync,
            )

            await srv_proxy.start()
            await srv_web.start()
            await cli_proxy.start()
            await cli_web.start()
            try:
                # Server adds presets & selects line2 with auto_lock=True
                c, _ = await http_api(
                    srv_cfg.ui_port,
                    "POST",
                    "/api/presets",
                    {"action": "add", "name": "Line-SG", "url": f"http://127.0.0.1:{up_line2.port}"},
                )
                self.assertEqual(c, 200)
                c, snap = await http_api(
                    srv_cfg.ui_port,
                    "POST",
                    "/api/presets",
                    {"action": "select", "url": f"http://127.0.0.1:{up_line2.port}", "auto_lock": True},
                )
                self.assertEqual(c, 200)
                self.assertEqual(snap["lock"]["golden_ip"], "198.51.100.88")
                self.assertTrue(snap["allowed"])

                # Verify PAC endpoint uses Host header (192.0.2.50)
                c, pac_bytes = await http_raw(srv_cfg.ui_port, "GET", "/proxy.pac")
                self.assertEqual(c, 200)
                pac_text = pac_bytes.decode("utf-8")
                self.assertIn(f"PROXY 192.0.2.50:{srv_cfg.proxy_port}", pac_text)
                self.assertIn("chatgpt.com", pac_text)

                # Verify one-click zero-Python PAC bat scripts (CRLF ASCII)
                c, bat_bytes = await http_raw(srv_cfg.ui_port, "GET", "/download/connect-nas-pac.bat")
                self.assertEqual(c, 200)
                self.assertIn(b"\r\n", bat_bytes)
                self.assertIn(f"http://192.0.2.50:{srv_cfg.ui_port}/proxy.pac".encode("ascii"), bat_bytes)

                # Verify dynamically packaged Windows Client ZIP
                c, zip_bytes = await http_raw(srv_cfg.ui_port, "GET", "/download/windows-client.zip")
                self.assertEqual(c, 200)
                with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                    names = set(zf.namelist())
                    self.assertIn("gpt-guard-client/main.py", names)
                    self.assertIn("gpt-guard-client/start.bat", names)
                    self.assertIn("gpt-guard-client/data/config.json", names)
                    self.assertIn("gpt-guard-client/data/state.json", names)
                    packaged_cfg = json.loads(zf.read("gpt-guard-client/data/config.json").decode("utf-8"))
                    self.assertEqual(packaged_cfg["role"], "client")
                    self.assertEqual(packaged_cfg["server_url"], f"http://192.0.2.50:{srv_cfg.ui_port}")
                    self.assertEqual(packaged_cfg["room_key"], "nas-home-room")
                    self.assertEqual(packaged_cfg["upstream_proxy"], f"http://192.0.2.50:{srv_cfg.proxy_port}")
                    packaged_st = json.loads(zf.read("gpt-guard-client/data/state.json").decode("utf-8"))
                    self.assertEqual(packaged_st["lock"]["golden_ip"], "198.51.100.88")
                    self.assertIn(b"\r\n", zf.read("gpt-guard-client/start.bat"))

                # Client clicks one-click Sync -> auto-switches upstream to NAS proxy, probes through NAS, and allows GPT!
                c, cli_snap = await http_api(cli_cfg.ui_port, "POST", "/api/sync-now", {})
                self.assertEqual(c, 200)
                self.assertTrue(cli_snap["server_link"]["connected"])
                self.assertEqual(cli_snap["lock"]["golden_ip"], "198.51.100.88")
                self.assertEqual(cli_snap["config"]["upstream_proxy"], f"http://127.0.0.1:{srv_cfg.proxy_port}")
                self.assertTrue(cli_snap["allowed"])

                # Server peer table must now show WIN-CLIENT-1 via HTTP
                c, srv_snap = await http_api(srv_cfg.ui_port, "GET", "/api/status")
                self.assertEqual(c, 200)
                self.assertEqual(len(srv_snap["peers"]), 1)
                self.assertEqual(srv_snap["peers"][0]["device_name"], "WIN-CLIENT-1")
                self.assertEqual(srv_snap["peers"][0]["source"], "http")

                # Client GPT request goes Client Guard -> NAS Guard -> Line2 -> 200 OK
                code, body = await send_via_proxy(cli_cfg.proxy_port, "chatgpt.com", 443, "/v1")
                self.assertEqual(code, 200)
                self.assertEqual(body, "GPT_OK:chatgpt.com:198.51.100.88")

                # Server activates Global Kill Switch -> Client syncs -> GPT immediately blocked 403!
                c, srv_snap = await http_api(srv_cfg.ui_port, "POST", "/api/kill-switch", {"enabled": True})
                self.assertEqual(c, 200)
                self.assertTrue(srv_snap["lock"]["kill_switch"])

                c, cli_snap = await http_api(cli_cfg.ui_port, "POST", "/api/sync-now", {})
                self.assertEqual(c, 200)
                self.assertFalse(cli_snap["allowed"])
                self.assertEqual(cli_snap["status_code"], "BLOCKED_KILL_SWITCH")

                code, body = await send_via_proxy(cli_cfg.proxy_port, "chatgpt.com", 443, "/v2")
                self.assertEqual(code, 403)
                self.assertIn("紧急熔断", body)
            finally:
                await cli_proxy.stop()
                await cli_web.stop()
                await srv_proxy.stop()
                await srv_web.stop()
                await up_line1.stop()
                await up_line2.stop()


if __name__ == "__main__":
    unittest.main()
