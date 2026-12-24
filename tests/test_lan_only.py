import asyncio
import io
import json
import ssl
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from gpt_guard.config import Config
from gpt_guard.trusted_lan import allowed_peer, client_context
from gpt_guard.sync_client import ServerSyncClient
from gpt_guard.state import GuardState, ProbeResult
from gpt_guard.packager import build_windows_client_zip
from gpt_guard.upstream import open_tunnel, UpstreamError
from gpt_guard.probe import EgressProber
from gpt_guard.lan import LanSyncService
from gpt_guard.winproxy import WindowsProxyManager
from gpt_guard.web import WebDashboardServer
from prepare import make_cert

class TestLanOnly(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.cfg=Config(role='server',lan_cidr="192.0.2.0/24",nas_advertised_host="192.0.2.10",
                        denied_sources=['192.0.2.1'],fixed_node='SG',pinned_ipv4='203.0.113.35',
                        guard_all=False, admin_token='test-only-not-for-clients',room_key='test-room',lan_enabled=False,
                        upstream_proxy='http://127.0.0.1:19871')
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)
        self.state=GuardState(self.cfg,self.path/'state.json')
        self.state.set_lock(self.cfg.pinned_ipv4,'SG')
        self.state.update_probe(ProbeResult(ok=True,ip=self.cfg.pinned_ipv4,loc='SG',checked_at=time.time()))

    def test_allowlist(self):
        for address in ['192.0.2.0','192.0.2.255','192.0.2.10','192.0.2.1','198.51.100.29',
                        '203.0.113.25','::1','::ffff:192.0.2.60','not-an-address']:
            self.assertFalse(allowed_peer(self.cfg,address),address)
        self.assertTrue(allowed_peer(self.cfg,'192.0.2.137'))

    async def test_authentication(self):
        # Only the physical NIC filter is replaced by a loopback test listener.
        host='127.0.0.1'
        self.cfg.nas_advertised_host=host
        pem,key,_=make_cert(host)
        self.cfg.nas_certificate=pem
        for name,data in [('nas.crt',pem),('nas.key',key)]:
            (self.path/name).write_text(data,'utf8')
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.path/'nas.crt',self.path/'nas.key')
        prober=EgressProber(self.state)
        web=WebDashboardServer(self.state,prober,LanSyncService(self.state),
              WindowsProxyManager(self.path/'backup.json'), self.path/'config.json')
        async def accept(reader,writer):
            try:
                header=await reader.readuntil(b'\r\n\r\n')
                if header.startswith(b'CONNECT'):
                    writer.write(b'HTTP/1.1 200 OK\r\n\r\n')
                    await writer.drain()
            except Exception:
                pass
            finally: writer.close()
        async with await asyncio.start_server(web._handle_client,host,0,ssl=ctx) as w, \
                   await asyncio.start_server(accept,host,0,ssl=ctx) as p:
            self.cfg.ui_port=w.sockets[0].getsockname()[1]
            self.cfg.proxy_port=p.sockets[0].getsockname()[1]
            data=build_windows_client_zip(self.state,host,self.cfg.ui_port)
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                self.assertIsNone(z.testzip())
                for name in z.namelist():
                    self.assertNotIn(self.cfg.admin_token.encode(),z.read(name))
                    self.assertNotIn(key.encode(),z.read(name))
                self.assertIn('gpt-guard-client/Clash-ChatGPT.js',z.namelist())
                self.assertFalse(any(name.endswith('.ps1') or 'Lock.bat' in name for name in z.namelist()))
                cli=Config(**json.loads(z.read('gpt-guard-client/data/config.json')))
            c=GuardState(cli,self.path/'testclient.json')
            sync=ServerSyncClient(c,EgressProber(c),self.path/'config-client.json')
            self.assertFalse(await sync.sync_once())
            with patch('gpt_guard.trusted_lan.check_origin'):
                self.assertTrue(await sync.sync_once(), c.server_error)
                r,writer=await open_tunnel(cli.upstream_proxy,'chatgpt.com',443,tls=client_context(cli))
                writer.close()
                cli.nas_certificate=make_cert(host)[0]
                self.assertFalse(await sync.sync_once())
                self.assertFalse(c.server_connected)
                with self.assertRaises(UpstreamError):
                    await open_tunnel(cli.upstream_proxy,'chatgpt.com',443,tls=client_context(cli))
