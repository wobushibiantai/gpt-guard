import asyncio
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from gpt_guard.config import Config
from gpt_guard.probe import EgressProber
from gpt_guard.state import GuardState, ProbeResult
from gpt_guard.proxy import GuardProxyServer

class FixedNode(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cfg=Config(fixed_node='SG',pinned_ipv4='203.0.113.35',lan_enabled=False,
                        proxy_host='127.0.0.1',proxy_port=0,upstream_proxy='http://127.0.0.1:19871')
        self.state=GuardState(self.cfg,Path(temp.name)/'state.json')
        self.state.set_lock(self.cfg.pinned_ipv4,'SG')
        self.good()

    def good(self):
        self.state.update_probe(ProbeResult(ok=True,ip=self.cfg.pinned_ipv4,loc='SG',checked_at=time.time()))

    def test_node_and_deadline(self):
        self.assertTrue(self.state.evaluate_access()[0])
        self.state.probe.loc='JP'
        self.assertFalse(self.state.evaluate_access()[0])
        self.good()
        self.state.probe.checked_at-=60
        self.assertFalse(self.state.evaluate_access()[0])
        self.good()
        self.cfg.upstream_proxy='direct'
        self.assertFalse(self.state.evaluate_access()[0])

    def test_missing_heartbeat(self):
        self.cfg.role='client'
        self.assertFalse(self.state.evaluate_access()[0])
        self.state.server_last_sync=time.time()
        self.state.server_connected=True
        self.assertTrue(self.state.evaluate_access()[0])
        self.state.server_last_sync-=10
        self.assertFalse(self.state.evaluate_access()[0])

    async def test_disconnect_and_reject(self):
        async def echo(r,w):
            try:
                while data:=await r.read(20):
                    w.write(data)
                    await w.drain()
            finally:
                w.close()
        backend=await asyncio.start_server(echo,'127.0.0.1',0)
        prober=EgressProber(self.state)
        proxy=GuardProxyServer(self.state,prober)
        await proxy.start()
        async def dial(*args,**kwargs):
            return await asyncio.open_connection('127.0.0.1',backend.sockets[0].getsockname()[1])
        async def connect():
            r,w=await asyncio.open_connection('127.0.0.1',proxy._server.sockets[0].getsockname()[1])
            w.write(b'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n')
            return r,w,await asyncio.wait_for(r.readuntil(b'\r\n\r\n'),1)
        try:
            with patch.object(prober.route,'destination',return_value='1.1.1.1'),patch('gpt_guard.proxy.open_tunnel',dial):
                for mode in ('drift','pause','timeout'):
                    self.good()
                    r,w,head=await connect()
                    self.assertIn(b'200',head)
                    w.write(b'ping')
                    self.assertEqual(await asyncio.wait_for(r.readexactly(4),1),b'ping')
                    if mode=='drift': self.state.update_probe(ProbeResult(ok=True,ip='203.0.113.36',loc='SG',checked_at=time.time()))
                    if mode=='pause': self.state.set_kill_switch(True)
                    if mode=='timeout': self.state.probe.checked_at-=60
                    self.assertEqual(await asyncio.wait_for(r.read(1),1),b'')
                    w.close()
                    r,w,head=await connect()
                    self.assertIn(b'403',head)
                    w.close()
                    self.state.set_kill_switch(False)
        finally:
            await proxy.stop()
            backend.close()
            await backend.wait_closed()
