import tempfile
import unittest
import time
from pathlib import Path
from gpt_guard.config import Config
from gpt_guard.state import GuardState,ProbeResult
from gpt_guard.proxy import GuardProxyServer
from gpt_guard.probe import EgressProber
from gpt_guard.chat_window import browser_arguments
import base64

class ChatScope(unittest.IsolatedAsyncioTestCase):
    def test_specific_domains(self):
        cfg=Config(upstream_proxy="http://127.0.0.1:19871")
        for host in ("ChatGPT.com.","auth.openai.com","chat.openai.com","files.oaiusercontent.com","cdn.oaistatic.com","www.chatgpt.com"):
            self.assertTrue(cfg.matches_gpt_domain(host),host)
        for host in ("api.openai.com","openai.com","platform.openai.com","chatgpt.com.example.com","notchatgpt.com","sora.com","auth0.com","example.com"):
            self.assertFalse(cfg.matches_gpt_domain(host),host)
        pac=next(x for x in browser_arguments(18888,"test") if x.startswith("--proxy-pac-url="))
        policy=base64.b64decode(pac.split(",",1)[1]).decode()
        self.assertIn('PROXY 127.0.0.1:18888"',policy)
        self.assertNotIn('; DIRECT',policy)
        self.assertNotIn("api.openai.com",policy)

    async def test_locked_endpoint_only_accepts_chat_hosts(self):
        cfg=Config(fixed_node="SG",guard_all=False,pinned_ipv4="203.0.113.35",
                   upstream_proxy="http://127.0.0.1:19871")
        with tempfile.TemporaryDirectory() as td:
            state=GuardState(cfg,Path(td)/'state.json')
            state.set_lock(cfg.pinned_ipv4,'SG')
            state.update_probe(ProbeResult(ok=True,ip=cfg.pinned_ipv4,loc='SG',checked_at=time.time()))
            proxy=GuardProxyServer(state,EgressProber(state))
            self.assertTrue((await proxy._check_gpt_allowed('chatgpt.com',443))[0])
            self.assertFalse((await proxy._check_gpt_allowed('example.com',443))[0])
            self.assertFalse((await proxy._check_gpt_allowed('api.openai.com',443))[0])
            state.set_kill_switch(True)
            self.assertFalse((await proxy._check_gpt_allowed('chatgpt.com',443))[0])
