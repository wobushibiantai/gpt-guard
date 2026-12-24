"""Start a separate Chromium profile. No system proxy or firewall changes."""
import base64
import os
from pathlib import Path
import subprocess
import sys

from .config import DEFAULT_GPT_DOMAINS
from .packager import generate_pac_script


def browser_arguments(port,profile):
    script = generate_pac_script('127.0.0.1',port,DEFAULT_GPT_DOMAINS)
    embedded = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return [f'--user-data-dir={profile}',
            '--proxy-pac-url=data:application/x-ns-proxy-autoconfig;base64,'+embedded,
            '--no-first-run','--no-default-browser-check','--disable-quic',
            '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
            '--app=https://chatgpt.com/']


def open_chat(state):
    cfg=state.config
    if sys.platform!='win32' or cfg.role!='client' or cfg.proxy_host!='127.0.0.1':
        raise RuntimeError('请从 Windows 客户端打开专用窗口')
    if not state.evaluate_access()[0]:
        raise RuntimeError('当前无法验证指定出口，请检查 NAS 和局域网')
    if cfg.gpt_domains != DEFAULT_GPT_DOMAINS or cfg.guard_all:
        raise RuntimeError('分流规则不一致，请重新下载客户端')
    for suffix in ('Microsoft/Edge/Application/msedge.exe','Google/Chrome/Application/chrome.exe'):
        for var in ('PROGRAMFILES(X86)','PROGRAMFILES','LOCALAPPDATA'):
            if not os.environ.get(var):
                continue
            exe=Path(os.environ[var])/suffix
            if exe.is_file():
                profile=Path(os.environ['LOCALAPPDATA'])/'GPTGuard-ChatOnly'/'Browser'
                profile.mkdir(parents=True,exist_ok=True)
                subprocess.Popen([str(exe),*browser_arguments(cfg.proxy_port,profile)])
                return
    raise RuntimeError('未找到 Microsoft Edge 或 Google Chrome')
