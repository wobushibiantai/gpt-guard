from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import List

from .state import GuardState

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def generate_pac_script(nas_host: str, proxy_port: int, gpt_domains: List[str]) -> str:
    """
    Generate a PAC (Proxy Auto-Config) script that routes ONLY GPT domains
    through the NAS GPT Guard proxy, while all other traffic goes DIRECT.
    """
    domains_json = json.dumps(gpt_domains, ensure_ascii=False)
    return (
        "// GPT Guard Auto-Generated PAC Script\n"
        f"// Only GPT domains route through {nas_host}:{proxy_port}; all other traffic is DIRECT.\n"
        f"var GPT_DOMAINS = {domains_json};\n"
        f'var GUARD_PROXY = "PROXY {nas_host}:{proxy_port}";\n\n'
        "function FindProxyForURL(url, host) {\n"
        "  host = (host || '').toLowerCase().replace(/\\.+$/, '');\n"
        "  for (var i = 0; i < GPT_DOMAINS.length; i++) {\n"
        "    var d = GPT_DOMAINS[i];\n"
        "    if (host === d || dnsDomainIs(host, '.' + d)) {\n"
        "      return GUARD_PROXY;\n"
        "    }\n"
        "  }\n"
        '  return "DIRECT";\n'
        "}\n"
    )


def generate_connect_pac_bat(pac_url: str, nas_ui_url: str) -> bytes:
    """Zero-Python Windows one-click script to enable GPT-only NAS PAC routing."""
    lines = [
        "@echo off",
        "title GPT Guard - Connect NAS GPT Proxy (PAC)",
        "chcp 65001 >nul",
        f'echo Configuring Windows Auto-Proxy (PAC) to: {pac_url}',
        'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v AutoConfigURL /t REG_SZ /d "'
        + pac_url
        + '" /f >nul',
        'powershell -NoProfile -Command "$sig = \'[DllImport(\\"wininet.dll\\")] public static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);\'; $w = Add-Type -MemberDefinition $sig -Name WinInet -Namespace GPTGuard -PassThru; $w::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null; $w::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null"',
        "echo.",
        "echo [OK] Connected! Only ChatGPT / OpenAI traffic now routes through your NAS Guard.",
        f"echo Dashboard: {nas_ui_url}",
        "echo To disconnect, run disconnect-nas-pac.bat.",
        "pause",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("ascii", errors="replace")


def generate_disconnect_pac_bat() -> bytes:
    """Zero-Python Windows one-click script to remove NAS PAC setting."""
    lines = [
        "@echo off",
        "title GPT Guard - Disconnect NAS PAC",
        "chcp 65001 >nul",
        "echo Removing Windows AutoConfigURL (PAC)...",
        'reg delete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v AutoConfigURL /f >nul 2>nul',
        'powershell -NoProfile -Command "$sig = \'[DllImport(\\"wininet.dll\\")] public static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);\'; $w = Add-Type -MemberDefinition $sig -Name WinInet -Namespace GPTGuard -PassThru; $w::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null; $w::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null"',
        "echo [OK] Disconnected.",
        "pause",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("ascii", errors="replace")


def build_windows_client_zip(state: GuardState, nas_host: str, ui_port: int) -> bytes:
    """
    Dynamically build a pre-configured Windows client zip package in memory.
    Unzip & double-click start.bat -> automatically links to this NAS server,
    syncs Golden IP, and applies the server's forwarding policy.
    """
    cfg = state.config
    server_url = ("https" if cfg.lan_cidr else "http") + f"://{nas_host}:{ui_port}"
    nas_proxy_url = f"http://{nas_host}:{cfg.proxy_port}"

    client_config = {
        "role": "client",
        "proxy_host": "127.0.0.1",
        "proxy_port": 18888,
        "ui_host": "127.0.0.1",
        "ui_port": 18889,
        "server_url": server_url,
        "client_forward_mode": cfg.client_forward_mode,
        "upstream_proxy": nas_proxy_url if cfg.client_forward_mode == "via_nas" else "http://127.0.0.1:7897",
        "room_key": cfg.room_key,
        "lan_port": cfg.lan_port,
        "lan_enabled": not bool(cfg.fixed_node),
        "fixed_node": cfg.fixed_node,
        "pinned_ipv4": cfg.pinned_ipv4,
        "pinned_country": cfg.pinned_country,
        "guard_all": cfg.guard_all,
        "lan_cidr": cfg.lan_cidr,
        "denied_sources": cfg.denied_sources,
        "nas_advertised_host": nas_host,
        "nas_certificate": cfg.nas_certificate,
        "static_peers": [f"{nas_host}:{cfg.lan_port}"],
        "probe_interval_sec": cfg.probe_interval_sec,
        "allow_when_unlocked": cfg.allow_when_unlocked,
        "coordinator_only": False,
        "gpt_domains": list(cfg.gpt_domains),
    }

    client_state = {
        "lock": state.lock.to_dict(),
    }

    start_bat = "\r\n".join(
        [
            "@echo off",
            "title GPT Guard Client",
            "chcp 65001 >nul",
            'cd /d "%~dp0"',
            f"echo Starting GPT Guard Client (NAS Server: {server_url})...",
            "python -u main.py --role client --open-ui",
            "if %errorlevel% neq 0 (",
            "    echo.",
            "    echo [ERROR] Python 3.11+ is required. Download from https://www.python.org/downloads/",
            "    pause",
            ")",
        ]
    ) + "\r\n"

    buf = io.BytesIO()
    pkg_dir = PROJECT_ROOT / "gpt_guard"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        root = "gpt-guard-client"
        # Copy Python package files + UI
        for p in sorted(pkg_dir.iterdir()):
            if p.is_file() and p.suffix in (".py", ".html"):
                zf.write(p, f"{root}/gpt_guard/{p.name}")
        zf.write(PROJECT_ROOT / "main.py", f"{root}/main.py")
        zf.writestr(f"{root}/start.bat", start_bat.encode("ascii", errors="replace"))
        zf.writestr(
            f"{root}/data/config.json",
            (json.dumps(client_config, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        )
        zf.writestr(
            f"{root}/data/state.json",
            (json.dumps(client_state, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        )
        if cfg.lan_cidr:
            rules = ["DOMAIN-SUFFIX,"+domain+",ChatGPT-Guard" for domain in cfg.gpt_domains]
            script = ("function main(config) {\n"
                      "  config.proxies = (config.proxies || []).filter(p => p.name !== 'ChatGPT-Guard');\n"
                      "  config.proxies.unshift({name:'ChatGPT-Guard', type:'http', server:'127.0.0.1', port:18888});\n"
                      "  const fixed = "+json.dumps(rules)+";\n"
                      "  config.rules = [...fixed, ...(config.rules || []).filter(r => !fixed.includes(r))];\n"
                      "  return config;\n}\n")
            zf.writestr(f"{root}/Clash-ChatGPT.js",script.encode("utf-8"))
            for p in (PROJECT_ROOT/"windows").iterdir():
                if p.is_file():
                    zf.write(p,f"{root}/{p.name}")
        else:
            zf.writestr(f"{root}/使用说明.txt", "运行 start.bat 查看状态。".encode("utf-8"))

    return buf.getvalue()
