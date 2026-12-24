from __future__ import annotations

import json
import socket
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List

DEFAULT_GPT_DOMAINS: List[str] = [
    "chatgpt.com", "chat.com", "chat.openai.com", "auth.openai.com",
    "auth0.openai.com", "oaistatic.com", "oaiusercontent.com",
    "chatgpt.livekit.cloud",
]

COMMON_UPSTREAM_CANDIDATES = [
    ("http", "127.0.0.1", 7897),   # Clash Verge Rev / Mihomo Party
    ("http", "127.0.0.1", 7890),   # Clash / Mihomo
    ("http", "127.0.0.1", 10809),  # v2rayN HTTP
    ("socks5", "127.0.0.1", 10808),  # v2rayN SOCKS5
    ("http", "127.0.0.1", 2080),   # Nekoray / sing-box
    ("http", "127.0.0.1", 1080),   # Generic
]


def detect_local_upstream() -> str:
    """Best-effort scan for a running local proxy port."""
    for scheme, host, port in COMMON_UPSTREAM_CANDIDATES:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.15)
            try:
                if s.connect_ex((host, port)) == 0:
                    return f"{scheme}://{host}:{port}"
            except OSError:
                continue
    return "http://127.0.0.1:7890"


@dataclass
class Config:
    # Role: "server" (NAS / LAN hub) or "client" (Windows / workstation)
    role: str = "server"
    fixed_node: str = ""
    pinned_ipv4: str = ""
    pinned_country: str = "SG"
    guard_all: bool = True
    lan_cidr: str = ""
    management_ips: List[str] = field(default_factory=list)
    denied_sources: List[str] = field(default_factory=list)
    nas_certificate: str = ""
    device_name: str = field(default_factory=socket.gethostname)

    # Guard proxy listener (server defaults to 0.0.0.0 for LAN sharing, client to 127.0.0.1)
    proxy_host: str = "0.0.0.0"
    proxy_port: int = 18888

    # Web dashboard listener
    ui_host: str = "0.0.0.0"
    ui_port: int = 18889

    # Upstream proxy used by this instance (server forwards LAN GPT traffic here; client uses it in local_upstream mode)
    upstream_proxy: str = field(default_factory=detect_local_upstream)
    upstream_presets: List[Dict[str, str]] = field(default_factory=list)

    # Server-controlled policy for clients:
    # - "via_nas": clients route GPT traffic through NAS guard proxy (single unified exit, zero IP drift)
    # - "local_upstream": clients use their own local upstream proxy, guarded by server's Golden IP lock
    client_forward_mode: str = "via_nas"

    # Client-only: URL of the NAS server dashboard, e.g. "http://192.0.2.10:18889"
    server_url: str = ""

    # Optional override for NAS LAN IP used in generated PAC/downloads (blank = auto-detect from browser Host header)
    nas_advertised_host: str = ""

    # Optional admin token for modifying server settings/locks (blank = open on LAN)
    admin_token: str = ""

    # LAN UDP sync settings
    room_key: str = ""
    lan_port: int = 18890
    lan_enabled: bool = True
    static_peers: List[str] = field(default_factory=list)

    # Egress probe settings
    probe_interval_sec: int = 20
    probe_timeout_sec: int = 8
    probe_host: str = "chatgpt.com"
    probe_path: str = "/cdn-cgi/trace"
    probe_port: int = 443
    probe_use_tls: bool = True

    # Strict mode blocks GPT traffic until Golden IP is locked and matched
    allow_when_unlocked: bool = False
    # If True, only act as LAN coordinator/web hub without proxy forwarding or probing
    coordinator_only: bool = False

    gpt_domains: List[str] = field(default_factory=lambda: list(DEFAULT_GPT_DOMAINS))

    @classmethod
    def load(cls, path: Path) -> "Config":
        if not path.exists():
            cfg = cls()
            cfg.save(path)
            return cfg
        raw = json.loads(path.read_text(encoding="utf-8"))
        defaults = asdict(cls())
        defaults.update(raw)
        valid_fields = {f for f in cls.__dataclass_fields__}
        filtered = {k: v for k, v in defaults.items() if k in valid_fields}
        return cls(**filtered)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(asdict(self), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    def matches_gpt_domain(self, host: str) -> bool:
        h = host.strip().lower().rstrip(".")
        if not h:
            return False
        for domain in self.gpt_domains:
            d = domain.strip().lower().lstrip(".")
            if not d:
                continue
            if h == d or h.endswith("." + d):
                return True
        return False
