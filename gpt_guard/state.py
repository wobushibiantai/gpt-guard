from __future__ import annotations

import json
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Deque, Dict, List, Optional, Tuple

from .config import Config


@dataclass
class LockState:
    golden_ip: Optional[str] = None
    golden_loc: str = ""
    version: int = 0
    locked_by: str = ""
    updated_at: float = 0.0
    kill_switch: bool = False
    forward_mode: str = "via_nas"

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "LockState":
        return cls(
            golden_ip=data.get("golden_ip") or None,
            golden_loc=str(data.get("golden_loc", "")),
            version=int(data.get("version", 0)),
            locked_by=str(data.get("locked_by", "")),
            updated_at=float(data.get("updated_at", 0.0)),
            kill_switch=bool(data.get("kill_switch", False)),
            forward_mode=str(data.get("forward_mode", "via_nas")),
        )


@dataclass
class ProbeResult:
    ok: bool = False
    ip: Optional[str] = None
    loc: str = ""
    colo: str = ""
    error: str = ""
    checked_at: float = 0.0
    latency_ms: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PeerInfo:
    device_id: str
    device_name: str
    lan_ip: str
    current_ip: Optional[str]
    current_loc: str
    status: str
    blocked_count: int
    allowed_count: int
    coordinator_only: bool
    last_seen: float
    lock_version: int
    role: str = "client"
    forward_mode: str = "via_nas"
    source: str = "udp"

    def to_dict(self, now: Optional[float] = None) -> dict:
        now = now or time.time()
        data = asdict(self)
        data["age_sec"] = round(max(0.0, now - self.last_seen), 1)
        data["online"] = (now - self.last_seen) <= 18.0
        return data


@dataclass
class EventItem:
    ts: float
    level: str  # "block" | "allow" | "info" | "warn"
    target: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


class GuardState:
    def __init__(self, config: Config, state_path: Path):
        self.config = config
        self.state_path = state_path
        self.device_id: str = self._load_or_create_device_id()
        self.lock: LockState = LockState(forward_mode=config.client_forward_mode)
        self.probe: ProbeResult = ProbeResult()
        self.peers: Dict[str, PeerInfo] = {}
        self.events: Deque[EventItem] = deque(maxlen=200)
        self.blocked_count: int = 0
        self.allowed_count: int = 0
        self.passthrough_count: int = 0
        # Client-side server connection status
        self.server_connected: bool = False
        self.server_last_sync: float = 0.0
        self.server_error: str = ""
        self.server_proxy_port: int = 18888
        self._load_persisted_state()
        self.fixed_upstream = config.upstream_proxy
        self.tunnels = set()

    def enforce(self):
        if self.config.fixed_node and not self.evaluate_access()[0]:
            for writer in tuple(self.tunnels):
                writer.close()
            self.tunnels.clear()

    def _load_or_create_device_id(self) -> str:
        if self.state_path.exists():
            try:
                raw = json.loads(self.state_path.read_text(encoding="utf-8"))
                if raw.get("device_id"):
                    return str(raw["device_id"])
            except Exception:
                pass
        return uuid.uuid4().hex[:12]

    def _load_persisted_state(self) -> None:
        if not self.state_path.exists():
            self.persist()
            return
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            if "lock" in raw and isinstance(raw["lock"], dict):
                self.lock = LockState.from_dict(raw["lock"])
        except Exception:
            pass

    def persist(self) -> None:
        if hasattr(self, "tunnels"):
            self.enforce()
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "device_id": self.device_id,
            "lock": self.lock.to_dict(),
        }
        self.state_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    def add_event(self, level: str, target: str, message: str) -> None:
        self.events.appendleft(
            EventItem(ts=time.time(), level=level, target=target, message=message)
        )

    def next_version(self) -> int:
        now_ms = int(time.time() * 1000)
        return max(now_ms, self.lock.version + 1)

    def set_lock(
        self,
        golden_ip: Optional[str],
        golden_loc: str = "",
        locked_by: Optional[str] = None,
        kill_switch: Optional[bool] = None,
        forward_mode: Optional[str] = None,
    ) -> LockState:
        self.lock = LockState(
            golden_ip=golden_ip.strip() if golden_ip else None,
            golden_loc=golden_loc.strip(),
            version=self.next_version(),
            locked_by=locked_by or self.config.device_name,
            updated_at=time.time(),
            kill_switch=self.lock.kill_switch if kill_switch is None else bool(kill_switch),
            forward_mode=forward_mode or self.config.client_forward_mode,
        )
        self.persist()
        if self.lock.golden_ip:
            self.add_event(
                "info",
                "LOCK",
                f"已锁定全网基准 IP: {self.lock.golden_ip}"
                + (f" ({self.lock.golden_loc})" if self.lock.golden_loc else "")
                + f" · 操作者: {self.lock.locked_by}",
            )
        else:
            self.add_event(
                "warn",
                "UNLOCK",
                f"已解除全网 IP 锁定 · 操作者: {self.lock.locked_by}",
            )
        return self.lock

    def set_kill_switch(self, enabled: bool, operator: Optional[str] = None) -> LockState:
        self.lock = LockState(
            golden_ip=self.lock.golden_ip,
            golden_loc=self.lock.golden_loc,
            version=self.next_version(),
            locked_by=operator or self.config.device_name,
            updated_at=time.time(),
            kill_switch=bool(enabled),
            forward_mode=self.config.client_forward_mode,
        )
        self.persist()
        self.add_event(
            "warn" if enabled else "info",
            "KILL-SWITCH",
            "已开启全网紧急熔断（所有 GPT 流量强制拦截）" if enabled else "已关闭全网紧急熔断（恢复正常 IP 校验）",
        )
        return self.lock

    def bump_sync_version(self) -> LockState:
        self.lock = LockState(
            golden_ip=self.lock.golden_ip,
            golden_loc=self.lock.golden_loc,
            version=self.next_version(),
            locked_by=self.lock.locked_by or self.config.device_name,
            updated_at=time.time(),
            kill_switch=self.lock.kill_switch,
            forward_mode=self.config.client_forward_mode,
        )
        self.persist()
        return self.lock

    def merge_remote_lock(self, remote_lock: LockState, source_name: str, force: bool = False) -> bool:
        """Accept remote lock if its version is strictly newer (or forced from authoritative server)."""
        if not force and remote_lock.version <= self.lock.version:
            return False
        if (
            remote_lock.version == self.lock.version
            and remote_lock.golden_ip == self.lock.golden_ip
            and remote_lock.kill_switch == self.lock.kill_switch
            and remote_lock.forward_mode == self.lock.forward_mode
        ):
            return False
        prev_ip = self.lock.golden_ip
        prev_ks = self.lock.kill_switch
        self.lock = remote_lock
        self.persist()
        if remote_lock.golden_ip != prev_ip:
            if remote_lock.golden_ip:
                self.add_event(
                    "info",
                    "SYNC",
                    f"同步来自 [{source_name}] 的全网基准 IP: {remote_lock.golden_ip}"
                    + (f" ({remote_lock.golden_loc})" if remote_lock.golden_loc else ""),
                )
            else:
                self.add_event(
                    "warn",
                    "SYNC",
                    f"同步来自 [{source_name}] 的解锁指令（当前未锁定基准 IP）",
                )
        if remote_lock.kill_switch != prev_ks:
            self.add_event(
                "warn" if remote_lock.kill_switch else "info",
                "SYNC",
                f"同步来自 [{source_name}] 的总熔断状态: {'已开启阻断' if remote_lock.kill_switch else '已恢复'}",
            )
        return True

    def update_probe(self, result: ProbeResult) -> None:
        prev_ip = self.probe.ip
        prev_ok = self.probe.ok
        self.probe = result
        self.enforce()
        if result.ok and result.ip != prev_ip:
            self.add_event(
                "info",
                "PROBE",
                f"检测到当前 GPT 出口 IP: {result.ip}"
                + (f" ({result.loc}/{result.colo})" if result.loc else ""),
            )
        elif not result.ok and (prev_ok or result.checked_at == 0):
            self.add_event(
                "warn",
                "PROBE",
                f"出口 IP 检测失败: {result.error}",
            )

    def probe_is_stale(self) -> bool:
        if self.probe.checked_at <= 0:
            return True
        if self.config.fixed_node:
            return not 0 <= time.time() - self.probe.checked_at <= self.config.probe_interval_sec + self.config.probe_timeout_sec + 1
        max_age = max(self.config.probe_interval_sec * 2.5, 10.0)
        return (time.time() - self.probe.checked_at) > max_age

    def evaluate_access(self) -> Tuple[bool, str, str]:
        """
        Return (allowed, status_code, human_reason).
        """
        if self.config.coordinator_only:
            return False, "COORDINATOR", "仅作为局域网协调节点运行（未开启代理转发）"

        if self.lock.kill_switch:
            return False, "BLOCKED_KILL_SWITCH", "服务端已开启全网紧急熔断，所有 GPT 流量强制拦截"

        cfg = self.config
        if cfg.fixed_node:
            if cfg.upstream_proxy != self.fixed_upstream or cfg.client_forward_mode != "via_nas":
                return False, "BLOCKED_ROUTE", "上游线路已改变"
            if cfg.role == "client" and (not self.server_connected or not 0 <= time.time()-self.server_last_sync <= 9):
                return False, "BLOCKED_OFFLINE", "与 NAS 失去联系"
            if self.lock.golden_ip != cfg.pinned_ipv4 or not cfg.pinned_ipv4:
                return False, "BLOCKED_POLICY", "基准 IP 与本地配置不一致"
            if self.probe.ok and self.probe_is_stale():
                return False, "BLOCKED_STALE", "出口检测已过期"
            if self.probe.ok and self.probe.loc != cfg.pinned_country:
                return False, "BLOCKED_REGION", "出口地区不符"
        if not self.probe.ok or not self.probe.ip:
            err = self.probe.error or "尚未完成出口 IP 检测"
            return False, "BLOCKED_PROBE_FAIL", f"无法确认当前 GPT 出口 IP（{err}），已熔断拦截"

        if not self.lock.golden_ip:
            if self.config.allow_when_unlocked:
                return True, "ALLOW", f"当前未设置全网锁（宽松模式放行: {self.probe.ip}）"
            return (
                False,
                "BLOCKED_UNLOCKED",
                f"尚未锁定全网基准 IP（当前出口: {self.probe.ip}），请先在服务端面板锁定",
            )

        if self.probe.ip == self.lock.golden_ip:
            return True, "ALLOW", f"出口 IP 一致（{self.probe.ip}），允许放行"

        return (
            False,
            "BLOCKED_MISMATCH",
            f"出口 IP 不一致！当前为 {self.probe.ip}，全网锁定为 {self.lock.golden_ip}，已熔断阻断",
        )

    def update_peer(self, peer: PeerInfo) -> None:
        if peer.device_id == self.device_id:
            return
        self.peers[peer.device_id] = peer

    def prune_stale_peers(self, max_age_sec: float = 180.0) -> None:
        now = time.time()
        expired = [k for k, v in self.peers.items() if (now - v.last_seen) > max_age_sec]
        for k in expired:
            del self.peers[k]

    def snapshot(self) -> dict:
        now = time.time()
        allowed, status_code, reason = self.evaluate_access()
        self.prune_stale_peers()
        peers_list: List[dict] = sorted(
            [p.to_dict(now) for p in self.peers.values()],
            key=lambda x: (not x["online"], x["device_name"].lower()),
        )
        return {
            "role": self.config.role,
            "device_id": self.device_id,
            "device_name": self.config.device_name,
            "allowed": allowed,
            "status_code": status_code,
            "reason": reason,
            "probe": self.probe.to_dict(),
            "lock": self.lock.to_dict(),
            "stats": {
                "blocked": self.blocked_count,
                "allowed": self.allowed_count,
                "passthrough": self.passthrough_count,
            },
            "server_link": {
                "server_url": self.config.server_url,
                "connected": self.server_connected,
                "last_sync": self.server_last_sync,
                "error": self.server_error,
                "server_proxy_port": self.server_proxy_port,
            },
            "peers": peers_list,
            "events": [e.to_dict() for e in self.events],
            "config": {
                "role": self.config.role,
                "device_name": self.config.device_name,
                "proxy_host": self.config.proxy_host,
                "proxy_port": self.config.proxy_port,
                "ui_host": self.config.ui_host,
                "ui_port": self.config.ui_port,
                "upstream_proxy": self.config.upstream_proxy,
                "upstream_presets": self.config.upstream_presets,
                "client_forward_mode": self.config.client_forward_mode,
                "server_url": self.config.server_url,
                "nas_advertised_host": self.config.nas_advertised_host,
                "has_admin_token": bool(self.config.admin_token),
                "lan_cidr": self.config.lan_cidr,
                "fixed_node": self.config.fixed_node,
                "guard_all": self.config.guard_all,
                "pinned_ipv4": self.config.pinned_ipv4,
                "lan_port": self.config.lan_port,
                "lan_enabled": self.config.lan_enabled,
                "static_peers": self.config.static_peers,
                "probe_interval_sec": self.config.probe_interval_sec,
                "allow_when_unlocked": self.config.allow_when_unlocked,
                "coordinator_only": self.config.coordinator_only,
                "gpt_domains": self.config.gpt_domains,
            },
            "server_time": now,
        }
