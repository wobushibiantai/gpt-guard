from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import socket
import time
from typing import List, Optional, Set, Tuple

from .state import GuardState, LockState, PeerInfo


def _get_local_broadcast_targets(lan_port: int, static_peers: List[str]) -> List[Tuple[str, int]]:
    targets: Set[Tuple[str, int]] = {("255.255.255.255", lan_port)}

    # Best-effort detect local IPv4 addresses and add /24 broadcast fallbacks
    try:
        hostname = socket.gethostname()
        _, _, ips = socket.gethostbyname_ex(hostname)
        for ip_str in ips:
            try:
                ip_obj = ipaddress.IPv4Address(ip_str)
                if ip_obj.is_loopback or ip_obj.is_link_local:
                    continue
                net = ipaddress.IPv4Network(f"{ip_str}/24", strict=False)
                targets.add((str(net.broadcast_address), lan_port))
            except ValueError:
                continue
    except OSError:
        pass

    # Also detect default outbound interface IP
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            out_ip = s.getsockname()[0]
            ip_obj = ipaddress.IPv4Address(out_ip)
            if not ip_obj.is_loopback:
                net = ipaddress.IPv4Network(f"{out_ip}/24", strict=False)
                targets.add((str(net.broadcast_address), lan_port))
    except OSError:
        pass

    # Add user-configured static peers (host or host:port)
    for raw in static_peers:
        entry = raw.strip()
        if not entry:
            continue
        if ":" in entry:
            host, port_s = entry.rsplit(":", 1)
            try:
                targets.add((host.strip(), int(port_s)))
            except ValueError:
                continue
        else:
            targets.add((entry, lan_port))

    return list(targets)


def _sign(payload_bytes: bytes, room_key: str) -> str:
    return hmac.new(room_key.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()


class _LanUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, sync: "LanSyncService"):
        self.sync = sync

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self.sync.handle_packet(data, addr)

    def error_received(self, exc: Exception) -> None:
        pass


class LanSyncService:
    """
    Zero-config LAN P2P sync using signed UDP broadcast + optional static peers.
    Converges all devices in the same room_key to the newest LockState version.
    """

    def __init__(self, state: GuardState, bind_host: str = "0.0.0.0"):
        self.state = state
        self.bind_host = bind_host
        self._transport: Optional[asyncio.DatagramTransport] = None
        self._recv_sock: Optional[socket.socket] = None
        self._send_sock: Optional[socket.socket] = None
        self._stop_event = asyncio.Event()
        self._heartbeat_interval = 3.0

    async def start(self) -> None:
        if not self.state.config.lan_enabled:
            return
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind((self.bind_host, self.state.config.lan_port))
        except OSError as exc:
            sock.close()
            self.state.add_event(
                "warn",
                "LAN",
                f"UDP 端口 {self.state.config.lan_port} 绑定失败（{exc}），将以仅发送模式运行",
            )
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind((self.bind_host, 0))

        sock.setblocking(False)
        self._recv_sock = sock
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: _LanUDPProtocol(self), sock=sock
        )

        # Dedicated UDP socket for reliable per-target sends on Windows ProactorEventLoop
        send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        send_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        send_sock.setblocking(False)
        self._send_sock = send_sock

        self.state.add_event(
            "info",
            "LAN",
            f"局域网联机已启动（UDP:{self.state.config.lan_port}）",
        )

    def _build_packet(self, msg_type: str = "heartbeat") -> bytes:
        _, status_code, _ = self.state.evaluate_access()
        payload = {
            "v": 2,
            "type": msg_type,
            "role": self.state.config.role,
            "forward_mode": self.state.config.client_forward_mode,
            "device_id": self.state.device_id,
            "device_name": self.state.config.device_name,
            "listen_port": self.state.config.lan_port,
            "current_ip": self.state.probe.ip if self.state.probe.ok else None,
            "current_loc": self.state.probe.loc if self.state.probe.ok else "",
            "status": status_code,
            "blocked_count": self.state.blocked_count,
            "allowed_count": self.state.allowed_count,
            "coordinator_only": self.state.config.coordinator_only,
            "lock": self.state.lock.to_dict(),
            "ts": time.time(),
        }
        body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        sig = _sign(body_bytes, self.state.config.room_key)
        envelope = {
            "p": body_bytes.decode("utf-8"),
            "s": sig,
        }
        return json.dumps(envelope, separators=(",", ":")).encode("utf-8")

    def _send_packet(self, packet: bytes, target: Tuple[str, int]) -> None:
        if self._send_sock is None:
            return
        try:
            self._send_sock.sendto(packet, target)
        except OSError:
            pass

    def broadcast_now(self, msg_type: str = "heartbeat") -> None:
        if not self._send_sock or not self.state.config.lan_enabled:
            return
        packet = self._build_packet(msg_type=msg_type)
        if self.bind_host == "127.0.0.1":
            targets = []
            for raw in self.state.config.static_peers:
                entry = raw.strip()
                if ":" in entry:
                    h, p = entry.rsplit(":", 1)
                    try:
                        targets.append((h.strip(), int(p)))
                    except ValueError:
                        pass
                elif entry:
                    targets.append((entry, self.state.config.lan_port))
        else:
            targets = _get_local_broadcast_targets(
                self.state.config.lan_port,
                self.state.config.static_peers,
            )
        for target in targets:
            self._send_packet(packet, target)

    async def broadcast_burst(self, msg_type: str = "lock_update", times: int = 3) -> None:
        for i in range(times):
            self.broadcast_now(msg_type=msg_type)
            if i + 1 < times:
                await asyncio.sleep(0.15)

    def handle_packet(self, data: bytes, addr: Tuple[str, int]) -> None:
        if not self.state.config.lan_enabled:
            return
        try:
            envelope = json.loads(data.decode("utf-8"))
            body_str = envelope["p"]
            sig = envelope["s"]
            expected = _sign(body_str.encode("utf-8"), self.state.config.room_key)
            if not hmac.compare_digest(sig, expected):
                return
            payload = json.loads(body_str)
        except Exception:
            return

        sender_id = str(payload.get("device_id", ""))
        if not sender_id or sender_id == self.state.device_id:
            return

        sender_name = str(payload.get("device_name", addr[0]))
        remote_lock_data = payload.get("lock")
        remote_lock = LockState.from_dict(remote_lock_data) if isinstance(remote_lock_data, dict) else LockState()

        peer = PeerInfo(
            device_id=sender_id,
            device_name=sender_name,
            lan_ip=addr[0],
            current_ip=payload.get("current_ip"),
            current_loc=str(payload.get("current_loc", "")),
            status=str(payload.get("status", "UNKNOWN")),
            blocked_count=int(payload.get("blocked_count", 0)),
            allowed_count=int(payload.get("allowed_count", 0)),
            coordinator_only=bool(payload.get("coordinator_only", False)),
            last_seen=time.time(),
            lock_version=remote_lock.version,
            role=str(payload.get("role", "client")),
            forward_mode=str(payload.get("forward_mode", "via_nas")),
            source="udp",
        )
        self.state.update_peer(peer)

        # Version convergence: newer lock state always wins.
        remote_port = int(payload.get("listen_port", self.state.config.lan_port))
        if remote_lock.version > self.state.lock.version:
            self.state.merge_remote_lock(remote_lock, sender_name)
        elif self.state.lock.version > remote_lock.version:
            # Help the outdated peer catch up immediately via unicast.
            self._send_packet(self._build_packet("lock_sync"), (addr[0], remote_port))

    async def run_forever(self) -> None:
        if not self.state.config.lan_enabled:
            return
        await self.start()
        while not self._stop_event.is_set():
            self.broadcast_now("heartbeat")
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._heartbeat_interval)
            except asyncio.TimeoutError:
                pass

    def stop(self) -> None:
        self._stop_event.set()
        if self._transport:
            self._transport.close()
            self._transport = None
        if self._send_sock:
            try:
                self._send_sock.close()
            except OSError:
                pass
            self._send_sock = None
