"""Bind the NAS services to the physical LAN. Clients trust only this NAS certificate."""
import asyncio
import ipaddress
import socket
import ssl
import struct
from pathlib import Path

def allowed_peer(cfg, address):
    if not cfg.lan_cidr:
        return True
    try:
        subnet = ipaddress.ip_network(cfg.lan_cidr)
        ip = ipaddress.ip_address(address)
        return (ip.version == 4 and ip in subnet and
                ip not in (subnet.network_address, subnet.broadcast_address) and
                str(ip) not in {cfg.nas_advertised_host, *cfg.denied_sources, *cfg.management_ips})
    except ValueError:
        return False

def check_origin(cfg):
    if cfg.lan_cidr and cfg.role == "client":
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.connect((cfg.nas_advertised_host, cfg.ui_port))
            if not allowed_peer(cfg,sock.getsockname()[0]):
                raise OSError("当前设备不在指定的局域网")

def client_context(cfg):
    if cfg.role != "client" or not cfg.lan_cidr:
        return None
    check_origin(cfg)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=cfg.nas_certificate)
    return context

def lan_device(cfg):
    import fcntl
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _,device in socket.if_nameindex():
            if device.startswith(("wg","tun","tap","tailscale","zt","docker","veth","lo")):
                continue
            try:
                req = struct.pack("256s",device.encode()[:15])
                addr = socket.inet_ntoa(fcntl.ioctl(sock,0x8915,req)[20:24])
                mask = socket.inet_ntoa(fcntl.ioctl(sock,0x891b,req)[20:24])
            except OSError:
                continue
            if addr == cfg.nas_advertised_host and str(ipaddress.ip_network((addr,mask),strict=False)) == cfg.lan_cidr:
                return device
    raise RuntimeError("找不到匹配的 NAS 局域网地址和子网掩码，不启动转发")

async def listen(cfg, handler, host, port, folder):
    if cfg.role != "server" or not cfg.lan_cidr:
        return await asyncio.start_server(handler,host=host,port=port)
    if host != cfg.nas_advertised_host:
        raise ValueError("必须绑定 NAS 局域网地址")
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(Path(folder)/"nas.crt",Path(folder)/"nas.key")
    is_dashboard = port == cfg.ui_port
    async def accept(reader,writer):
        peer = writer.get_extra_info("peername")
        if not peer or not (allowed_peer(cfg,peer[0]) or (is_dashboard and peer[0] in cfg.management_ips)):
            writer.close()
            return
        await handler(reader,writer)
    sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        if not is_dashboard or not cfg.management_ips:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,lan_device(cfg).encode()+b"\0")
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind((host,port))
        sock.setblocking(False)
        return await asyncio.start_server(accept,sock=sock,ssl=context,ssl_handshake_timeout=5)
    except BaseException:
        sock.close()
        raise
