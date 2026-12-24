"""Initialize one deployment. Never publish the generated private directory."""
from datetime import datetime, timedelta, timezone
import ipaddress
import argparse
import os
from pathlib import Path
import secrets
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

def make_cert(ip):
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,ip)])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(hours=1)).not_valid_after(now+timedelta(days=825))
          .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]),False)
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),True)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
          .sign(key,hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode(),
            cert.fingerprint(hashes.SHA256()).hex().upper())


from gpt_guard.config import Config


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    addr = ipaddress.IPv4Address
    parser.add_argument("--nas-ip", type=addr, required=True)
    parser.add_argument("--lan", type=ipaddress.IPv4Network, required=True)
    parser.add_argument("--exit-ip", type=addr, required=True)
    parser.add_argument("--country", required=True, type=str.upper)
    parser.add_argument("--node-name", default="fixed", type=str.strip)
    parser.add_argument("--management-ip", type=addr, action="append", default=[])
    parser.add_argument("--deny-ip", type=addr, action="append", default=[])
    args = parser.parse_args()
    if args.nas_ip not in args.lan or args.nas_ip in (args.lan.network_address, args.lan.broadcast_address):
        parser.error("NAS must be a host in the supplied subnet")
    if not args.node_name or len(args.country) != 2 or not args.country.isalpha() or not args.country.isascii():
        parser.error("Expected a node label and two-letter country code")
    if set(args.management_ip) & set(args.deny_ip):
        parser.error("Conflicting address lists")
    os.umask(0o077)
    folder = Path("private")
    if folder.exists():
        parser.error("private already exists, refusing to overwrite")
    host = str(args.nas_ip)
    cert, key, fingerprint = make_cert(host)
    cfg = Config(device_name="GPT Guard", fixed_node=args.node_name,
                 pinned_ipv4=str(args.exit_ip), pinned_country=args.country,
                 guard_all=False, lan_enabled=False, lan_cidr=str(args.lan),
                 nas_advertised_host=host, proxy_host=host, ui_host=host,
                 nas_certificate=cert, admin_token=secrets.token_urlsafe(32),
                 room_key=secrets.token_urlsafe(32),
                 management_ips=list(map(str, args.management_ip)),
                 denied_sources=list(map(str, args.deny_ip)),
                 upstream_proxy="http://127.0.0.1:19871")
    folder.mkdir(mode=0o700)
    (folder/"nas.crt").write_bytes(cert.encode())
    (folder/"nas.key").write_bytes(key.encode())
    (folder/"node.yaml").write_bytes(Path(__file__).with_name("node.example.yaml").read_bytes())
    cfg.save(folder/"config.json")
    print("NAS certificate SHA256", fingerprint)
    print("Configure private/node.yaml before starting Docker Compose.")


if __name__ == "__main__":
    main()
