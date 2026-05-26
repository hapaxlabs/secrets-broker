import datetime
import ipaddress
import os
import ssl
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)

CA_KEY_PATH = Path(os.getenv("CA_KEY_PATH", "/data/broker-ca.key"))
CA_CERT_PATH = Path(os.getenv("CA_CERT_PATH", "/data/broker-ca.crt"))
SERVER_KEY_PATH = Path(os.getenv("SERVER_KEY_PATH", "/data/server.key"))
SERVER_CERT_PATH = Path(os.getenv("SERVER_CERT_PATH", "/data/server.crt"))

_ca_key = None
_ca_cert = None
_leaf_cache: dict[str, tuple] = {}


def _load_or_generate():
    global _ca_key, _ca_cert
    if _ca_key and _ca_cert:
        return

    CA_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)

    if CA_KEY_PATH.exists() and CA_CERT_PATH.exists():
        try:
            _ca_key = serialization.load_pem_private_key(CA_KEY_PATH.read_bytes(), password=None)
            _ca_cert = x509.load_pem_x509_certificate(CA_CERT_PATH.read_bytes())
            return
        except Exception:
            # CA files corrupted — fall through and regenerate.
            _ca_key = None
            _ca_cert = None

    _ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Secrets Broker CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secrets Broker"),
    ])
    _ca_cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(_ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_utcnow())
        .not_valid_after(_utcnow() + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(_ca_key, hashes.SHA256())
    )
    CA_KEY_PATH.write_bytes(_ca_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    CA_CERT_PATH.write_bytes(_ca_cert.public_bytes(serialization.Encoding.PEM))


def get_ca_cert_pem() -> bytes:
    _load_or_generate()
    return _ca_cert.public_bytes(serialization.Encoding.PEM)


def get_ssl_context_for_host(hostname: str) -> ssl.SSLContext:
    _load_or_generate()

    if hostname not in _leaf_cache:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        sans = [x509.DNSName(hostname)]
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(hostname)))
        except ValueError:
            pass

        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
            .issuer_name(_ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(_utcnow())
            .not_valid_after(_utcnow() + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(_ca_key, hashes.SHA256())
        )
        _leaf_cache[hostname] = (key, cert)

    key, cert = _leaf_cache[hostname]
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
        f.write(cert_pem + key_pem)
        fname = f.name
    try:
        ctx.load_cert_chain(fname)
    finally:
        os.unlink(fname)
    return ctx


def get_server_cert_paths() -> tuple[Path, Path]:
    """Generate (or reuse) a localhost TLS cert signed by the broker CA. Returns (key_path, cert_path)."""
    _load_or_generate()
    if SERVER_KEY_PATH.exists() and SERVER_CERT_PATH.exists():
        return SERVER_KEY_PATH, SERVER_CERT_PATH

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sans = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(_ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_utcnow())
        .not_valid_after(_utcnow() + datetime.timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(_ca_key, hashes.SHA256())
    )
    SERVER_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    SERVER_KEY_PATH.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    SERVER_CERT_PATH.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return SERVER_KEY_PATH, SERVER_CERT_PATH


def initialize():
    _load_or_generate()
