"""
Host registry — enrollment, authentication, and secret scoping for MCP Hosts.

Trust model:
  - Admin generates a one-time enrollment code (10 min TTL) in the web UI.
  - MCP Host generates an RSA key pair locally and POSTs its public key + code to /api/hosts/enroll.
  - Private key never leaves the host.
  - To get a session token, host signs "{host_id}:{unix_timestamp}" with its private key
    and POSTs to /api/hosts/auth. Broker verifies the signature and returns a token (8h TTL).
  - Every MCP call includes X-Host-Token: <token>.
  - If no hosts are enrolled, the broker operates in legacy single-user mode (no token required).
"""
import base64
import json
import os
import secrets
import time
import uuid
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

HOSTS_PATH = Path(os.getenv("HOSTS_PATH", "/data/hosts.json"))

_hosts: dict[str, dict] = {}          # host_id → host record
_enrollment_codes: dict[str, dict] = {}  # code → {label, expires_at}
_host_sessions: dict[str, dict] = {}  # token → {host_id, expires_at}


def _load():
    global _hosts
    if HOSTS_PATH.exists():
        try:
            _hosts = json.loads(HOSTS_PATH.read_text())
        except Exception:
            _hosts = {}


def _save():
    HOSTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    HOSTS_PATH.write_text(json.dumps(_hosts, indent=2))


_load()


# ── Enrollment ────────────────────────────────────────────────────────────────

def create_enrollment_code(label: str) -> str:
    """Generate a one-time enrollment code valid for 10 minutes."""
    code = secrets.token_urlsafe(16)
    _enrollment_codes[code] = {
        "label": label,
        "expires_at": time.time() + 600,
    }
    return code


def enroll_host(code: str, public_key_pem: str) -> Optional[dict]:
    """
    Exchange a one-time enrollment code for a registered host record.
    Returns the host dict (without private key) or None on failure.
    """
    entry = _enrollment_codes.get(code)
    if not entry:
        return None
    if time.time() > entry["expires_at"]:
        _enrollment_codes.pop(code, None)
        return None

    # Validate PEM
    try:
        serialization.load_pem_public_key(public_key_pem.encode())
    except Exception:
        return None

    host_id = str(uuid.uuid4())
    host = {
        "id": host_id,
        "label": entry["label"],
        "public_key_pem": public_key_pem,
        "enrolled_at": time.time(),
        "allowed_secrets": [],  # empty = no secrets yet; admin must assign
        "revoked": False,
    }
    _hosts[host_id] = host
    _enrollment_codes.pop(code, None)
    _save()
    return {k: v for k, v in host.items() if k != "public_key_pem"}


# ── Authentication ────────────────────────────────────────────────────────────

def authenticate_host(host_id: str, timestamp: str, signature_b64: str) -> Optional[str]:
    """
    Verify a signed challenge and issue a session token (8h TTL).

    The host signs the string "{host_id}:{unix_timestamp}" with its RSA private key.
    Timestamp must be within ±5 minutes of broker time to prevent replay attacks.

    Returns a session token string, or None if authentication fails.
    """
    host = _hosts.get(host_id)
    if not host or host.get("revoked"):
        return None

    # Replay protection: reject stale timestamps
    try:
        ts = float(timestamp)
        if abs(time.time() - ts) > 300:
            return None
    except (ValueError, TypeError):
        return None

    # Verify signature
    message = f"{host_id}:{timestamp}".encode()
    try:
        public_key = serialization.load_pem_public_key(host["public_key_pem"].encode())
        sig = base64.b64decode(signature_b64)
        public_key.verify(sig, message, padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, Exception):
        return None

    token = secrets.token_urlsafe(32)
    _host_sessions[token] = {
        "host_id": host_id,
        "expires_at": time.time() + 8 * 3600,
    }
    return token


def validate_session(token: str) -> Optional[str]:
    """Return host_id if the session token is valid, None otherwise."""
    session = _host_sessions.get(token)
    if not session:
        return None
    if time.time() > session["expires_at"]:
        _host_sessions.pop(token, None)
        return None
    return session["host_id"]


# ── Host management ───────────────────────────────────────────────────────────

def get_host(host_id: str) -> Optional[dict]:
    return _hosts.get(host_id)


def list_hosts() -> list[dict]:
    """Return all hosts without their public key PEM."""
    return [{k: v for k, v in h.items() if k != "public_key_pem"} for h in _hosts.values()]


def revoke_host(host_id: str) -> bool:
    """Revoke a host — immediately invalidates all its active sessions."""
    if host_id not in _hosts:
        return False
    _hosts[host_id]["revoked"] = True
    # Kill all active sessions for this host
    for token in [t for t, s in _host_sessions.items() if s["host_id"] == host_id]:
        _host_sessions.pop(token, None)
    _save()
    return True


def update_host_secrets(host_id: str, allowed_secrets: list[str]) -> bool:
    """Update the list of secrets this host is allowed to access."""
    if host_id not in _hosts:
        return False
    _hosts[host_id]["allowed_secrets"] = allowed_secrets
    _save()
    return True


def host_can_access_secret(host_id: str, secret_name: str) -> bool:
    """Return True if the host is allowed to use the named secret."""
    host = _hosts.get(host_id)
    if not host or host.get("revoked"):
        return False
    allowed = host.get("allowed_secrets", [])
    return secret_name in allowed


def has_enrolled_hosts() -> bool:
    """Return True if at least one non-revoked host is enrolled."""
    return any(not h.get("revoked") for h in _hosts.values())
