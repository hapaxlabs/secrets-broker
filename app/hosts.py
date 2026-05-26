"""
Host registry — enrollment, authentication, and secret scoping for MCP Hosts.

Trust model:
  - Admin generates a one-time enrollment code (10 min TTL) in the web UI.
  - MCP Host generates an RSA key pair locally and POSTs its public key + code to /api/hosts/enroll.
  - Private key never leaves the host.
  - To get a session token, host signs "{host_id}:{unix_timestamp}" with its private key
    and POSTs to /api/hosts/auth. Broker verifies the signature and returns a token (8h TTL).
  - Every MCP call includes X-Host-Token: <token>.
  - If no hosts have *ever* been enrolled, the broker operates in legacy single-user mode
    (no token required). Once any host is enrolled, auth becomes mandatory — even if all
    hosts are later revoked. The first-enrolment flag is persisted to disk so this cannot
    be reset by deleting all hosts.
"""
import base64
import json
import os
import secrets
import tempfile
import time
import uuid
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HOSTS_PATH = Path(os.getenv("HOSTS_PATH", "/data/hosts.json"))

_hosts: dict[str, dict] = {}          # host_id → host record
_enrollment_codes: dict[str, dict] = {}  # code → {label, expires_at}
_host_sessions: dict[str, dict] = {}  # token → {host_id, expires_at}
_any_host_ever_enrolled: bool = False


def _load():
    global _hosts, _any_host_ever_enrolled
    if not HOSTS_PATH.exists():
        return
    try:
        data = json.loads(HOSTS_PATH.read_text())
    except Exception:
        # Corrupted file — keep going with an empty registry rather than crashing the
        # whole broker on startup. (The admin can rotate the file if needed.)
        return
    if isinstance(data, dict) and "_hosts" in data:
        _hosts = data.get("_hosts", {}) or {}
        _any_host_ever_enrolled = bool(data.get("any_host_ever_enrolled"))
    else:
        # Backward-compatible: older versions wrote {host_id: record, ...} at the top level.
        _hosts = data if isinstance(data, dict) else {}
        _any_host_ever_enrolled = len(_hosts) > 0


def _save():
    HOSTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "_hosts": _hosts,
        "any_host_ever_enrolled": _any_host_ever_enrolled,
    }
    with tempfile.NamedTemporaryFile(
        mode="w", dir=HOSTS_PATH.parent, delete=False, suffix=".tmp"
    ) as f:
        json.dump(payload, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
        tmp_name = f.name
    os.replace(tmp_name, HOSTS_PATH)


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


def _validate_public_key(public_key_pem: str):
    """Return the loaded RSA public key if valid, else None."""
    try:
        pub = serialization.load_pem_public_key(public_key_pem.encode())
    except Exception:
        return None
    if not isinstance(pub, rsa.RSAPublicKey):
        return None
    if pub.key_size < 2048:
        return None
    return pub


def enroll_host(code: str, public_key_pem: str) -> Optional[dict]:
    """
    Exchange a one-time enrollment code for a registered host record.
    Returns the host dict (without private key) or None on failure.
    """
    global _any_host_ever_enrolled

    entry = _enrollment_codes.get(code)
    if not entry:
        return None
    if time.time() > entry["expires_at"]:
        _enrollment_codes.pop(code, None)
        return None

    if len(public_key_pem) > 65536 or _validate_public_key(public_key_pem) is None:
        return None

    host_id = str(uuid.uuid4())
    host = {
        "id": host_id,
        "label": entry["label"],
        "public_key_pem": public_key_pem,
        "enrolled_at": time.time(),
        "allowed_secrets": [],
        "revoked": False,
    }
    _hosts[host_id] = host
    _any_host_ever_enrolled = True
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

    try:
        ts = float(timestamp)
    except (ValueError, TypeError):
        return None
    now = time.time()
    if ts < 0 or abs(now - ts) > 300:
        return None

    message = f"{host_id}:{timestamp}".encode()
    try:
        public_key = serialization.load_pem_public_key(host["public_key_pem"].encode())
        sig = base64.b64decode(signature_b64)
        public_key.verify(sig, message, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return None
    except Exception:
        return None

    token = secrets.token_urlsafe(32)
    _host_sessions[token] = {
        "host_id": host_id,
        "expires_at": time.time() + 8 * 3600,
    }
    return token


def validate_session(token: str) -> Optional[str]:
    """Return host_id if the session token is valid and the host is not revoked, None otherwise."""
    session = _host_sessions.get(token)
    if not session:
        return None
    if time.time() > session["expires_at"]:
        _host_sessions.pop(token, None)
        return None
    host = _hosts.get(session["host_id"])
    if not host or host.get("revoked"):
        # Host was revoked after token issuance — kill the session.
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


def remove_secret_from_all_hosts(secret_name: str) -> None:
    """Cascade-clean a deleted secret from every host's allowed_secrets list."""
    changed = False
    for host in _hosts.values():
        allowed = host.get("allowed_secrets", [])
        if secret_name in allowed:
            host["allowed_secrets"] = [s for s in allowed if s != secret_name]
            changed = True
    if changed:
        _save()


def host_can_access_secret(host_id: str, secret_name: str) -> bool:
    """Return True if the host is allowed to use the named secret."""
    host = _hosts.get(host_id)
    if not host or host.get("revoked"):
        return False
    allowed = host.get("allowed_secrets", [])
    return secret_name in allowed


def auth_required() -> bool:
    """True once any host has *ever* been enrolled. Persists across revocations."""
    return _any_host_ever_enrolled


def has_enrolled_hosts() -> bool:
    """Deprecated alias — kept for callers that want the live (non-revoked) view."""
    return any(not h.get("revoked") for h in _hosts.values())
