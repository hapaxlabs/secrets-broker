import json
import os
import fnmatch
from pathlib import Path
from typing import Optional
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet
import base64

STORE_PATH = Path(os.getenv("STORE_PATH", "/data/secrets.enc"))
SALT_PATH = Path(os.getenv("STORE_PATH", "/data/secrets.enc")).with_suffix(".salt")

_fernet: Optional[Fernet] = None
_secrets: dict[str, dict] = {}
_unlocked: bool = False


def _derive_key(password: str, salt: bytes) -> Fernet:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480000)
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return Fernet(key)


def is_unlocked() -> bool:
    return _unlocked


def unlock(password: str) -> bool:
    global _fernet, _secrets, _unlocked

    if SALT_PATH.exists():
        salt = SALT_PATH.read_bytes()
    else:
        salt = os.urandom(16)
        SALT_PATH.write_bytes(salt)

    fernet = _derive_key(password, salt)

    if STORE_PATH.exists():
        try:
            raw = fernet.decrypt(STORE_PATH.read_bytes())
            _secrets = json.loads(raw)
        except Exception:
            return False
    else:
        _secrets = {}
        STORE_PATH.write_bytes(fernet.encrypt(b"{}"))

    _fernet = fernet
    _unlocked = True
    return True


def _save():
    if _fernet is None:
        raise RuntimeError("Store not unlocked")
    STORE_PATH.write_bytes(_fernet.encrypt(json.dumps(_secrets).encode()))


def list_secrets() -> list[dict]:
    return [
        {k: v for k, v in s.items() if k != "value"}
        for s in _secrets.values()
    ]


def is_expired(secret: dict) -> bool:
    import datetime
    exp_str = secret.get("expires_at")
    if not exp_str:
        return False
    try:
        return datetime.date.fromisoformat(exp_str) < datetime.date.today()
    except ValueError:
        return False


def days_until_expiry(secret: dict) -> int | None:
    import datetime
    exp_str = secret.get("expires_at")
    if not exp_str:
        return None
    try:
        delta = datetime.date.fromisoformat(exp_str) - datetime.date.today()
        return delta.days
    except ValueError:
        return None


def get_secret(name: str) -> Optional[dict]:
    return _secrets.get(name)


def add_secret(
    name: str,
    secret_type: str,
    value: str,
    allowed_tools: list[str],
    host_pattern: str = "",
    url_pattern: str = "",
    description: str = "",
    expires_at: str = "",
    trusted_domains: list[str] = None,
    auto_approve_minutes: int = 0,
    inject_as: str = "bearer",
) -> None:
    _secrets[name] = {
        "name": name,
        "type": secret_type,
        "value": value,
        "allowed_tools": allowed_tools,
        "host_pattern": host_pattern,
        "url_pattern": url_pattern,
        "expires_at": expires_at or None,
        "trusted_domains": trusted_domains or [],
        "auto_approve_minutes": auto_approve_minutes,
        "inject_as": inject_as,
        "metadata": {"description": description},
    }
    _save()


def update_secret(name: str, **kwargs) -> bool:
    if name not in _secrets:
        return False
    _secrets[name].update(kwargs)
    _save()
    return True


def delete_secret(name: str) -> bool:
    if name not in _secrets:
        return False
    del _secrets[name]
    _save()
    return True


def resolve_for_host(host: str, tool: str) -> Optional[dict]:
    for secret in _secrets.values():
        pattern = secret.get("host_pattern", "")
        if pattern and fnmatch.fnmatch(host, pattern):
            if tool in secret.get("allowed_tools", []):
                return secret
    return None


def resolve_for_url(url: str, tool: str) -> Optional[dict]:
    from urllib.parse import urlparse
    parsed = urlparse(url)
    # Try matching against: full URL, netloc+path, and just netloc
    candidates = [url, parsed.netloc + parsed.path, parsed.netloc]
    for secret in _secrets.values():
        pattern = secret.get("url_pattern", "")
        if not pattern:
            continue
        if any(fnmatch.fnmatch(c, pattern) for c in candidates):
            if tool in secret.get("allowed_tools", []):
                return secret
    return None


def get_all_values() -> list[str]:
    return [s["value"] for s in _secrets.values() if s.get("value")]
