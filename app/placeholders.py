import secrets
import time
from typing import Optional

_registry: dict[str, dict] = {}
_LIFETIME_SECONDS = 600  # 10 min max even if unused
_MAX_ACTIVE = 10_000


def issue(secret_name: str) -> str:
    _cleanup()
    if len(_registry) >= _MAX_ACTIVE:
        # Drop the oldest entry to bound memory.
        oldest = min(_registry.items(), key=lambda kv: kv[1]["issued_at"])
        _registry.pop(oldest[0], None)
    token = "BRK_" + secrets.token_hex(8)
    _registry[token] = {"secret_name": secret_name, "issued_at": time.time()}
    return token


def resolve(token: str) -> Optional[str]:
    """Return secret_name and burn the placeholder. Returns None if invalid/expired."""
    entry = _registry.pop(token, None)
    if entry is None:
        return None
    if time.time() - entry["issued_at"] > _LIFETIME_SECONDS:
        return None
    return entry["secret_name"]


def peek(token: str) -> Optional[str]:
    """Return secret_name without burning (for approval display only).

    Does NOT mutate the registry — callers can race-free call peek() then resolve().
    Expired entries are reaped lazily by _cleanup() in issue() and list_active().
    """
    entry = _registry.get(token)
    if entry is None:
        return None
    if time.time() - entry["issued_at"] > _LIFETIME_SECONDS:
        return None
    return entry["secret_name"]


def list_active() -> list[dict]:
    _cleanup()
    return [
        {"token_prefix": k[:12] + "…", "secret_name": v["secret_name"],
         "age_seconds": int(time.time() - v["issued_at"])}
        for k, v in _registry.items()
    ]


def _cleanup():
    now = time.time()
    expired = [k for k, v in _registry.items() if now - v["issued_at"] > _LIFETIME_SECONDS]
    for k in expired:
        del _registry[k]
