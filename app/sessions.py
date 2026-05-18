import uuid
import time
from typing import Optional
from app.settings import get_settings

_sessions: dict[str, dict] = {}


def create_session(label: str = "") -> str:
    token = str(uuid.uuid4())
    settings = get_settings()
    ttl_hours = settings.get("session_ttl_hours", 8)
    _sessions[token] = {
        "token": token,
        "label": label or f"session-{token[:8]}",
        "created_at": time.time(),
        "expires_at": time.time() + ttl_hours * 3600,
    }
    return token


def validate(token: str) -> Optional[dict]:
    session = _sessions.get(token)
    if session is None:
        return None
    if time.time() > session["expires_at"]:
        del _sessions[token]
        return None
    return session


def list_sessions() -> list[dict]:
    now = time.time()
    expired = [t for t, s in _sessions.items() if now > s["expires_at"]]
    for t in expired:
        del _sessions[t]
    return list(_sessions.values())


def revoke(token: str) -> bool:
    if token in _sessions:
        del _sessions[token]
        return True
    return False
