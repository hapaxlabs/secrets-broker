import json
import logging
import os
import tempfile
from pathlib import Path

SETTINGS_PATH = Path(os.getenv("SETTINGS_PATH", "/data/settings.json"))

DEFAULTS = {
    "scrub_mode": "scrub_known",
    "approval_timeout_seconds": 60,
    "session_ttl_hours": 8,
    "expiry_warning_days": 7,
}

_log = logging.getLogger("settings")
_cache: dict | None = None
_cache_mtime: float | None = None


def _read_from_disk() -> dict:
    if not SETTINGS_PATH.exists():
        return {}
    try:
        return json.loads(SETTINGS_PATH.read_text())
    except Exception as e:
        _log.warning("settings file unreadable, using defaults: %s", e)
        return {}


def get_settings() -> dict:
    global _cache, _cache_mtime
    try:
        mtime = SETTINGS_PATH.stat().st_mtime if SETTINGS_PATH.exists() else None
    except OSError:
        mtime = None
    if _cache is None or mtime != _cache_mtime:
        _cache = {**DEFAULTS, **_read_from_disk()}
        _cache_mtime = mtime
    return dict(_cache)


def update_settings(patch: dict) -> dict:
    global _cache, _cache_mtime
    current = get_settings()
    current.update(patch)
    SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", dir=SETTINGS_PATH.parent, delete=False, suffix=".tmp"
    ) as f:
        json.dump(current, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
        tmp = f.name
    os.replace(tmp, SETTINGS_PATH)
    _cache = current
    try:
        _cache_mtime = SETTINGS_PATH.stat().st_mtime
    except OSError:
        _cache_mtime = None
    return current
