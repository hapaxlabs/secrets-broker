import json
import os
from pathlib import Path

SETTINGS_PATH = Path(os.getenv("SETTINGS_PATH", "/data/settings.json"))

DEFAULTS = {
    "scrub_mode": "scrub_known",
    "approval_timeout_seconds": 60,
    "session_ttl_hours": 8,
    "expiry_warning_days": 7,
}


def get_settings() -> dict:
    if SETTINGS_PATH.exists():
        try:
            data = json.loads(SETTINGS_PATH.read_text())
            return {**DEFAULTS, **data}
        except Exception:
            pass
    return dict(DEFAULTS)


def update_settings(patch: dict) -> dict:
    current = get_settings()
    current.update(patch)
    SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    SETTINGS_PATH.write_text(json.dumps(current, indent=2))
    return current
