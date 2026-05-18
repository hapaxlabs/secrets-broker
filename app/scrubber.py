import re
from app.settings import get_settings

SCRUB_MODES = ("off", "scrub_known", "human_gate")


def get_mode() -> str:
    settings = get_settings()
    mode = settings.get("scrub_mode", "scrub_known")
    return mode if mode in SCRUB_MODES else "scrub_known"


def scrub(text: str, secret_values: list[str]) -> str:
    mode = get_mode()
    if mode == "off" or mode == "human_gate":
        return text
    for val in secret_values:
        if val and len(val) >= 4:
            text = re.sub(re.escape(val), "[REDACTED]", text)
    return text


def needs_human_gate() -> bool:
    return get_mode() == "human_gate"
