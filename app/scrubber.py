import re
from app.settings import get_settings

SCRUB_MODES = ("off", "scrub_known", "human_gate")


def get_mode() -> str:
    settings = get_settings()
    mode = settings.get("scrub_mode", "scrub_known")
    return mode if mode in SCRUB_MODES else "scrub_known"


def _scrub_force(text: str, secret_values: list[str]) -> str:
    """Unconditional redaction of any non-empty known secret value."""
    for val in secret_values:
        if val:
            text = re.sub(re.escape(val), "[REDACTED]", text)
    return text


def scrub(text: str, secret_values: list[str]) -> str:
    """Redact known secret values from text unless scrubbing is explicitly off.

    Note: in "human_gate" mode the admin still reviews the raw output before it
    is returned to the caller, but redaction of known secrets is always applied
    so that values are not leaked into audit logs, proxy responses, or any other
    downstream sink.
    """
    if get_mode() == "off":
        return text
    return _scrub_force(text, secret_values)


def needs_human_gate() -> bool:
    return get_mode() == "human_gate"
