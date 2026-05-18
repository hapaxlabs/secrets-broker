import json
import os
import re
import time
from pathlib import Path

AUDIT_PATH = Path(os.getenv("AUDIT_PATH", "/data/audit.log"))

_secret_values: list[str] = []


def set_secret_values(values: list[str]):
    global _secret_values
    _secret_values = values


def _redact(text: str) -> str:
    for val in _secret_values:
        if val and len(val) >= 4:
            text = re.sub(re.escape(val), "[REDACTED]", text)
    return text


def log(
    session_id: str,
    session_label: str,
    tool: str,
    args: dict,
    result: str,
    approved: bool,
    duration_ms: int,
):
    safe_args = json.loads(_redact(json.dumps(args)))
    result_preview = _redact(result[:500])
    entry = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "session_id": session_id,
        "session_label": session_label,
        "tool": tool,
        "args": safe_args,
        "result_preview": result_preview,
        "approved": approved,
        "duration_ms": duration_ms,
    }
    AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_PATH.open("a") as f:
        f.write(json.dumps(entry) + "\n")


def read_log(limit: int = 200) -> list[dict]:
    if not AUDIT_PATH.exists():
        return []
    lines = AUDIT_PATH.read_text().strip().splitlines()
    entries = []
    for line in lines[-limit:]:
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return list(reversed(entries))
