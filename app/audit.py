import asyncio
import json
import os
import re
import time
from collections import deque
from pathlib import Path

AUDIT_PATH = Path(os.getenv("AUDIT_PATH", "/data/audit.log"))

_secret_values: list[str] = []


def set_secret_values(values: list[str]):
    global _secret_values
    _secret_values = values


def _redact_str(text: str) -> str:
    for val in _secret_values:
        if val:
            text = re.sub(re.escape(val), "[REDACTED]", text)
    return text


def _redact_obj(obj):
    if isinstance(obj, str):
        return _redact_str(obj)
    if isinstance(obj, dict):
        return {k: _redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_obj(v) for v in obj]
    return obj


def log(
    session_id: str,
    session_label: str,
    tool: str,
    args: dict,
    result: str,
    approved: bool,
    duration_ms: int,
):
    safe_args = _redact_obj(args)
    result_preview = _redact_str(result[:500])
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
    line = json.dumps(entry) + "\n"
    # File append is fast and atomic per-line on POSIX; offloading to a thread to
    # avoid even brief stalls on the event loop.
    try:
        loop = asyncio.get_running_loop()
        loop.run_in_executor(None, _write_line, line)
    except RuntimeError:
        _write_line(line)


def _write_line(line: str) -> None:
    with AUDIT_PATH.open("a") as f:
        f.write(line)


def read_log(limit: int = 200) -> list[dict]:
    if not AUDIT_PATH.exists():
        return []
    # Cheap bounded tail: scan line-by-line, keeping only the last `limit` lines.
    tail: deque = deque(maxlen=limit)
    with AUDIT_PATH.open("r") as f:
        for line in f:
            tail.append(line)
    entries = []
    for line in tail:
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return list(reversed(entries))
