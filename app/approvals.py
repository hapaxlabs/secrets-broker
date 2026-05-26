import asyncio
import uuid
import time
import fnmatch
from urllib.parse import urlparse
from typing import Optional
from app.settings import get_settings

_pending: dict[str, dict] = {}
_subscribers: list[asyncio.Queue] = []
_auto_approve_grants: dict[str, float] = {}  # "secret_name:domain" → first grant timestamp (time.time())


def _broadcast(event: dict):
    for q in list(_subscribers):
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            # Drop the oldest event to make room — better than silently losing the newest.
            try:
                q.get_nowait()
                q.put_nowait(event)
            except Exception:
                pass


def subscribe() -> asyncio.Queue:
    q: asyncio.Queue = asyncio.Queue(maxsize=1000)
    _subscribers.append(q)
    return q


def unsubscribe(q: asyncio.Queue):
    if q in _subscribers:
        _subscribers.remove(q)


def _extract_domain(url: str) -> Optional[str]:
    try:
        parsed = urlparse(url)
    except Exception:
        return None
    if parsed.netloc:
        return parsed.netloc
    # ssh://host:port and similar lack a scheme handler — fall back to manual parse.
    return None


def check_auto_approve(secret_name: str, url: str) -> bool:
    """Return True if this URL matches the secret's trusted domains and is within the timeout window.

    Side effect: refreshes / clears the in-memory grant timestamp. Callers must not
    call this twice for the same request flow — use should_auto_approve_then_consume.
    """
    import app.store as store
    secret = store.get_secret(secret_name)
    if not secret:
        return False
    trusted = secret.get("trusted_domains", [])
    if not trusted:
        return False
    domain = _extract_domain(url)
    if not domain:
        return False
    if not any(fnmatch.fnmatch(domain, p) for p in trusted):
        return False

    minutes = secret.get("auto_approve_minutes", 0)
    if minutes == 0:
        return True  # permanent auto-approve

    grant_key = f"{secret_name}:{domain}"
    first = _auto_approve_grants.get(grant_key)
    now = time.time()
    if first is None:
        _auto_approve_grants[grant_key] = now
        return True
    if now - first < minutes * 60:
        return True
    # Window expired — clear and require fresh manual approval.
    del _auto_approve_grants[grant_key]
    return False


def list_pending() -> list[dict]:
    now = time.time()
    expired = [aid for aid, a in _pending.items() if now > a["expires_at"]]
    for aid in expired:
        entry = _pending.pop(aid, None)
        if entry and not entry["future"].done():
            entry["future"].set_result(False)
    return [
        {k: v for k, v in a.items() if k != "future"}
        for a in _pending.values()
    ]


async def request_approval(
    session_id: str,
    session_label: str,
    tool: str,
    args: dict,
    secret_name: str = None,
    url: str = None,
) -> bool:
    # Single auto-approve check at the gate — never double-checked inside this function.
    if secret_name and url and check_auto_approve(secret_name, url):
        return True

    settings = get_settings()
    timeout = settings.get("approval_timeout_seconds", 60)

    action_id = str(uuid.uuid4())
    loop = asyncio.get_event_loop()
    future: asyncio.Future = loop.create_future()

    entry = {
        "id": action_id,
        "session_id": session_id,
        "session_label": session_label,
        "tool": tool,
        "args": args,
        "created_at": time.time(),
        "expires_at": time.time() + timeout,
        "future": future,
    }
    _pending[action_id] = entry

    _broadcast({"type": "pending", "action": {k: v for k, v in entry.items() if k != "future"}})

    try:
        result = await asyncio.wait_for(asyncio.shield(future), timeout=timeout)
    except asyncio.TimeoutError:
        # If the admin resolved the request *just* before the timeout fired, the
        # future will already be done and carry the real verdict — honour it instead
        # of overwriting with False.
        entry_now = _pending.pop(action_id, None)
        if future.done():
            result = future.result()
        else:
            if entry_now is not None:
                future.cancel()
            result = False
            _broadcast({"type": "expired", "action_id": action_id})

    return result


def resolve(action_id: str, approved: bool) -> bool:
    entry = _pending.pop(action_id, None)
    if entry is None:
        return False
    future: asyncio.Future = entry["future"]
    if not future.done():
        future.set_result(approved)
    _broadcast({"type": "resolved", "action_id": action_id, "approved": approved})
    return True
