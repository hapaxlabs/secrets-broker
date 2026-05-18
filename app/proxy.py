"""
MITM proxy using mitmproxy library.

Flow:
  1. Client connects with HTTP_PROXY=http://localhost:8888
  2. mitmproxy handles CONNECT tunneling and TLS interception (using its own CA)
  3. BrokerAddon.request() scans headers + body for BRK_* placeholders
  4. If found: approval gate (blocks until admin approves in web UI)
  5. On approval: substitute real credential, mitmproxy forwards the request
  6. BrokerAddon.response() scrubs any BRK_ / secret values from the response
"""
import asyncio
import logging
import re
import time
from pathlib import Path
import os

from mitmproxy import http, options
from mitmproxy.tools.dump import DumpMaster

import app.approvals as approvals
import app.audit as audit
import app.placeholders as placeholders
import app.scrubber as scrubber
import app.store as store

logger = logging.getLogger("proxy")

BRK_RE = re.compile(r"BRK_[a-f0-9]{16}")
PROXY_PORT = 8888
MITM_DIR = Path(os.getenv("MITM_DIR", "/data/mitmproxy"))


class BrokerAddon:
    async def request(self, flow: http.HTTPFlow) -> None:
        # Collect all text in headers + body to scan for BRK_ placeholders
        header_text = " ".join(flow.request.headers.values())
        body_text = flow.request.content.decode("utf-8", errors="replace") if flow.request.content else ""
        tokens = list(dict.fromkeys(BRK_RE.findall(header_text + " " + body_text)))

        if not tokens:
            return

        placeholder = tokens[0]
        secret_name = placeholders.peek(placeholder)
        if not secret_name:
            flow.response = http.Response.make(403, b"Invalid or expired placeholder", {"content-type": "text/plain"})
            return

        secret = store.get_secret(secret_name)
        if not secret:
            flow.response = http.Response.make(403, b"Secret not found", {"content-type": "text/plain"})
            return

        if _is_expired(secret):
            flow.response = http.Response.make(
                403, f"Secret '{secret_name}' has expired".encode(), {"content-type": "text/plain"}
            )
            return

        start = time.monotonic()
        approved = await approvals.request_approval(
            session_id="proxy",
            session_label="proxy",
            tool="proxy_intercept",
            args={
                "placeholder": placeholder,
                "secret": secret_name,
                "method": flow.request.method,
                "url": flow.request.pretty_url,
            },
            secret_name=secret_name,
            url=flow.request.pretty_url,
        )
        duration_ms = int((time.monotonic() - start) * 1000)

        if not approved:
            audit.log("proxy", "proxy", "proxy_intercept",
                      {"url": flow.request.pretty_url, "method": flow.request.method},
                      "DENIED", False, duration_ms)
            flow.response = http.Response.make(403, b"Action denied by admin", {"content-type": "text/plain"})
            return

        # Resolve (burns placeholder)
        secret_name = placeholders.resolve(placeholder)
        secret = store.get_secret(secret_name) if secret_name else None
        if not secret:
            flow.response = http.Response.make(500, b"Secret unavailable after approval", {"content-type": "text/plain"})
            return

        real_value = secret["value"]
        for key in list(flow.request.headers.keys()):
            if placeholder in flow.request.headers[key]:
                flow.request.headers[key] = flow.request.headers[key].replace(placeholder, real_value)
        if flow.request.content:
            flow.request.content = flow.request.content.replace(placeholder.encode(), real_value.encode())

        audit.log("proxy", "proxy", "proxy_intercept",
                  {"url": flow.request.pretty_url, "method": flow.request.method},
                  "approved — forwarding", True, duration_ms)

    async def response(self, flow: http.HTTPFlow) -> None:
        if not (flow.response and flow.response.content):
            return
        secret_values = store.get_all_values()
        text = flow.response.content.decode("utf-8", errors="replace")
        cleaned = scrubber.scrub(text, secret_values)
        cleaned = BRK_RE.sub("[REDACTED]", cleaned)
        if cleaned != text:
            flow.response.content = cleaned.encode("utf-8")
            flow.response.headers["content-length"] = str(len(flow.response.content))


def _is_expired(secret: dict) -> bool:
    import datetime
    exp_str = secret.get("expires_at")
    if not exp_str:
        return False
    try:
        return datetime.date.fromisoformat(exp_str) < datetime.date.today()
    except ValueError:
        return False


def get_ca_cert_pem() -> bytes:
    """Return mitmproxy's CA cert PEM for the /api/ca/cert download endpoint."""
    for name in ("mitmproxy-ca-cert.pem", "mitmproxy-ca.pem"):
        p = MITM_DIR / name
        if p.exists():
            content = p.read_text()
            start = content.find("-----BEGIN CERTIFICATE-----")
            if start >= 0:
                return content[start:].encode()
    return b""


async def start_proxy():
    MITM_DIR.mkdir(parents=True, exist_ok=True)
    opts = options.Options(
        listen_host="0.0.0.0",
        listen_port=PROXY_PORT,
        confdir=str(MITM_DIR),
    )
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    master.options.block_global = False
    master.addons.add(BrokerAddon())
    logger.info("MITM proxy starting on port %d", PROXY_PORT)
    asyncio.ensure_future(master.run())
