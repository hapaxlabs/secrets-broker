"""
MITM proxy using mitmproxy library.

Flow:
  1. Client connects with HTTP_PROXY=http://localhost:8888
  2. mitmproxy handles CONNECT tunneling and TLS interception (using its own CA)
  3. BrokerAddon.request() scans URL + headers + body for BRK_* placeholders
  4. For each placeholder: approval gate (blocks until admin approves in web UI)
  5. On approval: substitute real credential; mitmproxy forwards the request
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

_master: DumpMaster | None = None
_master_task: asyncio.Task | None = None


def _scan_tokens(text: str) -> list[str]:
    return list(dict.fromkeys(BRK_RE.findall(text)))


class BrokerAddon:
    async def request(self, flow: http.HTTPFlow) -> None:
        try:
            await self._handle_request(flow)
        except Exception:
            logger.exception("Broker proxy request handler failed")
            flow.response = http.Response.make(
                500, b"Broker proxy error", {"content-type": "text/plain"}
            )

    async def _handle_request(self, flow: http.HTTPFlow) -> None:
        # Scan URL, headers, and body for BRK_ placeholders.
        url_str = flow.request.pretty_url
        header_text = " ".join(flow.request.headers.values())
        body_text = (
            flow.request.content.decode("utf-8", errors="replace")
            if flow.request.content else ""
        )
        haystack = f"{url_str} {header_text} {body_text}"
        tokens = _scan_tokens(haystack)
        if not tokens:
            return

        # Approve each placeholder independently, then substitute every approved
        # token across URL/headers/body.
        substitutions: list[tuple[str, str]] = []  # (placeholder, real_value)
        for placeholder in tokens:
            secret_name = placeholders.peek(placeholder)
            if not secret_name:
                flow.response = http.Response.make(
                    403, f"Invalid or expired placeholder: {placeholder}".encode(),
                    {"content-type": "text/plain"},
                )
                return

            secret = store.get_secret(secret_name)
            if not secret:
                flow.response = http.Response.make(
                    403, f"Secret '{secret_name}' not found".encode(),
                    {"content-type": "text/plain"},
                )
                return

            if store.is_expired(secret):
                flow.response = http.Response.make(
                    403, f"Secret '{secret_name}' has expired".encode(),
                    {"content-type": "text/plain"},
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
                          {"url": flow.request.pretty_url, "method": flow.request.method,
                           "secret": secret_name},
                          "DENIED", False, duration_ms)
                flow.response = http.Response.make(
                    403, b"Action denied by admin", {"content-type": "text/plain"}
                )
                return

            # Burn the placeholder and stash the real value for substitution.
            resolved_name = placeholders.resolve(placeholder)
            if not resolved_name:
                # Race: placeholder expired between peek() and resolve().
                flow.response = http.Response.make(
                    410, f"Placeholder {placeholder} expired; request a new one".encode(),
                    {"content-type": "text/plain"},
                )
                return
            substitutions.append((placeholder, secret["value"]))

            audit.log("proxy", "proxy", "proxy_intercept",
                      {"url": flow.request.pretty_url, "method": flow.request.method,
                       "secret": secret_name},
                      "approved — forwarding", True, duration_ms)

        # Apply all substitutions. Sort longest-first so partial overlaps can't bite.
        substitutions.sort(key=lambda pair: -len(pair[0]))
        new_url = flow.request.pretty_url
        for placeholder, real_value in substitutions:
            new_url = new_url.replace(placeholder, real_value)
        if new_url != flow.request.pretty_url:
            flow.request.url = new_url

        for key in list(flow.request.headers.keys()):
            current = flow.request.headers[key]
            updated = current
            for placeholder, real_value in substitutions:
                if placeholder in updated:
                    updated = updated.replace(placeholder, real_value)
            if updated != current:
                flow.request.headers[key] = updated

        if flow.request.content:
            body = flow.request.content
            for placeholder, real_value in substitutions:
                body = body.replace(placeholder.encode(), real_value.encode())
            flow.request.content = body

    async def response(self, flow: http.HTTPFlow) -> None:
        try:
            await self._handle_response(flow)
        except Exception:
            logger.exception("Broker proxy response handler failed")

    async def _handle_response(self, flow: http.HTTPFlow) -> None:
        if not flow.response:
            return
        secret_values = store.get_all_values()

        # Scrub response headers (e.g., Location, Set-Cookie may echo secrets).
        for key in list(flow.response.headers.keys()):
            current = flow.response.headers[key]
            cleaned = scrubber.scrub(current, secret_values)
            cleaned = BRK_RE.sub("[REDACTED]", cleaned)
            if cleaned != current:
                flow.response.headers[key] = cleaned

        # Scrub response body (only if textual).
        if flow.response.content:
            content_type = flow.response.headers.get("content-type", "").lower()
            if any(t in content_type for t in ("text/", "json", "xml", "javascript", "html")) \
                    or not content_type:
                try:
                    text = flow.response.content.decode("utf-8", errors="replace")
                except Exception:
                    return
                cleaned = scrubber.scrub(text, secret_values)
                cleaned = BRK_RE.sub("[REDACTED]", cleaned)
                if cleaned != text:
                    flow.response.content = cleaned.encode("utf-8")
                    flow.response.headers["content-length"] = str(len(flow.response.content))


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
    global _master, _master_task
    MITM_DIR.mkdir(parents=True, exist_ok=True)
    opts = options.Options(
        listen_host="0.0.0.0",
        listen_port=PROXY_PORT,
        confdir=str(MITM_DIR),
    )
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    master.options.block_global = False
    master.addons.add(BrokerAddon())
    _master = master
    logger.info("MITM proxy starting on port %d", PROXY_PORT)

    async def _run():
        try:
            await master.run()
        except Exception:
            logger.exception("MITM proxy master crashed")

    _master_task = asyncio.ensure_future(_run())


async def stop_proxy():
    global _master, _master_task
    if _master is not None:
        try:
            _master.shutdown()
        except Exception:
            logger.exception("Error during MITM proxy shutdown")
    if _master_task is not None:
        try:
            await asyncio.wait_for(_master_task, timeout=5.0)
        except asyncio.TimeoutError:
            _master_task.cancel()
        except Exception:
            pass
    _master = None
    _master_task = None
