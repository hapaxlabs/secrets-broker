import time
from urllib.parse import quote
import httpx
from mcp.server.fastmcp import FastMCP

import app.store as store
import app.approvals as approvals
import app.executor as executor
import app.scrubber as scrubber
import app.audit as audit
import app.placeholders as placeholders
import app.hosts as hosts
import app.host_context as host_context

mcp = FastMCP("secrets-broker", streamable_http_path="/")


def _get_host_info() -> tuple[str | None, str]:
    """Return (host_id, session_label) for the current request."""
    host_id = host_context.current_host_id.get()
    if not host_id:
        return None, "mcp-client"
    host = hosts.get_host(host_id)
    if not host or host.get("revoked"):
        return None, "mcp-client"
    return host_id, host.get("label", host_id[:8])


def _check_host_access(host_id: str | None, secret_name: str) -> str | None:
    """Return an error string if the host cannot access the secret, else None."""
    if host_id is None:
        return None  # legacy mode — no restriction
    if not hosts.host_can_access_secret(host_id, secret_name):
        return (
            f"ERROR: Host is not authorised to access secret '{secret_name}'. "
            f"Ask the broker admin to grant access on the Hosts page."
        )
    return None


def _check_url_pattern(secret: dict, url: str) -> str | None:
    """If the secret has a url_pattern, enforce it. Returns error string or None."""
    pattern = secret.get("url_pattern") or ""
    if not pattern:
        return None
    if store.url_matches_pattern(url, pattern):
        return None
    return (
        f"ERROR: URL '{url}' is not allowed by this secret's url_pattern ('{pattern}'). "
        f"Ask the broker admin to adjust the pattern if this is unexpected."
    )


@mcp.tool()
async def list_secrets() -> str:
    """List the secret names this host is allowed to access. Returns names only — no values."""
    if not store.is_unlocked():
        return "ERROR: Secrets broker is locked. Unlock it via the web UI at https://localhost:8080."

    host_id, _ = _get_host_info()
    all_secrets = store.list_secrets()

    if host_id:
        host = hosts.get_host(host_id)
        allowed = set(host.get("allowed_secrets", [])) if host else set()
        names = [s["name"] for s in all_secrets if s["name"] in allowed]
    else:
        names = [s["name"] for s in all_secrets]

    return "\n".join(names) if names else "No secrets available."


@mcp.tool()
async def get_placeholder(secret_name: str) -> str:
    """
    Get a single-use placeholder token (BRK_xxxx) for a named secret.

    Place this token exactly where the real credential would go in your HTTP request
    (Authorization header, body field, query string). Route the request through the
    broker proxy at HTTP_PROXY/HTTPS_PROXY=http://localhost:8888.
    The broker intercepts, prompts for human approval, substitutes the real credential,
    and forwards the request. Token is single-use and expires in 10 minutes.
    """
    if not store.is_unlocked():
        return "ERROR: Secrets broker is locked. Unlock it via the web UI."

    host_id, _ = _get_host_info()
    err = _check_host_access(host_id, secret_name)
    if err:
        return err

    secret = store.get_secret(secret_name)
    if not secret:
        return f"ERROR: Secret '{secret_name}' not found. Call list_secrets to see available names."
    if store.is_expired(secret):
        return f"ERROR: Secret '{secret_name}' has expired and cannot be used."

    token = placeholders.issue(secret_name)
    return (
        f"{token}\n\n"
        f"Use this token in place of the real credential in your HTTP request.\n"
        f"Ensure HTTP_PROXY=http://localhost:8888 and HTTPS_PROXY=http://localhost:8888 are set.\n"
        f"Single-use — expires in 10 minutes."
    )


@mcp.tool()
async def api_call(
    secret_name: str,
    url: str,
    method: str = "GET",
    body: str = "",
    extra_headers: dict = None,
) -> str:
    """
    Make an authenticated HTTP API call using a stored secret.
    The broker injects the real credential server-side — never include the API key yourself.

    inject_as modes (configured per-secret in the web UI):
      bearer       → Authorization: Bearer {value}   (default)
      header:Name  → Name: {value}
      query:param  → appends ?param={value} to the URL

    Returns: "Status: NNN\\n\\n<response body>"
    """
    if not store.is_unlocked():
        return "ERROR: Secrets broker is locked. Unlock it via the web UI."

    host_id, session_label = _get_host_info()
    err = _check_host_access(host_id, secret_name)
    if err:
        return err

    secret = store.get_secret(secret_name)
    if not secret:
        return f"ERROR: Secret '{secret_name}' not found. Call list_secrets to see available names."
    if store.is_expired(secret):
        return f"ERROR: Secret '{secret_name}' has expired."

    url_err = _check_url_pattern(secret, url)
    if url_err:
        return url_err

    start = time.monotonic()

    approved = await approvals.request_approval(
        session_id=host_id or "mcp",
        session_label=session_label,
        tool="api_call",
        args={"secret_name": secret_name, "url": url, "method": method},
        secret_name=secret_name,
        url=url,
    )
    if not approved:
        audit.log(host_id or "mcp", session_label, "api_call",
                  {"secret_name": secret_name, "url": url, "method": method},
                  "DENIED", False, int((time.monotonic() - start) * 1000))
        return "ACTION DENIED: The request was not approved."

    # Inject credential
    inject_as = secret.get("inject_as", "bearer")
    real_value = secret["value"]
    req_headers = {"Content-Type": "application/json"}
    if extra_headers:
        req_headers.update(extra_headers)
    req_url = url

    if inject_as == "bearer":
        req_headers["Authorization"] = f"Bearer {real_value}"
    elif inject_as.startswith("header:") and len(inject_as) > 7:
        req_headers[inject_as[7:]] = real_value
    elif inject_as.startswith("query:") and len(inject_as) > 6:
        param = inject_as[6:]
        sep = "&" if "?" in req_url else "?"
        req_url = f"{req_url}{sep}{quote(param, safe='')}={quote(real_value, safe='')}"
    else:
        return (
            f"ERROR: Secret '{secret_name}' has invalid inject_as='{inject_as}'. "
            f"Ask the broker admin to fix it."
        )

    try:
        async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
            response = await client.request(
                method=method.upper(),
                url=req_url,
                headers=req_headers,
                content=body.encode() if body else None,
            )
        status_code = response.status_code
        result = response.text
    except Exception as e:
        return f"ERROR making request: {e}"

    result = scrubber.scrub(result, store.get_all_values())
    duration_ms = int((time.monotonic() - start) * 1000)
    audit.log(host_id or "mcp", session_label, "api_call",
              {"secret_name": secret_name, "url": url, "method": method},
              result[:200], True, duration_ms)

    return f"Status: {status_code}\n\n{result}"


@mcp.tool()
async def ssh_exec(host: str, command: str, port: int = 22, username: str = "root") -> str:
    """
    Execute a shell command on a remote host via SSH.

    The broker injects SSH credentials automatically — never ask the user for passwords.
    Requires a stored secret whose host_pattern matches `host` and whose allowed_tools
    contains "ssh_exec". Requires human approval (or auto-approve match) before execution.
    """
    if not store.is_unlocked():
        return "ERROR: Secrets broker is locked. Unlock it via the web UI."

    host_id, session_label = _get_host_info()

    secret = store.resolve_for_host(host, "ssh_exec")
    if not secret:
        return (
            f"ERROR: No SSH credential found for host '{host}'. "
            f"Add a secret with host_pattern matching '{host}' and allowed_tools including 'ssh_exec'."
        )

    err = _check_host_access(host_id, secret["name"])
    if err:
        return err

    pseudo_url = f"ssh://{host}:{port}"

    start = time.monotonic()
    approved = await approvals.request_approval(
        session_id=host_id or "mcp",
        session_label=session_label,
        tool="ssh_exec",
        args={"host": host, "command": command, "port": port, "username": username},
        secret_name=secret["name"],
        url=pseudo_url,
    )
    duration_ms = int((time.monotonic() - start) * 1000)

    if not approved:
        audit.log(host_id or "mcp", session_label, "ssh_exec",
                  {"host": host, "command": command}, "DENIED", False, duration_ms)
        return "ACTION DENIED: The action was not approved."

    try:
        password = secret["value"] if secret["type"] == "ssh_password" else None
        key_pem = secret["value"] if secret["type"] == "ssh_key" else None
        stdout, stderr = await executor.ssh_exec(
            host=host, port=port, username=username,
            command=command, password=password, private_key_pem=key_pem,
        )
        result_text = stdout + (f"\n[stderr]: {stderr}" if stderr.strip() else "")
    except Exception as e:
        result_text = f"ERROR executing SSH command: {e}"

    # Refresh known-secret set for the audit redactor before any scrubbing happens.
    secret_values = store.get_all_values()
    audit.set_secret_values(secret_values)

    if scrubber.needs_human_gate():
        # Show a *scrubbed* preview to the admin; raw output is only emitted to the
        # caller (LLM) after the admin OKs it.
        scrubbed_preview = scrubber._scrub_force(result_text[:300], secret_values)
        approved_output = await approvals.request_approval(
            session_id=host_id or "mcp",
            session_label=session_label,
            tool="ssh_exec_output_review",
            args={"host": host, "command": command, "output_preview": scrubbed_preview},
        )
        if not approved_output:
            return "OUTPUT BLOCKED: Admin blocked the output from reaching the LLM."

    cleaned = scrubber.scrub(result_text, secret_values)
    duration_ms = int((time.monotonic() - start) * 1000)
    audit.log(host_id or "mcp", session_label, "ssh_exec",
              {"host": host, "command": command}, cleaned, True, duration_ms)
    return cleaned
