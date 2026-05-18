import asyncio
import json
import secrets
import time
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Request, Depends
from fastapi.responses import HTMLResponse, StreamingResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from pathlib import Path

import app.store as store
import app.approvals as approvals
import app.audit as audit
import app.settings as settings_module
import app.placeholders as placeholders
import app.proxy as proxy_module
import app.hosts as hosts_module


@asynccontextmanager
async def lifespan(app):
    await proxy_module.start_proxy()
    yield


app = FastAPI(title="Secrets Broker", docs_url=None, redoc_url=None, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=True,
)

UI_PATH = Path(__file__).parent / "ui" / "index.html"


# ── Auth ──────────────────────────────────────────────────────────────────────

_sessions: dict[str, float] = {}  # token → expiry timestamp


def _create_session() -> str:
    token = secrets.token_urlsafe(32)
    ttl = settings_module.get_settings().get("session_ttl_hours", 8) * 3600
    _sessions[token] = time.time() + ttl
    return token


def _valid_session(token: str) -> bool:
    exp = _sessions.get(token)
    if not exp:
        return False
    if time.time() > exp:
        _sessions.pop(token, None)
        return False
    return True


def require_admin(request: Request):
    token = request.cookies.get("sb_session")
    if not token or not _valid_session(token):
        raise HTTPException(status_code=401, detail="Admin authentication required")


# ── Web UI ────────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def ui():
    return HTMLResponse(UI_PATH.read_text())


# ── Unlock ────────────────────────────────────────────────────────────────────

class UnlockRequest(BaseModel):
    password: str


@app.post("/api/unlock")
async def unlock(body: UnlockRequest, response: Response):
    success = store.unlock(body.password)
    if not success:
        raise HTTPException(status_code=401, detail="Invalid master password")
    audit.set_secret_values(store.get_all_values())
    token = _create_session()
    ttl = settings_module.get_settings().get("session_ttl_hours", 8) * 3600
    response.set_cookie(
        key="sb_session", value=token,
        httponly=True, secure=True, samesite="strict",
        max_age=int(ttl),
    )
    return {"status": "unlocked"}


@app.post("/api/logout")
async def logout(response: Response):
    response.delete_cookie("sb_session")
    return {"status": "logged_out"}


@app.get("/api/status")
async def status():
    return {"unlocked": store.is_unlocked()}


# ── CA cert (no auth — needed before CA is trusted) ───────────────────────────

@app.get("/api/ca/cert")
async def ca_cert():
    pem = proxy_module.get_ca_cert_pem()
    if not pem:
        raise HTTPException(status_code=503, detail="CA cert not yet generated")
    return Response(content=pem, media_type="application/x-pem-file",
                    headers={"Content-Disposition": "attachment; filename=broker-ca.crt"})


# ── Active placeholders ───────────────────────────────────────────────────────

@app.get("/api/placeholders", dependencies=[Depends(require_admin)])
async def list_placeholders():
    return placeholders.list_active()


# ── Secrets CRUD ──────────────────────────────────────────────────────────────

class SecretCreate(BaseModel):
    name: str
    type: str
    value: str
    allowed_tools: list[str]
    host_pattern: str = ""
    url_pattern: str = ""
    description: str = ""
    expires_at: Optional[str] = None
    trusted_domains: list[str] = []
    auto_approve_minutes: int = 0
    inject_as: str = "bearer"


class SecretUpdate(BaseModel):
    type: Optional[str] = None
    value: Optional[str] = None
    allowed_tools: Optional[list[str]] = None
    host_pattern: Optional[str] = None
    url_pattern: Optional[str] = None
    description: Optional[str] = None
    expires_at: Optional[str] = None
    trusted_domains: Optional[list[str]] = None
    auto_approve_minutes: Optional[int] = None
    inject_as: Optional[str] = None


@app.get("/api/secrets", dependencies=[Depends(require_admin)])
async def list_secrets():
    return store.list_secrets()


@app.post("/api/secrets", dependencies=[Depends(require_admin)])
async def add_secret(body: SecretCreate):
    store.add_secret(
        name=body.name,
        secret_type=body.type,
        value=body.value,
        allowed_tools=body.allowed_tools,
        host_pattern=body.host_pattern,
        url_pattern=body.url_pattern,
        description=body.description,
        expires_at=body.expires_at or "",
        trusted_domains=body.trusted_domains,
        auto_approve_minutes=body.auto_approve_minutes,
        inject_as=body.inject_as,
    )
    audit.set_secret_values(store.get_all_values())
    return {"status": "created"}


@app.patch("/api/secrets/{name}", dependencies=[Depends(require_admin)])
async def update_secret(name: str, body: SecretUpdate):
    patch = {k: v for k, v in body.dict().items() if v is not None}
    if not store.update_secret(name, **patch):
        raise HTTPException(status_code=404, detail="Secret not found")
    audit.set_secret_values(store.get_all_values())
    return {"status": "updated"}


@app.delete("/api/secrets/{name}", dependencies=[Depends(require_admin)])
async def delete_secret(name: str):
    if not store.delete_secret(name):
        raise HTTPException(status_code=404, detail="Secret not found")
    audit.set_secret_values(store.get_all_values())
    return {"status": "deleted"}


# ── Approvals ─────────────────────────────────────────────────────────────────

@app.get("/api/approvals", dependencies=[Depends(require_admin)])
async def list_approvals():
    return approvals.list_pending()


@app.post("/api/approvals/{action_id}/approve", dependencies=[Depends(require_admin)])
async def approve_action(action_id: str):
    if not approvals.resolve(action_id, True):
        raise HTTPException(status_code=404, detail="Approval not found or expired")
    return {"status": "approved"}


@app.post("/api/approvals/{action_id}/deny", dependencies=[Depends(require_admin)])
async def deny_action(action_id: str):
    if not approvals.resolve(action_id, False):
        raise HTTPException(status_code=404, detail="Approval not found or expired")
    return {"status": "denied"}


@app.get("/api/approvals/stream", dependencies=[Depends(require_admin)])
async def approval_stream(request: Request):
    async def event_generator():
        q = approvals.subscribe()
        try:
            yield f"data: {json.dumps({'type': 'connected'})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    event = await asyncio.wait_for(q.get(), timeout=15.0)
                    yield f"data: {json.dumps(event)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            approvals.unsubscribe(q)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


# ── Audit log ─────────────────────────────────────────────────────────────────

@app.get("/api/audit", dependencies=[Depends(require_admin)])
async def get_audit_log(limit: int = 100):
    return audit.read_log(limit=limit)


# ── Settings ──────────────────────────────────────────────────────────────────

class SettingsPatch(BaseModel):
    scrub_mode: Optional[str] = None
    approval_timeout_seconds: Optional[int] = None
    session_ttl_hours: Optional[int] = None
    expiry_warning_days: Optional[int] = None


@app.get("/api/settings", dependencies=[Depends(require_admin)])
async def get_settings():
    return settings_module.get_settings()


@app.patch("/api/settings", dependencies=[Depends(require_admin)])
async def patch_settings(body: SettingsPatch):
    patch = {k: v for k, v in body.dict().items() if v is not None}
    return settings_module.update_settings(patch)


# ── Host management (admin) ───────────────────────────────────────────────────

class EnrollmentCreate(BaseModel):
    label: str


class HostSecretsUpdate(BaseModel):
    allowed_secrets: list[str]


@app.post("/api/hosts/enrollment", dependencies=[Depends(require_admin)])
async def create_enrollment(body: EnrollmentCreate):
    code = hosts_module.create_enrollment_code(body.label)
    return {"enrollment_code": code, "expires_in_seconds": 600}


@app.get("/api/hosts", dependencies=[Depends(require_admin)])
async def list_hosts():
    return hosts_module.list_hosts()


@app.post("/api/hosts/{host_id}/revoke", dependencies=[Depends(require_admin)])
async def revoke_host(host_id: str):
    if not hosts_module.revoke_host(host_id):
        raise HTTPException(status_code=404, detail="Host not found")
    return {"status": "revoked"}


@app.patch("/api/hosts/{host_id}/secrets", dependencies=[Depends(require_admin)])
async def update_host_secrets(host_id: str, body: HostSecretsUpdate):
    if not hosts_module.update_host_secrets(host_id, body.allowed_secrets):
        raise HTTPException(status_code=404, detail="Host not found")
    return {"status": "updated"}

