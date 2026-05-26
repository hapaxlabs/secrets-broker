"""
MCP server app — runs on plain HTTP port 8081.

Includes:
  - Host authentication middleware (X-Host-Token header)
  - Public enrollment + auth endpoints
  - MCP tool mount
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

import app.host_context as host_context
import app.hosts as hosts
from app.mcp_server import mcp

_http_app = mcp.streamable_http_app()


# ── Host auth middleware ───────────────────────────────────────────────────────

class HostAuthMiddleware(BaseHTTPMiddleware):
    _OPEN_PATHS = {"/api/hosts/enroll", "/api/hosts/auth"}

    async def dispatch(self, request: Request, call_next):
        if request.url.path in self._OPEN_PATHS:
            return await call_next(request)

        # Legacy mode: no host has *ever* been enrolled → no auth required.
        # Once any host has been enrolled, auth is mandatory even if all are later revoked.
        if not hosts.auth_required():
            return await call_next(request)

        token = request.headers.get("X-Host-Token")
        if not token:
            return JSONResponse(
                {"error": "X-Host-Token header required. Authenticate at /api/hosts/auth."},
                status_code=401,
            )

        host_id = hosts.validate_session(token)
        if not host_id:
            return JSONResponse(
                {"error": "Invalid or expired host token. Re-authenticate at /api/hosts/auth."},
                status_code=401,
            )

        host_context.current_host_id.set(host_id)
        return await call_next(request)


# ── Lifespan ──────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app):
    async with mcp.session_manager.run():
        yield


# ── App ───────────────────────────────────────────────────────────────────────

app = FastAPI(lifespan=lifespan)
app.add_middleware(HostAuthMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Public host endpoints (no admin auth — called by MCP Hosts) ───────────────

class EnrollRequest(BaseModel):
    enrollment_code: str
    public_key_pem: str

    @field_validator("enrollment_code")
    @classmethod
    def _v_code(cls, v: str) -> str:
        if not v or len(v) > 200:
            raise ValueError("enrollment_code must be 1–200 chars")
        return v

    @field_validator("public_key_pem")
    @classmethod
    def _v_pem(cls, v: str) -> str:
        if not v or len(v) > 65536:
            raise ValueError("public_key_pem must be 1–65536 chars")
        return v


class AuthRequest(BaseModel):
    host_id: str
    timestamp: str
    signature: str  # base64-encoded RSA-SHA256 signature of "{host_id}:{timestamp}"


@app.post("/api/hosts/enroll")
async def enroll(body: EnrollRequest):
    host = hosts.enroll_host(body.enrollment_code, body.public_key_pem)
    if not host:
        return JSONResponse({"error": "Invalid or expired enrollment code."}, status_code=401)
    return {"host_id": host["id"], "label": host["label"], "status": "enrolled"}


@app.post("/api/hosts/auth")
async def auth(body: AuthRequest):
    token = hosts.authenticate_host(body.host_id, body.timestamp, body.signature)
    if not token:
        return JSONResponse(
            {"error": "Authentication failed. Check host_id, timestamp, and signature."},
            status_code=401,
        )
    return {"session_token": token, "expires_in_seconds": 8 * 3600}


# ── MCP mount ─────────────────────────────────────────────────────────────────

app.mount("/mcp", _http_app)
