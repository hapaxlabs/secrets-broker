from contextvars import ContextVar

# Set by the host auth middleware before each MCP request.
# None means no host authentication (legacy single-user mode).
current_host_id: ContextVar[str | None] = ContextVar("current_host_id", default=None)
