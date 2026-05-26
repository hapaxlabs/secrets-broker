"""
Pre-flight startup script.
Generates the broker CA and localhost TLS cert if not present,
then runs two servers concurrently:
  - HTTPS 8080: web UI + REST API
  - HTTP  8081: MCP server (no TLS needed for localhost-to-localhost)
"""
import asyncio
import signal
import uvicorn
from app.ca import initialize, get_server_cert_paths


async def _run_servers():
    initialize()
    key_path, cert_path = get_server_cert_paths()

    https_server = uvicorn.Server(uvicorn.Config(
        "app.main:app",
        host="0.0.0.0", port=8080,
        ssl_keyfile=str(key_path),
        ssl_certfile=str(cert_path),
        log_level="info",
    ))
    mcp_server = uvicorn.Server(uvicorn.Config(
        "app.mcp_app:app",
        host="0.0.0.0", port=8081,
        log_level="info",
    ))

    loop = asyncio.get_event_loop()

    def _shutdown():
        https_server.should_exit = True
        mcp_server.should_exit = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _shutdown)
        except NotImplementedError:
            # Windows or restricted environments — fall back to default behaviour.
            pass

    results = await asyncio.gather(
        https_server.serve(),
        mcp_server.serve(),
        return_exceptions=True,
    )
    for r in results:
        if isinstance(r, BaseException) and not isinstance(r, asyncio.CancelledError):
            raise r


def main():
    asyncio.run(_run_servers())


if __name__ == "__main__":
    main()
