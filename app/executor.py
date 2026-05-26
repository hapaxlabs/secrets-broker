import asyncio
import io
import logging
from typing import Optional

import paramiko

logger = logging.getLogger("executor")


class _WarnAndAcceptPolicy(paramiko.MissingHostKeyPolicy):
    """Log unknown host keys so admins notice TOFU / MITM events, then accept.

    For a true secrets broker on a hardened LAN, an explicit known_hosts file
    is preferable; this policy at least makes the auto-add visible in logs
    rather than silently trusting any key the way AutoAddPolicy does.
    """

    def missing_host_key(self, client, hostname, key):
        logger.warning(
            "SSH host key for %s not in known_hosts (fingerprint=%s); accepting",
            hostname, key.get_fingerprint().hex(),
        )


def _load_private_key(pem: str) -> paramiko.PKey:
    buf = io.StringIO(pem)
    last_err: Exception | None = None
    for loader in (
        paramiko.Ed25519Key.from_private_key,
        paramiko.ECDSAKey.from_private_key,
        paramiko.RSAKey.from_private_key,
        paramiko.DSSKey.from_private_key,
    ):
        try:
            buf.seek(0)
            return loader(buf)
        except Exception as e:
            last_err = e
            continue
    raise ValueError(f"Could not parse SSH private key: {last_err}")


async def ssh_exec(
    host: str,
    port: int,
    username: str,
    command: str,
    password: Optional[str] = None,
    private_key_pem: Optional[str] = None,
    timeout: int = 30,
) -> tuple[str, str]:
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        None,
        _ssh_exec_sync,
        host, port, username, command, password, private_key_pem, timeout,
    )


def _ssh_exec_sync(
    host: str,
    port: int,
    username: str,
    command: str,
    password: Optional[str],
    private_key_pem: Optional[str],
    timeout: int,
) -> tuple[str, str]:
    client = paramiko.SSHClient()
    try:
        client.load_system_host_keys()
    except Exception:
        pass
    client.set_missing_host_key_policy(_WarnAndAcceptPolicy())
    try:
        connect_kwargs: dict = {
            "hostname": host,
            "port": port,
            "username": username,
            "timeout": timeout,
            "allow_agent": False,
        }
        if private_key_pem:
            connect_kwargs["pkey"] = _load_private_key(private_key_pem)
            connect_kwargs["look_for_keys"] = False
        elif password:
            connect_kwargs["password"] = password
            connect_kwargs["look_for_keys"] = False
        else:
            connect_kwargs["look_for_keys"] = False

        client.connect(**connect_kwargs)
        _, stdout, stderr = client.exec_command(command, timeout=timeout)
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        return out, err
    finally:
        client.close()
