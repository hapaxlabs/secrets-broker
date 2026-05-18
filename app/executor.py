import asyncio
import io
from typing import Optional
import httpx
import paramiko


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
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        connect_kwargs: dict = {
            "hostname": host,
            "port": port,
            "username": username,
            "timeout": timeout,
        }
        if private_key_pem:
            key = paramiko.RSAKey.from_private_key(io.StringIO(private_key_pem))
            connect_kwargs["pkey"] = key
        elif password:
            connect_kwargs["password"] = password
            connect_kwargs["look_for_keys"] = False

        client.connect(**connect_kwargs)
        _, stdout, stderr = client.exec_command(command, timeout=timeout)
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        return out, err
    finally:
        client.close()


async def http_call(
    url: str,
    method: str,
    headers: dict,
    body: Optional[str],
    timeout: int = 30,
) -> tuple[int, str]:
    async with httpx.AsyncClient(timeout=timeout) as client:
        response = await client.request(
            method=method.upper(),
            url=url,
            headers=headers,
            content=body.encode() if body else None,
        )
        return response.status_code, response.text
