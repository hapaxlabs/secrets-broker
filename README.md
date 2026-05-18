# Secrets Broker

## How It Works

The broker has two components: a **web server** (port 8080, HTTPS) that provides the Admin UI and API, and an **MCP server** (port 8081, HTTP) that MCP Hosts connect to. Secrets are stored encrypted at rest in the vault (AES-256-GCM). Every secret access requires either a human approval in the browser UI or matches a trusted-domain auto-approve rule.

```
[MCP Host A — finance-agent]        [MCP Host B — dev-agent]
        │  X-Host-Token                      │  X-Host-Token
        └──────────────┬──────────────────────┘
                       ▼
          [Broker :8081 HTTP — MCP Server]
                  host auth middleware
                       │  approved
                       ▼
          [Broker :8080 HTTPS — Web UI + Admin API]
                  ┌────┴────┐
             [Vault]    [Approval UI]
          AES-256-GCM    browser popup
```

An optional MITM proxy on port 8888 handles the `BRK_` placeholder token flow for tools that make outbound HTTP requests directly.

## Prerequisites

- Docker + Docker Compose
- Python 3.9+ on each MCP Host machine (for enrollment scripts)
- Claude Code CLI (or any MCP-compatible client)

## Server Setup

### 1. Clone and start

```bash
git clone <repo-url>
cd secrets-broker
docker compose up --build -d
```

Ports:

| Port | Purpose |
|------|---------|
| 8080 | HTTPS — Web UI + Admin API |
| 8081 | HTTP — MCP Server (MCP Hosts connect here) |
| 8888 | HTTP — MITM proxy (optional, for BRK_ token flow) |

### 2. Trust the broker CA (browser + system)

```bash
curl -k https://localhost:8080/api/ca/cert -o broker-ca.crt

# macOS
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain broker-ca.crt

# Ubuntu/Debian
sudo cp broker-ca.crt /usr/local/share/ca-certificates/broker-ca.crt
sudo update-ca-certificates
```

### 3. Unlock the vault

Open https://localhost:8080 → enter master password → Unlock.

On first run this password becomes the vault encryption key. It is never stored — re-enter it on every restart.

## Enrolling an MCP Host

### Step 1 — Generate an enrollment code (admin)

Open https://localhost:8080 → **Hosts** → enter a label (e.g. `finance-agent-01`) → **Generate Enrollment Code**.

Copy the code. It expires in 10 minutes.

### Step 2 — Run the enrollment script (on the host machine)

Save this as `broker_enroll.py` on the MCP Host:

```python
#!/usr/bin/env python3
"""
One-time enrollment script for a new MCP Host.
Generates an RSA key pair, registers the public key with the broker,
and saves the host config to ~/.broker/

Usage: python3 broker_enroll.py <broker_url> <enrollment_code>
Example: python3 broker_enroll.py http://192.168.1.10:8081 ABC123xyz
"""
import json, os, sys, urllib.request, urllib.error
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

broker_url = sys.argv[1].rstrip("/")
enrollment_code = sys.argv[2]

config_dir = Path.home() / ".broker"
config_dir.mkdir(mode=0o700, exist_ok=True)
key_path = config_dir / "private.key"
config_path = config_dir / "config.json"

# Generate RSA key pair
print("Generating RSA key pair...")
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
key_path.write_bytes(private_key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.TraditionalOpenSSL,
    serialization.NoEncryption(),
))
key_path.chmod(0o600)

public_key_pem = private_key.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo,
).decode()

# Enroll with broker
payload = json.dumps({"enrollment_code": enrollment_code, "public_key_pem": public_key_pem}).encode()
req = urllib.request.Request(f"{broker_url}/api/hosts/enroll",
    data=payload, headers={"Content-Type": "application/json"}, method="POST")
try:
    with urllib.request.urlopen(req) as resp:
        result = json.loads(resp.read())
except urllib.error.HTTPError as e:
    print(f"Enrollment failed: {e.read().decode()}")
    sys.exit(1)

config_path.write_text(json.dumps({
    "broker_url": broker_url,
    "host_id": result["host_id"],
    "label": result["label"],
}, indent=2))
print(f"Enrolled as: {result['label']} ({result['host_id'][:8]}…)")
print(f"Config saved to: {config_path}")
print(f"Private key saved to: {key_path}")
```

Run it:

```bash
pip install cryptography   # if not already installed
python3 broker_enroll.py http://BROKER_IP:8081 <enrollment_code>
```

### Step 3 — Assign secrets to the host (admin)

Back in https://localhost:8080 → **Hosts** → find the newly enrolled host → **Secrets** → check which secrets it's allowed to access → **Save**.

## Getting a Session Token (MCP Host)

Save this as `broker_auth.py` on the MCP Host:

```python
#!/usr/bin/env python3
"""
Authenticate with the broker and print a session token (valid 8 hours).
Run this at startup or include in your agent launch script.

Usage: python3 broker_auth.py
Output: exports BROKER_SESSION_TOKEN to stdout for eval
"""
import base64, json, time, urllib.request, urllib.error
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

config_dir = Path.home() / ".broker"
config = json.loads((config_dir / "config.json").read_text())
private_key = serialization.load_pem_private_key(
    (config_dir / "private.key").read_bytes(), password=None
)

host_id = config["host_id"]
broker_url = config["broker_url"]
timestamp = str(int(time.time()))
message = f"{host_id}:{timestamp}".encode()
signature = base64.b64encode(
    private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
).decode()

payload = json.dumps({"host_id": host_id, "timestamp": timestamp, "signature": signature}).encode()
req = urllib.request.Request(f"{broker_url}/api/hosts/auth",
    data=payload, headers={"Content-Type": "application/json"}, method="POST")
try:
    with urllib.request.urlopen(req) as resp:
        result = json.loads(resp.read())
except urllib.error.HTTPError as e:
    print(f"Auth failed: {e.read().decode()}", flush=True)
    raise SystemExit(1)

print(result["session_token"])
```

Run and capture the token:

```bash
SESSION_TOKEN=$(python3 broker_auth.py)
```

Token is valid for 8 hours. Re-run at startup or on expiry.

## Connecting Claude Code

### 1. Add the MCP server with your session token

```bash
claude mcp add secrets-broker \
  --transport http \
  "http://BROKER_IP:8081/mcp"
```

Then edit `~/.claude.json` (or the project `.claude/settings.json`) to add the token header:

```json
{
  "mcpServers": {
    "secrets-broker": {
      "type": "http",
      "url": "http://BROKER_IP:8081/mcp",
      "headers": {
        "X-Host-Token": "<your_session_token>"
      }
    }
  }
}
```

Or pass it inline at startup using an environment variable in your launch script.

### 2. Verify

```bash
claude
/mcp
# → secrets-broker: ✓ Connected
```

### 3. Set proxy environment variables (for BRK_ token flow)

```bash
export HTTP_PROXY=http://BROKER_IP:8888
export HTTPS_PROXY=http://BROKER_IP:8888
export NO_PROXY=localhost,127.0.0.1,.anthropic.com
```

## Using Secrets

### Via api_call (recommended — no proxy needed)

```
list_secrets
api_call("github_token", "https://api.github.com/user")
```

The broker injects the real credential server-side. No curl, no SSL issues.

### Via BRK_ placeholder (proxy flow)

```
get_placeholder("github_token")
→ BRK_a1b2c3d4e5f6g7h8

curl -H "Authorization: Bearer BRK_a1b2c3d4e5f6g7h8" https://api.github.com/user
```

The proxy intercepts the request, prompts for approval, substitutes the real token.

## Admin Operations

### Web UI pages

| Page | Purpose |
|------|---------|
| **Approvals** | Approve / deny pending secret access requests. Shows which host is requesting. |
| **Secrets** | Add, edit, delete secrets. Set Trusted Domains for auto-approve, Inject As for api_call. |
| **Hosts** | Enroll new hosts, assign secrets, revoke access. |
| **Audit Log** | All actions: host label, tool, URL, result, approval status. |
| **Settings** | Scrub mode, approval timeout, session TTL. |

### Revoking a host

**Hosts** → **Revoke**. Immediately invalidates all active session tokens for that host.

### Rotating a host's key

Revoke the host, generate a new enrollment code, re-enroll the host with a new key pair.

## Security Notes

- Private keys never leave the MCP Host machine.
- Session tokens are 8-hour bearer tokens; compromise window is bounded.
- Hosts only see the secrets explicitly assigned to them by the admin.
- Every secret access (auto-approved or manual) is logged in the audit log.
- The broker vault is AES-256-GCM encrypted at rest; master password never stored.
- On a private LAN, network-layer access control is your first line of defence — only enroll machines you trust.

## Data Persistence

All data lives in the `broker-data` Docker volume mounted at `/data`:

| File | Contents |
|------|---------|
| `/data/secrets.enc` | AES-256-GCM encrypted secret vault |
| `/data/secrets.salt` | PBKDF2 salt |
| `/data/hosts.json` | Enrolled hosts (public keys + secret allowlists) |
| `/data/audit.log` | Append-only action log |
| `/data/settings.json` | Broker settings |
| `/data/broker-ca.key` / `.crt` | Broker CA |
| `/data/server.key` / `.crt` | Localhost TLS cert |

## Day-to-Day

```bash
# Start
docker compose up -d

# Stop (keeps data)
docker compose down

# Wipe everything
docker compose down -v

# Logs
docker logs -f secrets-broker
```

After each start, open https://localhost:8080 and re-enter your master password to unlock the vault.
