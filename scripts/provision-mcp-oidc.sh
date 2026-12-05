#!/usr/bin/env bash
set -euo pipefail
umask 077

# 1. Online backup of Pocket ID before registering the Obsidian MCP OIDC client
runuser -u servy -- python3 /home/servy/apps/pocket-id/backup.py

# 2. Temporary static API key for Pocket ID administration (always removed on exit)
python3 - <<'PY'
from pathlib import Path
import secrets, json
key = secrets.token_hex(32)
Path("/run/obsidian-mcp-oidc.compose.json").write_text(
    json.dumps({"services": {"pocket-id": {"environment": {"STATIC_API_KEY": key}}}})
)
Path("/run/obsidian-mcp-oidc.key").write_text(key)
PY

cleanup() {
  cd /home/servy/apps/pocket-id
  docker compose -f compose.yaml up -d --no-deps --wait --wait-timeout 90 pocket-id
  rm -f /run/obsidian-mcp-oidc.compose.json /run/obsidian-mcp-oidc.key
}
trap cleanup EXIT

cd /home/servy/apps/pocket-id
docker compose -f compose.yaml -f /run/obsidian-mcp-oidc.compose.json up -d --no-deps --wait --wait-timeout 90 pocket-id

# 3. Provision "Obsidian MCP" confidential PKCE OIDC client restricted to obsidian-access
python3 - <<'PY'
from pathlib import Path
import json, os, sqlite3, urllib.error, urllib.request

key = Path("/run/obsidian-mcp-oidc.key").read_text().strip()
owner = Path("/home/servy/apps/obsidian/data/allowed-subs").read_text().splitlines()[0].strip()
assert owner, "Missing owner sub in /home/servy/apps/obsidian/data/allowed-subs"
base = "http://127.0.0.1:1411"

def api(method, path, data=None):
    body = None if data is None else json.dumps(data).encode()
    req = urllib.request.Request(
        base + path,
        data=body,
        method=method,
        headers={
            "X-API-KEY": key,
            "Content-Type": "application/json",
            "Host": "id.bigdogflip.com",
            "X-Forwarded-Proto": "https",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            b = r.read()
            return json.loads(b) if b else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Pocket ID API {method} {path} failed with HTTP {e.code}") from None

conn = sqlite3.connect("file:/home/servy/apps/pocket-id/data/pocket-id.db?mode=ro", uri=True)
group_row = conn.execute("select id from user_groups where name=?", ("obsidian-access",)).fetchone()
client_row = conn.execute("select id from oidc_clients where name=?", ("Obsidian MCP",)).fetchone()
conn.close()

assert group_row, "Expected obsidian-access group to exist in Pocket ID"
group_id = group_row[0]

if client_row:
    client_id = client_row[0]
    secret = api("POST", f"/api/oidc/clients/{client_id}/secrets", {})["secret"]
else:
    client = api("POST", "/api/oidc/clients", {
        "name": "Obsidian MCP",
        "description": "MCP OAuth 2.1 broker for Serverdude Obsidian vault (Claude.ai & ChatGPT)",
        "callbackURLs": ["https://obsidian-mcp.bigdogflip.com/oauth/pocket-callback"],
        "isPublic": False,
        "pkceEnabled": True,
        "requiresReauthentication": False,
        "skipConsent": False,
        "isGroupRestricted": True,
        "launchURL": "https://obsidian.bigdogflip.com",
    })
    client_id = client["id"]
    secret = (client.get("createdSecret") or {}).get("secret")
    if not secret:
        secret = api("POST", f"/api/oidc/clients/{client_id}/secrets", {})["secret"]

api("PUT", f"/api/oidc/clients/{client_id}/allowed-user-groups", {"userGroupIds": [group_id]})
assert secret, "Missing OIDC client secret"

env_path = Path("/home/servy/apps/obsidian/.env")
existing_lines = env_path.read_text().splitlines() if env_path.exists() else []
replace_keys = {"MCP_OIDC_CLIENT_ID", "MCP_OIDC_CLIENT_SECRET", "ALLOWED_OIDC_SUBS"}
kept = [line for line in existing_lines if line.split("=", 1)[0] not in replace_keys]
kept.extend([
    f"MCP_OIDC_CLIENT_ID={client_id}",
    f"MCP_OIDC_CLIENT_SECRET={secret}",
    f"ALLOWED_OIDC_SUBS={owner}",
])
env_path.write_text("\n".join(kept) + "\n")
os.chmod(env_path, 0o600)
os.chown(env_path, 1000, 1000)

print(json.dumps({
    "mcp_oidc_client_id": client_id,
    "allowed_group": "obsidian-access",
    "pkce_required": True,
    "callback_url": "https://obsidian-mcp.bigdogflip.com/oauth/pocket-callback",
}))
PY

# 4. Restore Pocket ID cleanly without STATIC_API_KEY
cleanup
trap - EXIT

# 5. Rebuild and restart only the MCP service
cd /home/servy/apps/obsidian
docker compose up -d --build --wait --wait-timeout 120 mcp
docker compose ps mcp
