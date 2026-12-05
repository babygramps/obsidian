# Obsidian (Remote Web + Mobile LiveSync + MCP)

Self-hosted Obsidian stack for **Serverdude** under Coolify, designed so your **Mac browser**, **phone Obsidian app**, and **AI agents (via MCP)** all stay in real-time sync on the same Markdown vault.

Follows Serverdude's subdomain isolation pattern (matching `pocket-id-serverdude` and `sure-serverdude`): runs on its own private `obsidian-internal` Docker network with a dedicated `obsidian-serverdude` Cloudflare Tunnel sidecar.

## Architecture

```text
  Phone (native Obsidian app)
        ↕  HTTPS (Self-hosted LiveSync + E2E encryption)
  obsidian-sync.bigdogflip.com  →  cloudflared → couchdb:5984
        ↕  Self-hosted LiveSync
  obsidian.bigdogflip.com       →  cloudflared → obsidian:3000  (Cloudflare Access)
        ↕  Shared volume: obsidian-vault (/config/vaults <-> /vault, UID 1000:1000)
  obsidian-mcp.bigdogflip.com   →  cloudflared → mcp:8080       (Bearer token)
        ↕  Streamable HTTP MCP
  AI Agents (Claude Code, Antigravity, Cursor, OpenClaw, etc.)
```

Why both **CouchDB** and **`linuxserver/obsidian`**?
- **CouchDB + Self-hosted LiveSync** gives fast, reliable, end-to-end-encrypted sync to the native iOS/Android Obsidian app (and optionally native Mac Obsidian).
- **`linuxserver/obsidian`** gives you full Obsidian in any browser at `https://obsidian.bigdogflip.com` **and** runs 24/7 on Serverdude to keep the vault materialized as plain `.md` files in the shared `obsidian-vault` volume.
- **`mcp`** (`mcp/server.mjs`) is a zero-dependency Node 24 Streamable HTTP MCP server mounted on that exact same `obsidian-vault` volume. When an AI agent creates or edits a note via MCP, Obsidian's file watcher sees the change and LiveSync pushes it to your phone and browser automatically.

---

## 1. Deploy on Serverdude (Coolify)

1. In Coolify, create a new **Docker Compose** resource pointing to `https://github.com/babygramps/obsidian` (`docker-compose.yml` at repo root).
2. Add the environment variables from [`.env.example`](./.env.example):
   - `CLOUDFLARE_TUNNEL_TOKEN` — copy from **Cloudflare Zero Trust → Networks → Tunnels → `obsidian-serverdude` → Configure**
   - `COUCHDB_USER` (e.g. `obsidian`)
   - `COUCHDB_PASSWORD` (`openssl rand -hex 24`)
   - `MCP_AUTH_TOKEN` (`openssl rand -hex 32`)
   - `TZ` (`America/Los_Angeles`)
   - `DAILY_NOTES_DIR` (`Daily`)
3. Deploy the stack. All four services (`obsidian`, `couchdb`, `mcp`, `cloudflared`) stay isolated on `obsidian-internal`.

---

## 2. Cloudflare Tunnel & Zero Trust Access

Routed via the dedicated **`obsidian-serverdude`** Cloudflare Tunnel:

| Public Hostname | Tunnel Target | Access Policy |
|---|---|---|
| `obsidian.bigdogflip.com` | `http://obsidian:3000` | **Cloudflare Access** (One-Time PIN, owner-only reusable policy) |
| `obsidian-sync.bigdogflip.com` | `http://couchdb:5984` | CouchDB credentials + LiveSync E2E encryption *(no interactive browser SSO so mobile LiveSync works)* |
| `obsidian-mcp.bigdogflip.com` | `http://mcp:8080` | `Authorization: Bearer <MCP_AUTH_TOKEN>` |

---

## 3. First-Time Obsidian & Phone LiveSync Setup

### A. Open the shared vault in the browser app
1. Visit `https://obsidian.bigdogflip.com` and sign in via Cloudflare Access.
2. On the Obsidian welcome screen, click **Open folder as vault** and choose **`/config/vaults`** (important: this is the exact directory shared with `mcp` at `/vault`).
3. Go to **Settings → Community plugins → Turn on community plugins**, then install and enable **Self-hosted LiveSync**.

### B. Connect LiveSync to CouchDB
1. Open **Settings → Self-hosted LiveSync → Setup → Open setup wizard** (or configure manually):
   - **URI:** `https://obsidian-sync.bigdogflip.com`
   - **Username:** your `COUCHDB_USER`
   - **Password:** your `COUCHDB_PASSWORD`
   - **Database name:** `obsidian`
   - **End-to-End Encryption:** Enable and set a strong passphrase (save it in your password manager).
2. Click **Test** / **Check** — CouchDB is preconfigured by [`obsidian-livesync.ini`](./couchdb/obsidian-livesync.ini), so all checks should pass and create the `obsidian` database.
3. Choose the **LiveSync** preset so edits sync immediately in both directions.

### C. Pair your phone (~30 seconds)
1. In the browser Obsidian's LiveSync settings, click **Copy setup URI** (protected by a short passphrase).
2. On your phone's native Obsidian app, create an empty local vault, install **Self-hosted LiveSync**, open the setup wizard, and choose **Use the copied setup URI**.
3. Test by creating a note on your phone—it should appear in `https://obsidian.bigdogflip.com` within a couple seconds.

### D. Recommended safety net: Git backup
Inside the browser Obsidian app, install **Obsidian Git** to auto-commit & push `/config/vaults` to a private GitHub repo for offsite version history. The MCP server's `delete_note` tool also soft-deletes into `.trash/` by default.

---

## 4. Connect Your AI Agent via MCP

Streamable HTTP endpoint: `https://obsidian-mcp.bigdogflip.com/mcp`

### Smoke test

```bash
curl -sS https://obsidian-mcp.bigdogflip.com/mcp \
  -H "Authorization: Bearer $MCP_AUTH_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### Example MCP Client Config (Antigravity / Cursor / Claude Code)

```json
{
  "mcpServers": {
    "obsidian": {
      "type": "http",
      "url": "https://obsidian-mcp.bigdogflip.com/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_MCP_AUTH_TOKEN"
      }
    }
  }
}
```

### Available MCP Tools
- `list_notes` — list notes in the vault or a subfolder
- `read_note` — read content, parsed YAML frontmatter, tags, and outgoing `[[wikilinks]]`
- `search_notes` — full-text, filename, and `#tag` search with line snippets
- `create_note` — create a new note (auto-creates folders, optional frontmatter tags)
- `update_note` — replace, append, or prepend to a note
- `patch_note` — exact find-and-replace or append under a specific `## Heading`
- `move_note` — rename or move a note
- `delete_note` — soft-delete to `.trash/` (or `permanent: true`)
- `get_backlinks` — find all notes linking to a target note via `[[wikilinks]]`
- `list_tags` — list all tags and note counts across the vault
- `daily_note` — read or append to today's (or any date's) daily note

## Local Testing

```bash
node --test mcp/server.test.mjs
```
