// Streamable HTTP MCP server for the Serverdude Obsidian vault.
// Supports both static Bearer token auth (Antigravity, Claude Code, Codex) and
// MCP OAuth 2.1 + Dynamic Client Registration brokered to Pocket ID (Claude.ai, ChatGPT).
// Zero external dependencies (Node 24 built-ins only).
import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { createOAuthBroker } from './oauth.mjs';
import { createVault } from './vault.mjs';

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB
const DEFAULT_PROTOCOL_VERSION = '2025-03-26';

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Robots-Tag': 'noindex, nofollow, noarchive',
};

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type, Accept, Mcp-Protocol-Version, Mcp-Session-Id',
};

export const TOOL_DEFINITIONS = [
  {
    name: 'list_notes',
    description: 'List Markdown notes in the Obsidian vault, optionally filtered to a subfolder.',
    inputSchema: {
      type: 'object',
      properties: {
        folder: { type: 'string', description: 'Optional vault-relative folder path (e.g. "Projects").' },
        limit: { type: 'integer', description: 'Maximum number of notes to return (default 200, max 1000).' },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'read_note',
    description: 'Read a Markdown note along with its parsed YAML frontmatter, tags, and outgoing wikilinks.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Vault-relative note path (e.g. "Projects/Roadmap.md" or "Projects/Roadmap").' },
      },
      required: ['path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'search_notes',
    description: 'Search notes by full-text query, filename, and/or tag.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Case-insensitive text to match in filenames or note contents.' },
        tag: { type: 'string', description: 'Optional tag filter (with or without leading #, e.g. "work").' },
        folder: { type: 'string', description: 'Optional vault-relative folder to restrict search.' },
        limit: { type: 'integer', description: 'Max matching notes to return (default 25, max 100).' },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'create_note',
    description: 'Create a new Markdown note in the vault. Creates parent folders automatically.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Vault-relative path for the new note.' },
        content: { type: 'string', description: 'Markdown content of the note.' },
        tags: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional tags to include in YAML frontmatter if content does not already start with frontmatter.',
        },
        overwrite: { type: 'boolean', description: 'Overwrite if the note already exists (default false).' },
      },
      required: ['path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
  {
    name: 'update_note',
    description: 'Replace, append to, or prepend to an existing Markdown note.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Vault-relative path of the existing note.' },
        content: { type: 'string', description: 'Content to write, append, or prepend.' },
        mode: {
          type: 'string',
          enum: ['replace', 'append', 'prepend'],
          description: 'Write mode (default "replace").',
        },
      },
      required: ['path', 'content'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
  {
    name: 'patch_note',
    description:
      'Surgically edit an existing note either by exact text replacement (old_text -> new_text) or by appending under a specific Markdown heading.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Vault-relative path of the existing note.' },
        old_text: { type: 'string', description: 'Exact text to replace.' },
        new_text: { type: 'string', description: 'Replacement text.' },
        replace_all: { type: 'boolean', description: 'Replace all occurrences of old_text (default false).' },
        heading: { type: 'string', description: 'Markdown heading title to append content under.' },
        append_under_heading: { type: 'string', description: 'Text to append at the end of the matched heading section.' },
      },
      required: ['path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
  {
    name: 'move_note',
    description: 'Move or rename a note within the vault.',
    inputSchema: {
      type: 'object',
      properties: {
        from_path: { type: 'string', description: 'Current vault-relative path.' },
        to_path: { type: 'string', description: 'Destination vault-relative path.' },
        overwrite: { type: 'boolean', description: 'Overwrite destination if it exists (default false).' },
      },
      required: ['from_path', 'to_path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
  {
    name: 'delete_note',
    description: 'Delete a note. Soft-deletes into .trash/ by default so edits remain recoverable.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Vault-relative path of the note to delete.' },
        permanent: { type: 'boolean', description: 'Permanently unlink instead of moving to .trash/ (default false).' },
      },
      required: ['path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: 'get_backlinks',
    description: 'Find all notes in the vault that link to the specified note via [[wikilinks]].',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Vault-relative path of the target note.' },
      },
      required: ['path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'list_tags',
    description: 'List all tags used across frontmatter and inline #tags in the vault with note counts.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'daily_note',
    description: 'Read or append to a daily note (defaults to today in the configured timezone).',
    inputSchema: {
      type: 'object',
      properties: {
        date: { type: 'string', description: 'Optional date in YYYY-MM-DD format (defaults to today).' },
        append: { type: 'string', description: 'Optional Markdown snippet to append to the daily note.' },
        create_if_missing: { type: 'boolean', description: 'Create the daily note if missing (default true).' },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
];

const sha256 = (value) => createHash('sha256').update(String(value)).digest();

function extractBearerToken(authHeader) {
  if (typeof authHeader !== 'string') return null;
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  const provided = match[1].trim();
  return provided || null;
}

function verifyStaticToken(provided, expectedToken) {
  if (!provided || !expectedToken) return false;
  return timingSafeEqual(sha256(provided), sha256(expectedToken));
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    ...CORS_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

async function readRawBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      const err = new Error('Payload too large');
      err.statusCode = 413;
      throw err;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readJsonBody(req) {
  const text = await readRawBody(req);
  if (!text.trim()) {
    const err = new Error('Empty request body');
    err.statusCode = 400;
    throw err;
  }
  try {
    return JSON.parse(text);
  } catch {
    const err = new Error('Parse error: invalid JSON');
    err.statusCode = 400;
    err.rpcCode = -32700;
    throw err;
  }
}

async function readTokenRequestParams(req) {
  const text = await readRawBody(req);
  const contentType = String(req.headers['content-type'] ?? '').toLowerCase();
  let params = {};
  if (contentType.includes('application/json')) {
    params = text.trim() ? JSON.parse(text) : {};
  } else {
    params = Object.fromEntries(new URLSearchParams(text));
  }
  // Support client_secret_basic header if a client passes client_id via Basic Auth
  const auth = String(req.headers.authorization ?? '');
  if (!params.client_id && auth.startsWith('Basic ')) {
    try {
      const decoded = Buffer.from(auth.slice(6).trim(), 'base64').toString('utf8');
      const idx = decoded.indexOf(':');
      if (idx > 0) params.client_id = decodeURIComponent(decoded.slice(0, idx));
    } catch {
      // Ignore malformed Basic header
    }
  }
  return params;
}

function executeTool(vault, name, args = {}) {
  switch (name) {
    case 'list_notes':
      return vault.listNotes(args);
    case 'read_note':
      return vault.readNote(args);
    case 'search_notes':
      return vault.searchNotes(args);
    case 'create_note':
      return vault.createNote(args);
    case 'update_note':
      return vault.updateNote(args);
    case 'patch_note':
      return vault.patchNote(args);
    case 'move_note':
      return vault.moveNote(args);
    case 'delete_note':
      return vault.deleteNote(args);
    case 'get_backlinks':
      return vault.getBacklinks(args);
    case 'list_tags':
      return vault.listTags();
    case 'daily_note':
      return vault.dailyNote(args);
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

function handleRpcMessage(vault, message) {
  if (!message || typeof message !== 'object' || message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
    return {
      jsonrpc: '2.0',
      id: message?.id ?? null,
      error: { code: -32600, message: 'Invalid Request' },
    };
  }

  const isNotification = !Object.prototype.hasOwnProperty.call(message, 'id');
  const { id, method, params = {} } = message;

  if (method.startsWith('notifications/')) {
    return null;
  }

  if (method === 'initialize') {
    const requestedVersion =
      typeof params?.protocolVersion === 'string' && params.protocolVersion.trim()
        ? params.protocolVersion.trim()
        : DEFAULT_PROTOCOL_VERSION;
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: requestedVersion,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: 'serverdude-obsidian-mcp',
          version: '1.1.0',
        },
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: TOOL_DEFINITIONS },
    };
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const toolArgs = params?.arguments ?? {};
    if (typeof toolName !== 'string' || !toolName) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Invalid params: "name" is required' },
      };
    }
    if (toolArgs !== null && typeof toolArgs !== 'object') {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Invalid params: "arguments" must be an object' },
      };
    }

    try {
      const output = executeTool(vault, toolName, toolArgs);
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
          isError: true,
        },
      };
    }
  }

  if (isNotification) return null;

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function createMcpApp({
  vaultDir,
  authToken,
  dailyNotesDir = 'Daily',
  timeZone = 'America/Los_Angeles',
  oauth = null,
}) {
  if (!vaultDir) {
    throw new Error('vaultDir is required');
  }
  if (!authToken || typeof authToken !== 'string' || authToken.trim().length < 16) {
    throw new Error('MCP_AUTH_TOKEN must be set (at least 16 characters)');
  }

  const vault = createVault(vaultDir, { dailyNotesDir, timeZone });
  const token = authToken.trim();

  const isAuthorized = (authHeader) => {
    const provided = extractBearerToken(authHeader);
    if (!provided) return false;
    if (verifyStaticToken(provided, token)) return true;
    if (oauth && oauth.verifyAccessToken(provided)) return true;
    return false;
  };

  return createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');

    if (req.method === 'OPTIONS') {
      res.writeHead(204, { ...SECURITY_HEADERS, ...CORS_HEADERS });
      res.end();
      return;
    }

    if (url.pathname === '/healthz' && req.method === 'GET') {
      sendJson(res, 200, { ok: true, oauthEnabled: Boolean(oauth) });
      return;
    }

    // MCP OAuth 2.1 Discovery & Endpoints (when Pocket ID OAuth broker is configured)
    if (oauth) {
      if (
        (url.pathname === '/.well-known/oauth-protected-resource' ||
          url.pathname === '/.well-known/oauth-protected-resource/mcp') &&
        req.method === 'GET'
      ) {
        sendJson(res, 200, oauth.getProtectedResourceMetadata());
        return;
      }

      if (url.pathname === '/.well-known/oauth-authorization-server' && req.method === 'GET') {
        sendJson(res, 200, oauth.getAuthorizationServerMetadata());
        return;
      }

      if (url.pathname === '/oauth/register' && req.method === 'POST') {
        try {
          const body = await readJsonBody(req);
          const result = oauth.registerClient(body);
          sendJson(res, result.status, result.body);
        } catch (err) {
          sendJson(res, err.statusCode ?? 400, { error: 'invalid_client_metadata', error_description: err.message });
        }
        return;
      }

      if (url.pathname === '/oauth/authorize' && req.method === 'GET') {
        try {
          const result = await oauth.startAuthorize(url.searchParams);
          if (result.status === 302) {
            res.writeHead(302, { ...SECURITY_HEADERS, Location: result.location, 'Cache-Control': 'no-store' });
            res.end();
          } else {
            sendJson(res, result.status, result.body);
          }
        } catch (err) {
          sendJson(res, 502, { error: 'server_error', error_description: err instanceof Error ? err.message : String(err) });
        }
        return;
      }

      if (url.pathname === '/oauth/pocket-callback' && req.method === 'GET') {
        try {
          const result = await oauth.handlePocketCallback(url.searchParams);
          if (result.status === 302) {
            res.writeHead(302, { ...SECURITY_HEADERS, Location: result.location, 'Cache-Control': 'no-store' });
            res.end();
          } else {
            sendJson(res, result.status, result.body);
          }
        } catch (err) {
          sendJson(res, 502, { error: 'server_error', error_description: err instanceof Error ? err.message : String(err) });
        }
        return;
      }

      if (url.pathname === '/oauth/token' && req.method === 'POST') {
        try {
          const params = await readTokenRequestParams(req);
          const result = oauth.exchangeToken(params);
          sendJson(res, result.status, result.body);
        } catch (err) {
          sendJson(res, err.statusCode ?? 400, { error: 'invalid_request', error_description: err.message });
        }
        return;
      }
    }

    if (url.pathname !== '/mcp') {
      sendJson(res, 404, { error: 'Not Found' });
      return;
    }

    if (!isAuthorized(req.headers.authorization)) {
      const wwwAuth = oauth
        ? `Bearer realm="obsidian-mcp", resource_metadata="${oauth.resourceMetadataUrl}"`
        : 'Bearer realm="obsidian-mcp"';
      sendJson(
        res,
        401,
        { error: 'Unauthorized' },
        { 'WWW-Authenticate': wwwAuth },
      );
      return;
    }

    if (req.method === 'GET') {
      res.writeHead(405, {
        ...SECURITY_HEADERS,
        ...CORS_HEADERS,
        Allow: 'POST, DELETE',
        'Content-Type': 'application/json; charset=utf-8',
      });
      res.end(JSON.stringify({ error: 'Method Not Allowed: use POST /mcp for Streamable HTTP' }));
      return;
    }

    if (req.method === 'DELETE') {
      res.writeHead(204, { ...SECURITY_HEADERS, ...CORS_HEADERS });
      res.end();
      return;
    }

    if (req.method !== 'POST') {
      res.writeHead(405, { ...SECURITY_HEADERS, ...CORS_HEADERS, Allow: 'POST, DELETE' });
      res.end();
      return;
    }

    let payload;
    try {
      payload = await readJsonBody(req);
    } catch (err) {
      const status = err.statusCode ?? 400;
      const rpcCode = err.rpcCode ?? -32600;
      sendJson(res, status, {
        jsonrpc: '2.0',
        id: null,
        error: { code: rpcCode, message: err.message },
      });
      return;
    }

    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        sendJson(res, 400, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Empty JSON-RPC batch' },
        });
        return;
      }
      const responses = payload.map((item) => handleRpcMessage(vault, item)).filter(Boolean);
      if (responses.length === 0) {
        res.writeHead(202, { ...SECURITY_HEADERS, ...CORS_HEADERS });
        res.end();
        return;
      }
      sendJson(res, 200, responses);
      return;
    }

    const response = handleRpcMessage(vault, payload);
    if (response === null) {
      res.writeHead(202, { ...SECURITY_HEADERS, ...CORS_HEADERS });
      res.end();
      return;
    }

    sendJson(res, 200, response);
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT ?? 8080);
  const vaultDir = process.env.VAULT_DIR ?? '/vault';
  const authToken = process.env.MCP_AUTH_TOKEN ?? '';
  const dailyNotesDir = process.env.DAILY_NOTES_DIR ?? 'Daily';
  const timeZone = process.env.TZ ?? 'America/Los_Angeles';

  let oauth = null;
  if (
    process.env.MCP_PUBLIC_URL &&
    process.env.OIDC_ISSUER_URL &&
    process.env.MCP_OIDC_CLIENT_ID &&
    process.env.MCP_OIDC_CLIENT_SECRET &&
    process.env.ALLOWED_OIDC_SUBS
  ) {
    oauth = createOAuthBroker({
      publicUrl: process.env.MCP_PUBLIC_URL,
      signingSecret: authToken,
      oidcIssuer: process.env.OIDC_ISSUER_URL,
      oidcClientId: process.env.MCP_OIDC_CLIENT_ID,
      oidcClientSecret: process.env.MCP_OIDC_CLIENT_SECRET,
      allowedSubs: process.env.ALLOWED_OIDC_SUBS.split(','),
    });
  }

  const server = createMcpApp({ vaultDir, authToken, dailyNotesDir, timeZone, oauth });
  server.listen(port, '0.0.0.0', () => {
    console.log(
      `serverdude-obsidian-mcp listening on :${port} (vault: ${vaultDir}, oauth: ${oauth ? 'enabled' : 'disabled'})`,
    );
  });
}
