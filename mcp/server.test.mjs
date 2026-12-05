import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createOAuthBroker } from './oauth.mjs';
import { createMcpApp } from './server.mjs';
import { createVault, extractTags, extractWikilinks, normalizeVaultRelPath, parseFrontmatter } from './vault.mjs';

const TEST_TOKEN = 'test-obsidian-mcp-token-0123456789abcdef';

describe('vault helpers & security', () => {
  it('normalizes valid relative paths and rejects traversal/hidden paths', () => {
    assert.equal(normalizeVaultRelPath('Projects/Alpha'), 'Projects/Alpha.md');
    assert.equal(normalizeVaultRelPath('/Projects\\Beta.md/'), 'Projects/Beta.md');
    assert.throws(() => normalizeVaultRelPath('../outside.md'), /Invalid path segment/);
    assert.throws(() => normalizeVaultRelPath('Projects/../../etc/passwd'), /Invalid path segment/);
    assert.throws(() => normalizeVaultRelPath('.obsidian/app.json'), /hidden path/);
    assert.throws(() => normalizeVaultRelPath('.git/config'), /hidden path/);
    assert.throws(() => normalizeVaultRelPath('notes/bad\0name.md'), /null byte/);
  });

  it('extracts YAML frontmatter, inline tags, and wikilinks while ignoring code blocks', () => {
    const md = [
      '---',
      'title: Roadmap',
      'tags:',
      '  - project/obsidian',
      '  - personal',
      '---',
      '# Roadmap',
      'Link to [[Serverdude Setup|Serverdude]] and [[Daily/2026-12-04#Tasks]].',
      'Inline #homelab and #ai/mcp tags.',
      '```md',
      'Not a tag #ignored and not a link [[IgnoredNote]]',
      '```',
      'Inline code `#also-ignored` and `[[AlsoIgnored]]`.',
    ].join('\n');

    const { frontmatter } = parseFrontmatter(md);
    assert.equal(frontmatter.title, 'Roadmap');
    assert.deepEqual(frontmatter.tags, ['project/obsidian', 'personal']);
    assert.deepEqual(extractTags(md), ['ai/mcp', 'homelab', 'personal', 'project/obsidian']);
    assert.deepEqual(extractWikilinks(md), ['Daily/2026-12-04', 'Serverdude Setup']);
  });

  it('blocks symlink escapes outside the vault', () => {
    const root = mkdtempSync(join(tmpdir(), 'obsidian-vault-sym-'));
    const vaultDir = join(root, 'vault');
    const outsideDir = join(root, 'outside');
    mkdirSync(vaultDir, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(join(outsideDir, 'secret.md'), 'top secret', 'utf8');
    symlinkSync(outsideDir, join(vaultDir, 'escaped'));

    try {
      const vault = createVault(vaultDir);
      assert.throws(() => vault.readNote({ path: 'escaped/secret.md' }), /symlink/i);
      assert.throws(() => vault.createNote({ path: 'escaped/new.md', content: 'x' }), /symlink/i);
      const listed = vault.listNotes();
      assert.equal(listed.total, 0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('vault CRUD, patching, backlinks, tags, and daily notes', () => {
  let vaultDir;
  let vault;

  before(() => {
    vaultDir = mkdtempSync(join(tmpdir(), 'obsidian-vault-crud-'));
    vault = createVault(vaultDir, { dailyNotesDir: 'Daily', timeZone: 'America/Los_Angeles' });
  });

  after(() => {
    rmSync(vaultDir, { recursive: true, force: true });
  });

  it('creates, reads, updates, patches, moves, searches, and soft-deletes notes', () => {
    const created = vault.createNote({
      path: 'Projects/Serverdude',
      content: '# Serverdude\n\n## Tasks\n- Deploy Obsidian\n\n## Notes\nSee [[Home]].\n',
      tags: ['homelab', 'obsidian'],
    });
    assert.equal(created.path, 'Projects/Serverdude.md');

    assert.throws(
      () => vault.createNote({ path: 'Projects/Serverdude', content: 'dup' }),
      /already exists/,
    );

    vault.createNote({
      path: 'Home',
      content: '# Home\n\nWorking on [[Serverdude]] and [[Projects/Serverdude|Obsidian Stack]]. #index\n',
    });

    const read = vault.readNote({ path: 'Projects/Serverdude' });
    assert.deepEqual(read.tags, ['homelab', 'obsidian']);
    assert.deepEqual(read.wikilinks, ['Home']);

    // Patch under heading
    vault.patchNote({
      path: 'Projects/Serverdude',
      heading: 'Tasks',
      append_under_heading: '- Wire up MCP server',
    });
    const afterHeadingPatch = vault.readNote({ path: 'Projects/Serverdude' }).content;
    assert.match(afterHeadingPatch, /- Deploy Obsidian\n- Wire up MCP server\n\n## Notes/);

    // Patch exact text
    vault.patchNote({
      path: 'Projects/Serverdude',
      old_text: '- Deploy Obsidian',
      new_text: '- [x] Deploy Obsidian',
    });
    assert.match(vault.readNote({ path: 'Projects/Serverdude' }).content, /- \[x\] Deploy Obsidian/);

    // Update append
    vault.updateNote({ path: 'Home', mode: 'append', content: '\nExtra line.' });
    assert.match(vault.readNote({ path: 'Home' }).content, /Extra line\./);

    // Backlinks
    const backlinks = vault.getBacklinks({ path: 'Projects/Serverdude.md' });
    assert.equal(backlinks.count, 1);
    assert.equal(backlinks.backlinks[0].path, 'Home.md');

    // Tags
    const tags = vault.listTags();
    assert.ok(tags.tags.some((t) => t.tag === 'homelab' && t.count === 1));
    assert.ok(tags.tags.some((t) => t.tag === 'index' && t.count === 1));

    // Search
    const search = vault.searchNotes({ query: 'Wire up MCP', tag: 'homelab' });
    assert.equal(search.count, 1);
    assert.equal(search.matches[0].path, 'Projects/Serverdude.md');

    // Daily note
    const daily = vault.dailyNote({ date: '2026-12-04', append: '- Set up Serverdude Obsidian' });
    assert.equal(daily.path, 'Daily/2026-12-04.md');
    assert.match(daily.content, /# 2026-12-04/);
    assert.match(daily.content, /Set up Serverdude Obsidian/);

    // Move
    const moved = vault.moveNote({ from_path: 'Home', to_path: 'Archive/Home' });
    assert.equal(moved.to, 'Archive/Home.md');
    assert.equal(existsSync(join(vaultDir, 'Home.md')), false);
    assert.equal(existsSync(join(vaultDir, 'Archive/Home.md')), true);

    // Soft delete moves to .trash/
    const deleted = vault.deleteNote({ path: 'Archive/Home' });
    assert.equal(deleted.trashed, true);
    assert.ok(deleted.trashPath.startsWith('.trash/'));
    assert.equal(existsSync(join(vaultDir, deleted.trashPath)), true);
    assert.match(readFileSync(join(vaultDir, deleted.trashPath), 'utf8'), /Extra line\./);
  });
});

describe('Streamable HTTP MCP server', () => {
  let vaultDir;
  let server;
  let baseUrl;

  before(async () => {
    vaultDir = mkdtempSync(join(tmpdir(), 'obsidian-mcp-http-'));
    server = createMcpApp({ vaultDir, authToken: TEST_TOKEN });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    baseUrl = `http://127.0.0.1:${port}`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    rmSync(vaultDir, { recursive: true, force: true });
  });

  const rpc = (body, token = TEST_TOKEN) =>
    fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: typeof body === 'string' ? body : JSON.stringify(body),
    });

  it('serves /healthz without auth and rejects unauthenticated /mcp', async () => {
    const health = await fetch(`${baseUrl}/healthz`);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { ok: true, oauthEnabled: false });

    const noAuth = await rpc({ jsonrpc: '2.0', id: 1, method: 'ping' }, '');
    assert.equal(noAuth.status, 401);

    const wrongAuth = await rpc({ jsonrpc: '2.0', id: 1, method: 'ping' }, 'wrong-token');
    assert.equal(wrongAuth.status, 401);
  });

  it('handles initialize, notifications/initialized, tools/list, and tools/call', async () => {
    const initRes = await rpc({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-03-26', clientInfo: { name: 'test', version: '1.0' } },
    });
    assert.equal(initRes.status, 200);
    const initJson = await initRes.json();
    assert.equal(initJson.result.protocolVersion, '2025-03-26');
    assert.equal(initJson.result.serverInfo.name, 'serverdude-obsidian-mcp');

    const notifRes = await rpc({ jsonrpc: '2.0', method: 'notifications/initialized' });
    assert.equal(notifRes.status, 202);

    const listRes = await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    assert.equal(listRes.status, 200);
    const listJson = await listRes.json();
    const names = listJson.result.tools.map((t) => t.name);
    assert.ok(names.includes('create_note'));
    assert.ok(names.includes('patch_note'));
    assert.ok(names.includes('daily_note'));

    const createRes = await rpc({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'create_note',
        arguments: { path: 'Inbox/Hello', content: '# Hello\nFrom MCP! #test' },
      },
    });
    assert.equal(createRes.status, 200);
    const createJson = await createRes.json();
    assert.equal(createJson.result.isError, false);
    const createPayload = JSON.parse(createJson.result.content[0].text);
    assert.equal(createPayload.path, 'Inbox/Hello.md');

    const readRes = await rpc({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'read_note', arguments: { path: 'Inbox/Hello' } },
    });
    const readJson = await readRes.json();
    assert.equal(readJson.result.isError, false);
    const note = JSON.parse(readJson.result.content[0].text);
    assert.deepEqual(note.tags, ['test']);
    assert.match(note.content, /From MCP!/);

    // Tool error returns isError: true rather than crashing
    const errRes = await rpc({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'read_note', arguments: { path: '../etc/passwd' } },
    });
    const errJson = await errRes.json();
    assert.equal(errJson.result.isError, true);
    assert.match(errJson.result.content[0].text, /Invalid path segment/);
  });

  it('handles GET/DELETE /mcp and invalid JSON cleanly', async () => {
    const getRes = await fetch(`${baseUrl}/mcp`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${TEST_TOKEN}` },
    });
    assert.equal(getRes.status, 405);

    const delRes = await fetch(`${baseUrl}/mcp`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${TEST_TOKEN}` },
    });
    assert.equal(delRes.status, 204);

    const badJson = await rpc('{not valid json');
    assert.equal(badJson.status, 400);
    const badJsonBody = await badJson.json();
    assert.equal(badJsonBody.error.code, -32700);
  });
});

describe('MCP OAuth 2.1 + DCR + Pocket ID RS256 broker', () => {
  const ALLOWED_SUB = 'bce3fda5-1333-4ec9-8a9b-cbaa6efbf99f';
  const POCKET_CLIENT_ID = 'pocket-mcp-client-id';
  const POCKET_CLIENT_SECRET = 'pocket-mcp-client-secret';
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'test-kid-1', use: 'sig', alg: 'RS256' };

  let vaultDir;
  let server;
  let baseUrl;
  let nextMockSub = ALLOWED_SUB;
  let lastMockNonce = null;

  function makeRs256Jwt(payload) {
    const h = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'test-kid-1' })).toString('base64url');
    const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = cryptoSign('RSA-SHA256', Buffer.from(`${h}.${p}`), privateKey).toString('base64url');
    return `${h}.${p}.${sig}`;
  }

  before(async () => {
    vaultDir = mkdtempSync(join(tmpdir(), 'obsidian-mcp-oauth-'));
    const mockFetch = async (url, opts) => {
      const u = String(url);
      if (u === 'https://id.bigdogflip.com/.well-known/openid-configuration') {
        return new Response(
          JSON.stringify({
            issuer: 'https://id.bigdogflip.com',
            authorization_endpoint: 'https://id.bigdogflip.com/authorize',
            token_endpoint: 'https://id.bigdogflip.com/api/oidc/token',
            jwks_uri: 'https://id.bigdogflip.com/.well-known/jwks.json',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (u === 'https://id.bigdogflip.com/.well-known/jwks.json') {
        return new Response(JSON.stringify({ keys: [jwk] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (u === 'https://id.bigdogflip.com/api/oidc/token') {
        const form = new URLSearchParams(opts.body);
        assert.equal(form.get('client_id'), POCKET_CLIENT_ID);
        assert.equal(form.get('client_secret'), POCKET_CLIENT_SECRET);
        const now = Math.floor(Date.now() / 1000);
        const idToken = makeRs256Jwt({
          iss: 'https://id.bigdogflip.com',
          aud: POCKET_CLIENT_ID,
          sub: nextMockSub,
          nonce: lastMockNonce,
          iat: now,
          exp: now + 300,
        });
        return new Response(JSON.stringify({ access_token: 'upstream-at', id_token: idToken }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      throw new Error(`Unexpected fetch: ${u}`);
    };

    const oauth = createOAuthBroker({
      publicUrl: 'https://obsidian-mcp.bigdogflip.com',
      signingSecret: TEST_TOKEN,
      oidcIssuer: 'https://id.bigdogflip.com',
      oidcClientId: POCKET_CLIENT_ID,
      oidcClientSecret: POCKET_CLIENT_SECRET,
      allowedSubs: [ALLOWED_SUB],
      fetchImpl: mockFetch,
    });

    server = createMcpApp({ vaultDir, authToken: TEST_TOKEN, oauth });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    rmSync(vaultDir, { recursive: true, force: true });
  });

  it('advertises OAuth metadata, rejects untrusted redirect URIs, and completes full PKCE flow', async () => {
    // 1. 401 advertises resource_metadata
    const unauth = await fetch(`${baseUrl}/mcp`, { method: 'POST', body: '{}' });
    assert.equal(unauth.status, 401);
    assert.match(unauth.headers.get('www-authenticate'), /resource_metadata="https:\/\/obsidian-mcp\.bigdogflip\.com\/\.well-known\/oauth-protected-resource"/);

    // 2. Discovery endpoints
    const prm = await (await fetch(`${baseUrl}/.well-known/oauth-protected-resource`)).json();
    assert.equal(prm.resource, 'https://obsidian-mcp.bigdogflip.com/mcp');
    const asMeta = await (await fetch(`${baseUrl}/.well-known/oauth-authorization-server`)).json();
    assert.equal(asMeta.registration_endpoint, 'https://obsidian-mcp.bigdogflip.com/oauth/register');

    // 3. DCR blocks evil redirect URIs (including non-loopback http)
    const badReg = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['https://evil.example/cb'] }),
    });
    assert.equal(badReg.status, 400);

    const badHttpReg = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['http://evil.example:63574/callback/abc'] }),
    });
    assert.equal(badHttpReg.status, 400);

    // 4. DCR allows Claude.ai, ChatGPT, and RFC 8252 loopback (Codex CLI) redirect URIs
    const regRes = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Claude',
        redirect_uris: [
          'https://claude.ai/api/mcp/auth_callback',
          'https://chatgpt.com/connector/oauth/abc123',
          'https://oauth-redirect.googleusercontent.com/r/gemini-app',
          'http://127.0.0.1:63574/callback/a01bgSD6aHHR',
        ],
      }),
    });
    assert.equal(regRes.status, 201);
    const { client_id } = await regRes.json();
    assert.ok(client_id.startsWith('obs_'));

    // 5. /oauth/authorize redirects to Pocket ID
    const verifier = 'client-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz';
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const authUrl = new URL(`${baseUrl}/oauth/authorize`);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', client_id);
    authUrl.searchParams.set('redirect_uri', 'https://claude.ai/api/mcp/auth_callback');
    authUrl.searchParams.set('state', 'claude-state-123');
    authUrl.searchParams.set('code_challenge', challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');

    const authRes = await fetch(authUrl, { redirect: 'manual' });
    assert.equal(authRes.status, 302);
    const pocketLoc = new URL(authRes.headers.get('location'));
    assert.equal(pocketLoc.origin, 'https://id.bigdogflip.com');
    assert.equal(pocketLoc.pathname, '/authorize');
    const upstreamState = pocketLoc.searchParams.get('state');
    lastMockNonce = pocketLoc.searchParams.get('nonce');

    // 6. Pocket ID callback verifies RS256 ID token + allowed sub and redirects back to Claude.ai
    nextMockSub = ALLOWED_SUB;
    const cbRes = await fetch(`${baseUrl}/oauth/pocket-callback?code=pocket-code-xyz&state=${encodeURIComponent(upstreamState)}`, {
      redirect: 'manual',
    });
    assert.equal(cbRes.status, 302);
    const claudeLoc = new URL(cbRes.headers.get('location'));
    assert.equal(`${claudeLoc.origin}${claudeLoc.pathname}`, 'https://claude.ai/api/mcp/auth_callback');
    assert.equal(claudeLoc.searchParams.get('state'), 'claude-state-123');
    const mcpCode = claudeLoc.searchParams.get('code');
    assert.ok(mcpCode);

    // 7. Token exchange verifies PKCE S256 and mints access + refresh tokens
    const tokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: mcpCode,
        client_id,
        redirect_uri: 'https://claude.ai/api/mcp/auth_callback',
        code_verifier: verifier,
      }).toString(),
    });
    assert.equal(tokRes.status, 200);
    const tokens = await tokRes.json();
    assert.ok(tokens.access_token);
    assert.ok(tokens.refresh_token);

    // 8. Access token authenticates /mcp tools/list
    const mcpRes = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${tokens.access_token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(mcpRes.status, 200);
    const mcpJson = await mcpRes.json();
    assert.equal(mcpJson.result.tools.length, 11);

    // 9. Refresh token mints a new access token
    const refreshRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tokens.refresh_token,
        client_id,
      }).toString(),
    });
    assert.equal(refreshRes.status, 200);
    const refreshed = await refreshRes.json();
    assert.ok(refreshed.access_token);

    // 10. Unauthorized Pocket ID subject is rejected with access_denied
    const authRes2 = await fetch(authUrl, { redirect: 'manual' });
    const pocketLoc2 = new URL(authRes2.headers.get('location'));
    lastMockNonce = pocketLoc2.searchParams.get('nonce');
    nextMockSub = '00000000-0000-0000-0000-000000000099';
    const cbDenied = await fetch(
      `${baseUrl}/oauth/pocket-callback?code=pocket-code-bad&state=${encodeURIComponent(pocketLoc2.searchParams.get('state'))}`,
      { redirect: 'manual' },
    );
    assert.equal(cbDenied.status, 302);
    const deniedLoc = new URL(cbDenied.headers.get('location'));
    assert.equal(deniedLoc.searchParams.get('error'), 'access_denied');
  });
});
