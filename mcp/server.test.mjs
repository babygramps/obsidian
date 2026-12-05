import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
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
    assert.deepEqual(await health.json(), { ok: true });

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
