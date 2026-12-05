// Obsidian vault operations for the Streamable HTTP MCP server.
// Zero external dependencies (Node 24 built-ins only).
import { randomBytes } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from 'node:path';

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function assertString(value, field) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`"${field}" must be a non-empty string`);
  }
  return value;
}

export function normalizeVaultRelPath(rawPath, { requireMarkdown = true, allowEmpty = false } = {}) {
  if (rawPath === undefined || rawPath === null || rawPath === '') {
    if (allowEmpty) return '';
    throw new Error('Path must be a non-empty string');
  }
  if (typeof rawPath !== 'string') {
    throw new Error('Path must be a string');
  }
  if (rawPath.includes('\0')) {
    throw new Error('Path contains invalid null byte');
  }

  let normalized = rawPath.trim().replaceAll('\\', '/').replace(/^\/+/, '').replace(/\/+$/, '');
  if (!normalized) {
    if (allowEmpty) return '';
    throw new Error('Path must be a non-empty string');
  }

  const segments = normalized.split('/').filter(Boolean);
  for (const seg of segments) {
    if (seg === '.' || seg === '..') {
      throw new Error(`Invalid path segment "${seg}"`);
    }
    if (seg.startsWith('.')) {
      throw new Error(`Access to hidden path "${seg}" is not allowed`);
    }
  }

  normalized = segments.join('/');
  if (requireMarkdown && !normalized.toLowerCase().endsWith('.md')) {
    normalized += '.md';
  }
  return normalized;
}

function isInsideDir(baseReal, targetPath) {
  const rel = relative(baseReal, targetPath);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

function assertNoSymlinkEscape(vaultReal, absTarget) {
  let cursor = absTarget;
  while (true) {
    if (existsSync(cursor)) {
      const realCursor = realpathSync(cursor);
      if (!isInsideDir(vaultReal, realCursor)) {
        throw new Error('Path escapes vault via symlink');
      }
      break;
    }
    const parent = dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
}

function resolveVaultTarget(vaultDir, relPath) {
  mkdirSync(vaultDir, { recursive: true });
  const vaultReal = realpathSync(vaultDir);
  const abs = relPath ? resolve(vaultReal, relPath) : vaultReal;
  if (!isInsideDir(vaultReal, abs)) {
    throw new Error('Path escapes vault directory');
  }
  assertNoSymlinkEscape(vaultReal, abs);
  return { vaultReal, abs };
}

function atomicWriteFile(absPath, content) {
  mkdirSync(dirname(absPath), { recursive: true });
  // Leading dot ensures Obsidian's file watcher ignores the temp file until rename.
  const tmpPath = join(
    dirname(absPath),
    `.mcp-tmp-${process.pid}-${randomBytes(6).toString('hex')}`,
  );
  try {
    writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o644 });
    renameSync(tmpPath, absPath);
  } catch (err) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup errors
    }
    throw err;
  }
}

function stripCodeBlocks(markdown) {
  // Remove fenced code blocks and inline code spans before scanning tags/links.
  return markdown
    .replace(/```[\s\S]*?```/g, '')
    .replace(/~~~[\s\S]*?~~~/g, '')
    .replace(/`[^`\n]+`/g, '');
}

export function parseFrontmatter(markdown) {
  const match = markdown.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  if (!match) {
    return { frontmatter: {}, body: markdown };
  }

  const rawYaml = match[1];
  const body = markdown.slice(match[0].length);
  const frontmatter = {};
  const lines = rawYaml.split(/\r?\n/);

  let currentListKey = null;
  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith('#')) continue;

    const listMatch = line.match(/^\s*-\s+(.*)$/);
    if (listMatch && currentListKey) {
      const val = listMatch[1].trim().replace(/^['"]|['"]$/g, '');
      if (val) frontmatter[currentListKey].push(val);
      continue;
    }

    currentListKey = null;
    const kvMatch = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!kvMatch) continue;

    const key = kvMatch[1].trim();
    const rawVal = kvMatch[2].trim();
    if (!rawVal) {
      frontmatter[key] = [];
      currentListKey = key;
    } else if (rawVal.startsWith('[') && rawVal.endsWith(']')) {
      frontmatter[key] = rawVal
        .slice(1, -1)
        .split(',')
        .map((item) => item.trim().replace(/^['"]|['"]$/g, ''))
        .filter(Boolean);
    } else {
      frontmatter[key] = rawVal.replace(/^['"]|['"]$/g, '');
    }
  }

  return { frontmatter, body };
}

export function extractTags(markdown) {
  const { frontmatter, body } = parseFrontmatter(markdown);
  const tags = new Set();

  const fmTags = frontmatter.tags ?? frontmatter.tag;
  if (Array.isArray(fmTags)) {
    for (const t of fmTags) {
      const cleaned = String(t).replace(/^#/, '').trim();
      if (cleaned) tags.add(cleaned);
    }
  } else if (typeof fmTags === 'string') {
    for (const part of fmTags.split(/[\s,]+/)) {
      const cleaned = part.replace(/^#/, '').trim();
      if (cleaned) tags.add(cleaned);
    }
  }

  const cleanedBody = stripCodeBlocks(body);
  const tagRe = /(?:^|[\s(])#([A-Za-z][A-Za-z0-9_/-]*)/gm;
  for (const m of cleanedBody.matchAll(tagRe)) {
    tags.add(m[1]);
  }

  return [...tags].sort();
}

export function extractWikilinks(markdown) {
  const { body } = parseFrontmatter(markdown);
  const cleaned = stripCodeBlocks(body);
  const links = new Set();
  const linkRe = /\[\[([^\]|#\n]+)(?:#[^\]|\n]+)?(?:\|[^\]\n]+)?\]\]/g;
  for (const m of cleaned.matchAll(linkRe)) {
    const target = m[1].trim();
    if (target) links.add(target);
  }
  return [...links].sort();
}

function walkMarkdownFiles(vaultReal, currentAbs, results) {
  let entries;
  try {
    entries = readdirSync(currentAbs, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (entry.name.startsWith('.')) continue;
    const full = join(currentAbs, entry.name);

    let stat;
    try {
      const lstat = lstatSync(full);
      if (lstat.isSymbolicLink()) {
        const realTarget = realpathSync(full);
        if (!isInsideDir(vaultReal, realTarget)) continue;
      }
      stat = statSync(full);
    } catch {
      continue;
    }

    if (stat.isDirectory()) {
      walkMarkdownFiles(vaultReal, full, results);
    } else if (stat.isFile() && extname(entry.name).toLowerCase() === '.md') {
      const rel = relative(vaultReal, full).replaceAll('\\', '/');
      results.push({
        path: rel,
        abs: full,
        size: stat.size,
        modifiedAt: stat.mtime.toISOString(),
      });
    }
  }
}

function formatFrontmatterBlock(frontmatter) {
  const lines = ['---'];
  for (const [key, value] of Object.entries(frontmatter)) {
    if (Array.isArray(value)) {
      lines.push(`${key}:`);
      for (const item of value) {
        lines.push(`  - ${String(item)}`);
      }
    } else if (value !== undefined && value !== null) {
      lines.push(`${key}: ${String(value)}`);
    }
  }
  lines.push('---', '');
  return lines.join('\n');
}

function appendUnderMarkdownHeading(content, headingText, addition) {
  const targetNorm = headingText.replace(/^#+\s*/, '').trim().toLowerCase();
  if (!targetNorm) {
    throw new Error('"heading" must be a non-empty heading title');
  }

  const lines = content.split(/\r?\n/);
  let foundIndex = -1;
  let foundLevel = 0;

  for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(/^(#{1,6})\s+(.*?)\s*#*$/);
    if (match && match[2].trim().toLowerCase() === targetNorm) {
      foundIndex = i;
      foundLevel = match[1].length;
      break;
    }
  }

  if (foundIndex === -1) {
    throw new Error(`Heading "${headingText}" not found in note`);
  }

  let insertIndex = lines.length;
  for (let i = foundIndex + 1; i < lines.length; i++) {
    const match = lines[i].match(/^(#{1,6})\s+/);
    if (match && match[1].length <= foundLevel) {
      insertIndex = i;
      break;
    }
  }

  // Trim trailing blank lines right before the next heading so spacing stays neat.
  let tail = insertIndex;
  while (tail > foundIndex + 1 && lines[tail - 1].trim() === '') {
    tail--;
  }

  const before = lines.slice(0, tail);
  const after = lines.slice(insertIndex);
  const addLines = addition.replace(/\r\n/g, '\n').split('\n');

  const out = [...before, ...addLines];
  if (after.length > 0) {
    out.push('', ...after);
  }
  return out.join('\n') + (content.endsWith('\n') ? '\n' : '');
}

function getTodayIsoDate(timeZone) {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: timeZone || 'UTC',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(new Date());
  const byType = Object.fromEntries(parts.map((p) => [p.type, p.value]));
  return `${byType.year}-${byType.month}-${byType.day}`;
}

export function createVault(vaultDir, { dailyNotesDir = 'Daily', timeZone = 'America/Los_Angeles' } = {}) {
  mkdirSync(vaultDir, { recursive: true });

  const listAllFiles = (folder = '') => {
    const relFolder = normalizeVaultRelPath(folder, { requireMarkdown: false, allowEmpty: true });
    const { vaultReal, abs } = resolveVaultTarget(vaultDir, relFolder);
    if (!existsSync(abs)) {
      return [];
    }
    const files = [];
    walkMarkdownFiles(vaultReal, abs, files);
    files.sort((a, b) => a.path.localeCompare(b.path));
    return files;
  };

  return {
    listNotes({ folder = '', limit = 200 } = {}) {
      const max = Math.max(1, Math.min(Number(limit) || 200, 1000));
      const files = listAllFiles(folder);
      return {
        total: files.length,
        truncated: files.length > max,
        notes: files.slice(0, max).map(({ path, size, modifiedAt }) => ({
          path,
          size,
          modifiedAt,
        })),
      };
    },

    readNote({ path: notePath }) {
      const rel = normalizeVaultRelPath(assertString(notePath, 'path'));
      const { abs } = resolveVaultTarget(vaultDir, rel);
      if (!existsSync(abs)) {
        throw new Error(`Note not found: ${rel}`);
      }
      const stat = statSync(abs);
      if (!stat.isFile()) {
        throw new Error(`Path is not a file: ${rel}`);
      }
      const content = readFileSync(abs, 'utf8');
      const { frontmatter } = parseFrontmatter(content);
      return {
        path: rel,
        size: stat.size,
        modifiedAt: stat.mtime.toISOString(),
        frontmatter,
        tags: extractTags(content),
        wikilinks: extractWikilinks(content),
        content,
      };
    },

    searchNotes({ query, folder = '', tag = '', limit = 25 } = {}) {
      const q = typeof query === 'string' ? query.trim().toLowerCase() : '';
      const tagFilter = typeof tag === 'string' ? tag.replace(/^#/, '').trim().toLowerCase() : '';
      if (!q && !tagFilter) {
        throw new Error('Provide at least one of "query" or "tag"');
      }

      const max = Math.max(1, Math.min(Number(limit) || 25, 100));
      const files = listAllFiles(folder);
      const matches = [];

      for (const file of files) {
        if (matches.length >= max) break;
        let content;
        try {
          content = readFileSync(file.abs, 'utf8');
        } catch {
          continue;
        }

        const tags = extractTags(content);
        if (tagFilter && !tags.some((t) => t.toLowerCase() === tagFilter || t.toLowerCase().startsWith(`${tagFilter}/`))) {
          continue;
        }

        if (!q) {
          matches.push({ path: file.path, tags, snippets: [] });
          continue;
        }

        const pathMatch = file.path.toLowerCase().includes(q);
        const lines = content.split(/\r?\n/);
        const snippets = [];
        for (let i = 0; i < lines.length; i++) {
          if (lines[i].toLowerCase().includes(q)) {
            snippets.push({ line: i + 1, text: lines[i].slice(0, 240) });
            if (snippets.length >= 5) break;
          }
        }

        if (pathMatch || snippets.length > 0) {
          matches.push({ path: file.path, tags, snippets });
        }
      }

      return { count: matches.length, matches };
    },

    createNote({ path: notePath, content = '', tags = [], overwrite = false }) {
      const rel = normalizeVaultRelPath(assertString(notePath, 'path'));
      const { abs } = resolveVaultTarget(vaultDir, rel);
      if (existsSync(abs) && !overwrite) {
        throw new Error(`Note already exists: ${rel} (set overwrite=true to replace)`);
      }

      let body = typeof content === 'string' ? content : '';
      if (Array.isArray(tags) && tags.length > 0 && !body.startsWith('---\n') && !body.startsWith('---\r\n')) {
        const cleanedTags = tags.map((t) => String(t).replace(/^#/, '').trim()).filter(Boolean);
        if (cleanedTags.length > 0) {
          body = `${formatFrontmatterBlock({ tags: cleanedTags })}${body}`;
        }
      }

      atomicWriteFile(abs, body);
      return { path: rel, bytes: Buffer.byteLength(body, 'utf8'), created: true };
    },

    updateNote({ path: notePath, content, mode = 'replace' }) {
      const rel = normalizeVaultRelPath(assertString(notePath, 'path'));
      if (typeof content !== 'string') {
        throw new Error('"content" must be a string');
      }
      const { abs } = resolveVaultTarget(vaultDir, rel);
      if (!existsSync(abs)) {
        throw new Error(`Note not found: ${rel}`);
      }

      let nextContent;
      if (mode === 'replace') {
        nextContent = content;
      } else if (mode === 'append') {
        const existing = readFileSync(abs, 'utf8');
        const sep = existing.length > 0 && !existing.endsWith('\n') ? '\n' : '';
        nextContent = `${existing}${sep}${content}`;
      } else if (mode === 'prepend') {
        const existing = readFileSync(abs, 'utf8');
        const sep = content.length > 0 && !content.endsWith('\n') ? '\n' : '';
        nextContent = `${content}${sep}${existing}`;
      } else {
        throw new Error(`Invalid mode "${mode}" (expected replace, append, or prepend)`);
      }

      atomicWriteFile(abs, nextContent);
      return { path: rel, mode, bytes: Buffer.byteLength(nextContent, 'utf8') };
    },

    patchNote({ path: notePath, old_text, new_text, replace_all = false, heading, append_under_heading }) {
      const rel = normalizeVaultRelPath(assertString(notePath, 'path'));
      const { abs } = resolveVaultTarget(vaultDir, rel);
      if (!existsSync(abs)) {
        throw new Error(`Note not found: ${rel}`);
      }

      const existing = readFileSync(abs, 'utf8');
      let updated;

      if (heading !== undefined && append_under_heading !== undefined) {
        if (typeof append_under_heading !== 'string') {
          throw new Error('"append_under_heading" must be a string');
        }
        updated = appendUnderMarkdownHeading(existing, assertString(heading, 'heading'), append_under_heading);
      } else if (old_text !== undefined && new_text !== undefined) {
        if (typeof old_text !== 'string' || old_text.length === 0) {
          throw new Error('"old_text" must be a non-empty string');
        }
        if (typeof new_text !== 'string') {
          throw new Error('"new_text" must be a string');
        }
        const parts = existing.split(old_text);
        const occurrences = parts.length - 1;
        if (occurrences === 0) {
          throw new Error(`"old_text" was not found in ${rel}`);
        }
        if (occurrences > 1 && !replace_all) {
          throw new Error(
            `"old_text" matched ${occurrences} times in ${rel}; provide more surrounding context or set replace_all=true`,
          );
        }
        updated = replace_all
          ? parts.join(new_text)
          : existing.slice(0, existing.indexOf(old_text)) +
            new_text +
            existing.slice(existing.indexOf(old_text) + old_text.length);
      } else {
        throw new Error(
          'Provide either ("old_text" and "new_text") or ("heading" and "append_under_heading")',
        );
      }

      atomicWriteFile(abs, updated);
      return { path: rel, bytes: Buffer.byteLength(updated, 'utf8'), patched: true };
    },

    moveNote({ from_path, to_path, overwrite = false }) {
      const fromRel = normalizeVaultRelPath(assertString(from_path, 'from_path'));
      const toRel = normalizeVaultRelPath(assertString(to_path, 'to_path'));
      const { abs: fromAbs } = resolveVaultTarget(vaultDir, fromRel);
      const { abs: toAbs } = resolveVaultTarget(vaultDir, toRel);

      if (!existsSync(fromAbs)) {
        throw new Error(`Source note not found: ${fromRel}`);
      }
      if (existsSync(toAbs) && !overwrite) {
        throw new Error(`Destination note already exists: ${toRel}`);
      }

      mkdirSync(dirname(toAbs), { recursive: true });
      renameSync(fromAbs, toAbs);
      return { from: fromRel, to: toRel, moved: true };
    },

    deleteNote({ path: notePath, permanent = false }) {
      const rel = normalizeVaultRelPath(assertString(notePath, 'path'));
      const { vaultReal, abs } = resolveVaultTarget(vaultDir, rel);
      if (!existsSync(abs)) {
        throw new Error(`Note not found: ${rel}`);
      }

      if (permanent) {
        unlinkSync(abs);
        return { path: rel, deleted: true, trashed: false };
      }

      const trashDir = join(vaultReal, '.trash');
      mkdirSync(trashDir, { recursive: true });
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      const safeFlat = rel.replaceAll('/', '__');
      const trashName = `${stamp}--${safeFlat}`;
      renameSync(abs, join(trashDir, trashName));
      return { path: rel, deleted: true, trashed: true, trashPath: `.trash/${trashName}` };
    },

    getBacklinks({ path: notePath }) {
      const rel = normalizeVaultRelPath(assertString(notePath, 'path'));
      const relNoExt = rel.replace(/\.md$/i, '').toLowerCase();
      const baseNoExt = basename(rel, '.md').toLowerCase();

      const files = listAllFiles();
      const backlinks = [];

      for (const file of files) {
        if (file.path.toLowerCase() === rel.toLowerCase()) continue;
        let content;
        try {
          content = readFileSync(file.abs, 'utf8');
        } catch {
          continue;
        }
        const links = extractWikilinks(content);
        const matched = links.filter((link) => {
          const norm = link.replace(/\.md$/i, '').replace(/^\/+/, '').toLowerCase();
          return norm === relNoExt || norm === baseNoExt;
        });
        if (matched.length > 0) {
          backlinks.push({ path: file.path, links: matched });
        }
      }

      return { target: rel, count: backlinks.length, backlinks };
    },

    listTags() {
      const files = listAllFiles();
      const counts = new Map();

      for (const file of files) {
        let content;
        try {
          content = readFileSync(file.abs, 'utf8');
        } catch {
          continue;
        }
        for (const tag of extractTags(content)) {
          counts.set(tag, (counts.get(tag) ?? 0) + 1);
        }
      }

      const tags = [...counts.entries()]
        .map(([tag, count]) => ({ tag, count }))
        .sort((a, b) => b.count - a.count || a.tag.localeCompare(b.tag));

      return { total: tags.length, tags };
    },

    dailyNote({ date, append, create_if_missing = true } = {}) {
      const targetDate = date ? assertString(date, 'date').trim() : getTodayIsoDate(timeZone);
      if (!DATE_RE.test(targetDate)) {
        throw new Error(`Invalid date "${targetDate}" (expected YYYY-MM-DD)`);
      }

      const folderNorm = normalizeVaultRelPath(dailyNotesDir, {
        requireMarkdown: false,
        allowEmpty: true,
      });
      const rel = folderNorm ? `${folderNorm}/${targetDate}.md` : `${targetDate}.md`;
      const { abs } = resolveVaultTarget(vaultDir, rel);

      if (!existsSync(abs)) {
        if (!create_if_missing && append === undefined) {
          throw new Error(`Daily note not found: ${rel}`);
        }
        const initial = `# ${targetDate}\n\n`;
        atomicWriteFile(abs, initial);
      }

      if (typeof append === 'string' && append.length > 0) {
        const existing = readFileSync(abs, 'utf8');
        const sep = existing.length > 0 && !existing.endsWith('\n') ? '\n' : '';
        atomicWriteFile(abs, `${existing}${sep}${append}\n`);
      }

      const content = readFileSync(abs, 'utf8');
      return {
        date: targetDate,
        path: rel,
        content,
      };
    },
  };
}
