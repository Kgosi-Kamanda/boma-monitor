import { execFile } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';

export const HOME = os.homedir();
export const DAY_MS = 86_400_000;

/**
 * Run a program without a shell. Never throws: returns { ok, code, stdout, stderr }.
 * Git is told never to prompt and never to take optional locks, so a background
 * scan can't hang on a password prompt or block a git command you're running.
 */
export function run(cmd, args, { cwd, timeout = 30_000, input, env } = {}) {
  return new Promise((resolve) => {
    const child = execFile(
      cmd,
      args,
      {
        cwd,
        timeout,
        maxBuffer: 64 * 1024 * 1024,
        env: {
          ...process.env,
          GIT_TERMINAL_PROMPT: '0',
          GIT_OPTIONAL_LOCKS: '0',
          GIT_SSH_COMMAND: 'ssh -o BatchMode=yes -o ConnectTimeout=10',
          LC_ALL: 'C',
          ...env,
        },
      },
      (err, stdout, stderr) => {
        resolve({
          ok: !err,
          code: err ? (typeof err.code === 'number' ? err.code : -1) : 0,
          stdout: String(stdout ?? ''),
          stderr: String(stderr ?? ''),
        });
      },
    );
    if (input !== undefined) {
      child.stdin.end(input);
    }
  });
}

export const git = (repo, args, opts) => run('git', ['-C', repo, ...args], opts);

/** Map over items with at most `limit` running at once. */
export async function pool(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return results;
}

export function expandHome(p) {
  if (!p) return p;
  if (p === '~') return HOME;
  if (p.startsWith('~/')) return path.join(HOME, p.slice(2));
  return p;
}

export function tilde(p) {
  if (!p) return p;
  if (p === HOME) return '~';
  if (p.startsWith(HOME + path.sep)) return '~' + p.slice(HOME.length);
  return p;
}

/** True when `child` is `parent` or sits somewhere beneath it. */
export function isWithin(child, parent) {
  if (child === parent) return true;
  const rel = path.relative(parent, child);
  return !!rel && !rel.startsWith('..') && !path.isAbsolute(rel);
}

export function daysBetween(a, b) {
  return Math.floor((b - a) / DAY_MS);
}

export function daysUntil(date, now = Date.now()) {
  return Math.floor((date.getTime() - now) / DAY_MS);
}

export function plural(n, word, many = word + 's') {
  return `${n} ${n === 1 ? word : many}`;
}

/** Normalise any git remote URL to "host/owner/name" so clones of one repo group together. */
export function normalizeRemote(url) {
  if (!url) return null;
  let u = url.trim();
  u = u.replace(/^[a-z+]+:\/\//i, ''); // scheme
  u = u.replace(/^[^@/]+@/, ''); // user@
  u = u.replace(/^([^/:]+):(?!\d+\/)/, '$1/'); // scp-style host:path
  u = u.replace(/:\d+\//, '/'); // port
  u = u.replace(/\/+$/, '').replace(/\.git$/i, '');
  return u.toLowerCase();
}

export function remoteOwner(normalized) {
  if (!normalized) return null;
  const parts = normalized.split('/');
  return parts.length >= 3 ? parts[1] : null;
}

export function remoteName(normalized) {
  if (!normalized) return null;
  const parts = normalized.split('/');
  return parts[parts.length - 1] || null;
}

export function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Quote a path for a shell command shown to the user (never executed by Boma). */
export function shq(p) {
  const t = tilde(p);
  if (/^[\w@%+=:,./~-]+$/.test(t)) return t;
  // keep a leading ~ outside the quotes so it still expands
  if (t.startsWith('~/')) return '~/' + "'" + t.slice(2).replace(/'/g, `'\\''`) + "'";
  return "'" + t.replace(/'/g, `'\\''`) + "'";
}
