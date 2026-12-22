import fs from 'node:fs';
import path from 'node:path';
import { isWithin } from './util.mjs';

const ENV_SAFE_SUFFIX = /\.(example|sample|template|dist|defaults?|tpl|schema)$/i;
const SMALL_FILE = 64 * 1024;

/**
 * Decide whether a file or folder holds credentials.
 * Returns { label, why } or null. Content is only ever read for small dotfiles
 * that are sometimes harmless (.npmrc, .netrc, .pypirc), and only to test for a
 * token field; nothing read is kept.
 */
export function classifySensitive(name, fullPath, isDir) {
  if (isDir) {
    switch (name) {
      case '.ssh': return { label: 'SSH keys folder', why: 'private keys that open your servers and GitHub' };
      case '.aws': return { label: 'AWS credentials folder', why: 'cloud access keys' };
      case '.gnupg': return { label: 'GPG keyring', why: 'private signing/encryption keys' };
      case '.kube': return { label: 'Kubernetes config', why: 'cluster credentials' };
      default: return null;
    }
  }
  if (name === '.env' || (name.startsWith('.env.') && !ENV_SAFE_SUFFIX.test(name))) {
    return { label: 'environment file', why: 'API keys, passwords and tokens' };
  }
  if (name === 'wp-config.php') return { label: 'WordPress config', why: 'database password and auth salts' };
  if (/^id_(rsa|dsa|ecdsa|ed25519)(_[\w-]+)?$/.test(name)) return { label: 'SSH private key', why: 'server/GitHub access' };
  if (/\.(pem|key|p12|pfx|jks|keystore|ppk)$/i.test(name) && !/\.pub$/i.test(name)) {
    return { label: 'private key / certificate store', why: 'a private key' };
  }
  if (/^(credentials|client_secrets?(_[\w.-]+)?|service[-_]?account([-_][\w.-]+)?)\.json$/i.test(name)) {
    return { label: 'cloud credentials file', why: 'service account or OAuth client secret' };
  }
  if (/^\.(zsh|bash|python|node_repl|psql|mysql)_history$/.test(name)) {
    return { label: 'shell history', why: 'commands you typed, often including tokens and passwords' };
  }
  if (['.npmrc', '.netrc', '.pypirc', '.git-credentials'].includes(name)) {
    try {
      const st = fs.statSync(fullPath);
      if (st.size > SMALL_FILE) return null;
      const txt = fs.readFileSync(fullPath, 'utf8');
      if (name === '.git-credentials' || /(_authToken|password|token)\s*[=:]/i.test(txt)) {
        return { label: `${name} with a token`, why: 'registry or git credentials' };
      }
    } catch {
      /* unreadable: ignore */
    }
    return null;
  }
  return null;
}

/**
 * Walk the roots once, collecting every git repository and every sensitive
 * file/folder. Doesn't follow symlinks; quietly skips anything unreadable.
 */
export function walk(cfg) {
  const repos = new Set();
  const sensitive = [];
  const skip = new Set(cfg.skipDirs);
  const ignored = (p) => cfg.ignorePaths.some((ig) => isWithin(p, ig));

  const visit = (dir, depth) => {
    if (ignored(dir)) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.name === '.git') {
        repos.add(dir);
        continue;
      }
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        const s = classifySensitive(e.name, full, true);
        if (s) {
          if (!ignored(full)) sensitive.push({ path: full, isDir: true, ...s });
          continue; // never descend into credential folders
        }
        if (skip.has(e.name)) continue;
        if (depth < cfg.maxDepth) visit(full, depth + 1);
      } else if (e.isFile()) {
        const s = classifySensitive(e.name, full, false);
        if (s && !ignored(full)) sensitive.push({ path: full, isDir: false, ...s });
      }
    }
  };

  for (const root of cfg.roots) {
    try {
      if (fs.existsSync(path.join(root, '.git'))) repos.add(root);
    } catch {
      /* ignore */
    }
    visit(root, 0);
  }
  return { repos: [...repos].sort(), sensitive };
}

/** The innermost repo that contains `p`, or null. */
export function owningRepo(p, repos) {
  let best = null;
  for (const r of repos) {
    if (isWithin(p, r) && p !== r && (!best || r.length > best.length)) best = r;
  }
  return best;
}
