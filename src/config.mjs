import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expandHome } from './util.mjs';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const DEFAULTS = {
  // Where to look for git repositories and secret files.
  roots: ['~'],
  maxDepth: 7,
  // Directory names never descended into (anywhere in the tree).
  skipDirs: [
    'Library', 'node_modules', '.Trash', '.npm', '.npm-global', '.cache', '.bun', '.cagent',
    '.docker', '.vscode', '.vscode-shared', '.copilot', '.sigstore', '.composer', '.idlerc',
    '.zsh_sessions', '.cups', '.local', 'Applications', 'Pictures', 'Movies', 'Music',
    'Photos Archive', 'vendor', 'dist', 'build', '.next', '.nuxt', '.turbo', '.venv', 'venv',
    '__pycache__', '.wrangler', '.svelte-kit', 'Pods', 'DerivedData', '.gradle', 'target',
  ],
  // Paths (and everything beneath them) left out of the scan entirely.
  ignorePaths: [],
  // Your GitHub accounts/orgs. Clones of anyone else's repo are listed but not judged.
  owners: [],
  // A repo is "broad" when it sits at one of these paths, or holds this many other repos.
  broadPaths: ['~', '~/Desktop', '~/Documents', '~/Downloads'],
  broadNestedRepos: 8,
  fetch: false,
  github: { enabled: true },
  sites: [],
  sitesEveryMinutes: 15, // the light site + DNS check between daily scans
  dns: { enabled: true, servers: ['1.1.1.1', '8.8.8.8', '9.9.9.9'] },
  probes: { enabled: true },
  // boma-watch, the Cloudflare Worker in ./worker (set by `boma watch connect`).
  watch: { url: null },
  // Monthly client reports: who they're from.
  reports: { from: null, website: null },
  thresholds: {
    staleDays: 30, // uncommitted work older than this is "forgotten"
    unpushedDays: 7, // commits that exist only on this Mac for longer than this
    slowMs: 4000,
    tls: { amber: 14, red: 7 }, // Let's Encrypt renews at 30 days left, so 14 keeps it quiet
    domain: { amber: 45, red: 14 },
    domainRecheckDays: 3,
    unreleasedDays: 7, // committed but not live for longer than this is amber
  },
  alerts: {
    macos: { enabled: true, minSeverity: 'amber' },
    clickup: { enabled: false, minSeverity: 'red', closedStatus: null, maxTasksPerRun: 10, tags: ['boma'] },
  },
  digestWeekday: 1, // Monday: notify a summary even if nothing is new
  stateDir: '~/.boma',
};

function isPlainObject(v) {
  return v && typeof v === 'object' && !Array.isArray(v);
}

export function deepMerge(base, over) {
  if (!isPlainObject(over)) return over === undefined ? base : over;
  const out = { ...base };
  for (const [k, v] of Object.entries(over)) {
    out[k] = isPlainObject(v) && isPlainObject(base?.[k]) ? deepMerge(base[k], v) : v;
  }
  return out;
}

export function loadConfig(file = process.env.BOMA_CONFIG || path.join(ROOT, 'boma.config.json')) {
  let user = {};
  if (fs.existsSync(file)) {
    try {
      user = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (e) {
      throw new Error(`Could not read ${file}: ${e.message}`);
    }
  }
  const cfg = deepMerge(DEFAULTS, user);
  cfg.configFile = file;
  cfg.roots = cfg.roots.map(expandHome);
  cfg.ignorePaths = cfg.ignorePaths.map(expandHome);
  cfg.broadPaths = cfg.broadPaths.map(expandHome);
  cfg.stateDir = expandHome(cfg.stateDir);
  cfg.owners = cfg.owners.map((o) => o.toLowerCase());
  return cfg;
}

/** Minimal .env reader: KEY=value lines, optional quotes. Never overrides real env vars. */
export function loadEnv(file = path.join(ROOT, '.env')) {
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!m || line.trim().startsWith('#')) continue;
    let v = m[2];
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    if (process.env[m[1]] === undefined) process.env[m[1]] = v;
  }
}
