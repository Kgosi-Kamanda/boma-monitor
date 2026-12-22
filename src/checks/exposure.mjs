import path from 'node:path';
import { git } from '../util.mjs';
import { owningRepo } from '../walk.mjs';

/**
 * Credential shapes that are specific enough to be worth an alert.
 * git grep finds candidate lines by fixed prefix; these regexes confirm them.
 * Matched values are never stored, logged or reported: only file, line and type.
 */
export const TOKEN_PATTERNS = [
  { type: 'GitHub token', prefix: ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'], re: /gh[pousr]_[A-Za-z0-9]{36,}/, severity: 'red', alnum: true },
  { type: 'GitHub fine-grained token', prefix: ['github_pat_'], re: /github_pat_[A-Za-z0-9_]{50,}/, severity: 'red' },
  { type: 'AWS access key', prefix: ['AKIA', 'ASIA'], re: /(?<![A-Z0-9])(AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])/, severity: 'red', alnum: true },
  { type: 'Anthropic API key', prefix: ['sk-ant-'], re: /sk-ant-[A-Za-z0-9_-]{30,}/, severity: 'red' },
  { type: 'OpenAI API key', prefix: ['sk-proj-', 'sk-'], re: /sk-(proj-)?(?!ant-)[A-Za-z0-9_-]{40,}/, severity: 'red' },
  { type: 'Stripe live key', prefix: ['sk_live_', 'rk_live_'], re: /(sk|rk)_live_[A-Za-z0-9]{20,}/, severity: 'red', alnum: true },
  { type: 'Slack token', prefix: ['xoxb-', 'xoxp-', 'xoxa-', 'xoxr-', 'xoxs-'], re: /xox[baprs]-[A-Za-z0-9-]{20,}/, severity: 'red', alnum: true },
  { type: 'Google API key', prefix: ['AIza'], re: /AIza[0-9A-Za-z_-]{35}/, severity: 'red', alnum: true },
  { type: 'ClickUp API token', prefix: ['pk_'], re: /pk_\d{5,}_[A-Z0-9]{32}/, severity: 'red', alnum: true },
  { type: 'Meta access token', prefix: ['EAA'], re: /EAA[A-Za-z0-9]{100,}/, severity: 'red', alnum: true },
  { type: 'private key', prefix: ['PRIVATE KEY-----'], re: /-----BEGIN ([A-Z]+ )?PRIVATE KEY-----/, severity: 'red' },
  {
    type: 'database URL with password',
    prefix: ['postgres://', 'postgresql://', 'mysql://', 'mongodb://', 'mongodb+srv://'],
    re: /(postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^:\s/'"]+:([^@\s'"${}<>]{3,})@([^/:\s'"]+)/,
    severity: 'amber',
    // local docker/dev databases aren't secrets worth an alert
    reject: (m) => /^(localhost|127\.0\.0\.1|\[?::1\]?|[a-z0-9_-]+)$/i.test(m[3]),
  },
];

const PLACEHOLDER = /x{5,}|your[-_]?|example|placeholder|dummy|changeme|redacted|<[^>]*>|\.\.\.|\*{4,}/i;
const EXCLUDE = [
  ':(exclude,glob)**/node_modules/**', ':(exclude,glob)**/*.min.js', ':(exclude,glob)**/*.map',
  ':(exclude,glob)**/package-lock.json', ':(exclude,glob)**/yarn.lock', ':(exclude,glob)**/pnpm-lock.yaml',
  ':(exclude,glob)**/composer.lock', ':(exclude,glob)**/vendor/**',
];

/** Check one line of text; returns the pattern that matched for real, or null. */
export function matchToken(line) {
  const text = line.length > 4000 ? line.slice(0, 4000) : line;
  for (const p of TOKEN_PATTERNS) {
    if (!p.prefix.some((x) => text.includes(x))) continue;
    const m = text.match(p.re);
    if (!m) continue;
    if (PLACEHOLDER.test(m[0])) continue;
    // Glued to more base64 on either side? It's an embedded font or image, not a key.
    if (p.alnum && (/[A-Za-z0-9+/]/.test(text[m.index - 1] ?? '') || /[+/]/.test(text[m.index + m[0].length] ?? ''))) continue;
    if (p.reject?.(m)) continue;
    return p;
  }
  return null;
}

export async function scanTokens(repo) {
  const args = ['grep', '-I', '-n', '-F', '--no-color'];
  for (const p of TOKEN_PATTERNS) for (const x of p.prefix) args.push('-e', x);
  args.push('--', '.', ...EXCLUDE);
  const res = await git(repo, args, { timeout: 60_000 });
  if (res.code === 1 || !res.stdout) return [];
  const hits = [];
  const seen = new Set();
  for (const raw of res.stdout.split('\n')) {
    const m = raw.match(/^(.*?):(\d+):(.*)$/);
    if (!m) continue;
    const p = matchToken(m[3]);
    if (!p) continue;
    const k = `${m[1]}:${m[2]}:${p.type}`;
    if (seen.has(k)) continue;
    seen.add(k);
    hits.push({ file: m[1], line: +m[2], type: p.type, severity: p.severity });
    if (hits.length >= 50) break;
  }
  return hits;
}

/**
 * For each sensitive file found on disk, work out whether its repo tracks it
 * (red), would pick it up on the next `git add -A` (amber), or ignores it (fine).
 */
export async function classifySensitive(sensitive, repos) {
  const byRepo = new Map();
  for (const s of sensitive) {
    const r = owningRepo(s.path, repos);
    if (!r) continue;
    if (!byRepo.has(r)) byRepo.set(r, []);
    byRepo.get(r).push(s);
  }
  const result = new Map();
  for (const [repo, items] of byRepo) {
    const rels = items.map((s) => path.relative(repo, s.path));

    const lf = await git(repo, ['ls-files', '-z', '--', ...rels.map((r) => `:(literal)${r}`)]);
    const trackedPaths = lf.stdout.split('\0').filter(Boolean);
    const isTracked = (rel, isDir) => trackedPaths.some((t) => t === rel || (isDir && t.startsWith(rel + '/')));

    const ci = await git(repo, ['check-ignore', '-z', '--stdin'], {
      input: items.map((s, i) => rels[i] + (s.isDir ? '/' : '')).join('\0') + '\0',
    });
    const ignored = new Set(ci.stdout.split('\0').filter(Boolean).map((p) => p.replace(/\/$/, '')));

    const entry = { tracked: [], unignored: [], tokens: [] };
    items.forEach((s, i) => {
      if (isTracked(rels[i], s.isDir)) entry.tracked.push(s);
      else if (!ignored.has(rels[i])) entry.unignored.push(s);
    });
    result.set(repo, entry);
  }
  return result;
}

export async function exposureFor(repoInfos, sensitive) {
  const repos = repoInfos.map((r) => r.path);
  const map = await classifySensitive(sensitive, repos);
  for (const r of repoInfos) {
    if (r.error || r.thirdParty) continue;
    const tokens = await scanTokens(r.path);
    if (!tokens.length) continue;
    if (!map.has(r.path)) map.set(r.path, { tracked: [], unignored: [], tokens: [] });
    map.get(r.path).tokens = tokens;
  }
  return map;
}
