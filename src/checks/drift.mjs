import crypto from 'node:crypto';
import path from 'node:path';
import { finding } from '../findings.mjs';
import { git, pool, plural, expandHome, shq, DAY_MS } from '../util.mjs';

/**
 * Deploy drift: which commit is the live site actually running?
 *
 * A site that's deployed by uploading a zip (a WordPress theme) or copying
 * files has no record of what went up. But its static files are served
 * byte-for-byte, and git names every file version by a hash of its bytes.
 * So: fetch the theme's CSS/JS/images from the live site, hash them the way
 * git does, and find the newest commit whose files all match.
 *
 * Config, per site:
 *   "deploy": { "repo": "~/code/acme-site", "dir": "wp-theme/acme",
 *               "url": "https://acme.example/wp-content/themes/acme/",
 *               "branch": "main", "build": "node wp-theme/build-wp-theme.js" }
 *
 * PHP and other server-side files can't be seen from outside, so commits that
 * change only those look the same as their neighbours. Bumping the theme's
 * Version in style.css on each release makes every release visible.
 */

const UA = 'Boma/1.0 (site monitor)';
const STATIC = /\.(css|js|mjs|json|svg|txt|webp|png|jpe?g|gif|avif|woff2?|ico)$/i;
const MAX_FILES = 24;
const MAX_BYTES = 3 * 1024 * 1024;
const MAX_COMMITS = 300;

/** git's object id for a blob: sha1("blob <len>\0<bytes>"). */
export function gitBlobId(buf) {
  return crypto.createHash('sha1').update(`blob ${buf.length}\0`).update(buf).digest('hex');
}

/** Map of path (relative to dir) → { blob, size } at a commit. */
async function treeAt(repo, rev, dir) {
  const r = await git(repo, ['ls-tree', '-r', '-l', '--full-tree', rev, '--', dir || '.']);
  const files = new Map();
  if (!r.ok) return files;
  for (const line of r.stdout.split('\n')) {
    const m = line.match(/^\d+ blob ([0-9a-f]{40})\s+(\d+|-)\t(.+)$/);
    if (!m) continue;
    const rel = dir ? path.posix.relative(dir, m[3]) : m[3];
    files.set(rel, { blob: m[1], size: Number(m[2]) || 0 });
  }
  return files;
}

/** Commits touching `dir`, newest first, from every branch. */
async function historyOf(repo, dir) {
  const r = await git(repo, ['log', '--all', '--no-merges', `-n${MAX_COMMITS}`, '--format=%H%x09%ct%x09%s', '--', dir || '.']);
  if (!r.ok) return [];
  return r.stdout.trim().split('\n').filter(Boolean).map((l) => {
    const [hash, ct, ...s] = l.split('\t');
    return { hash, t: Number(ct) * 1000, subject: s.join('\t') };
  });
}

/**
 * Choose the files to fetch: static files whose content changed somewhere in
 * the history (those tell commits apart), newest changes first, plus style.css.
 */
export function pickFiles(trees, head) {
  const variety = new Map(); // path -> number of distinct states (incl. absent)
  const lastChange = new Map(); // path -> index of newest commit where it differs from the next older one
  const all = new Set();
  for (const t of trees) for (const p of t.keys()) all.add(p);
  for (const p of all) {
    if (!STATIC.test(p)) continue;
    const states = trees.map((t) => t.get(p)?.blob ?? null);
    variety.set(p, new Set(states).size);
    const i = states.findIndex((s, k) => k + 1 < states.length && s !== states[k + 1]);
    lastChange.set(p, i === -1 ? Infinity : i);
  }
  const fits = (p) => {
    const sizes = trees.map((t) => t.get(p)?.size ?? 0);
    return Math.max(...sizes) <= MAX_BYTES;
  };
  const changing = [...variety.entries()].filter(([p, v]) => v > 1 && fits(p)).map(([p]) => p);
  // Spread the picks over history: take the file that changed most recently,
  // then the most recent change not already covered, and so on.
  changing.sort((a, b) => lastChange.get(a) - lastChange.get(b) || a.localeCompare(b));
  const picked = [];
  const covered = new Set();
  for (const p of changing) {
    if (picked.length >= MAX_FILES) break;
    const states = trees.map((t) => t.get(p)?.blob ?? null).join();
    if (covered.has(states)) continue;
    covered.add(states);
    picked.push(p);
  }
  for (const p of changing) if (picked.length < MAX_FILES && !picked.includes(p)) picked.push(p);
  if (head.has('style.css') && !picked.includes('style.css')) picked.unshift('style.css');
  return picked.slice(0, MAX_FILES);
}

/** Fetch one file from the live site. Returns its blob id, or null when it isn't there. */
async function liveBlob(baseUrl, rel, { now, fetchImpl = fetch }) {
  const u = new URL(rel.split('/').map(encodeURIComponent).join('/'), baseUrl);
  u.searchParams.set('boma', String(Math.floor(now / 60_000))); // step past CDN caches
  try {
    const res = await fetchImpl(u, { redirect: 'follow', headers: { 'user-agent': UA }, signal: AbortSignal.timeout(20_000) });
    if (res.status === 404 || res.status === 410) return { state: 'absent' };
    if (res.status !== 200) return { state: 'error', status: res.status };
    const buf = Buffer.from(await res.arrayBuffer());
    const type = res.headers.get('content-type') ?? '';
    // A soft 404 (the site's HTML page served for a missing .css) means absent.
    if (/text\/html/i.test(type) && !/\.html?$/i.test(rel)) return { state: 'absent' };
    return { state: 'present', blob: gitBlobId(buf) };
  } catch (e) {
    return { state: 'error', error: e.cause?.code || e.name };
  }
}

/**
 * Compare a live site with its repo. Pure-ish: git and fetch only.
 * Returns { status, live, head, behind, unreleased, differing, ... }.
 */
export async function inspectDeploy(site, { now = Date.now(), fetchImpl } = {}) {
  const d = site.deploy;
  const repo = expandHome(d.repo);
  const dir = (d.dir ?? '').replace(/^\/+|\/+$/g, '');
  const baseUrl = d.url.endsWith('/') ? d.url : d.url + '/';
  const branch = d.branch ?? 'HEAD';

  const headRev = await git(repo, ['rev-parse', '--verify', `${branch}^{commit}`]);
  if (!headRev.ok) return { status: 'no-repo', repo, branch };
  const head = headRev.stdout.trim();

  const history = await historyOf(repo, dir);
  if (!history.length) return { status: 'no-history', repo, dir };
  const trees = await pool(history, 6, (c) => treeAt(repo, c.hash, dir));
  const headTree = await treeAt(repo, head, dir);
  const files = pickFiles(trees, headTree);
  if (!files.length) return { status: 'no-static-files', repo, dir };

  const live = new Map();
  await pool(files, 4, async (p) => live.set(p, await liveBlob(baseUrl, p, { now, fetchImpl })));
  const seen = files.filter((p) => live.get(p).state !== 'error');
  if (!seen.length) return { status: 'unreachable', files: files.length };
  if (seen.every((p) => live.get(p).state === 'absent')) return { status: 'not-found', url: baseUrl, files: seen.length };

  const matches = (tree) => seen.filter((p) => (tree.get(p)?.blob ?? null) === (live.get(p).blob ?? null)).length;
  const scored = history.map((c, i) => ({ ...c, i, score: matches(trees[i]) }));
  const full = scored.filter((c) => c.score === seen.length);

  // Uncommitted work: compare the working tree too.
  const working = new Map();
  const isHeadCheckout = branch === 'HEAD' || (await git(repo, ['rev-parse', 'HEAD'])).stdout.trim() === head;
  if (isHeadCheckout) {
    await pool(seen, 6, async (p) => {
      const r = await git(repo, ['hash-object', '--', path.posix.join(dir, p)]);
      working.set(p, r.ok ? r.stdout.trim() : null);
    });
  }
  const workingMatches = isHeadCheckout && seen.every((p) => (working.get(p) ?? null) === (live.get(p).blob ?? null));

  const isAncestor = async (c) => (await git(repo, ['merge-base', '--is-ancestor', c, head])).ok;
  const countAfter = async (c) => {
    const r = await git(repo, ['rev-list', '--count', '--no-merges', `${c}..${head}`, '--', dir || '.']);
    return r.ok ? Number(r.stdout.trim()) : null;
  };
  const listAfter = async (c) => {
    const r = await git(repo, ['log', '--no-merges', '-n20', '--format=%h%x09%ct%x09%s', `${c}..${head}`, '--', dir || '.']);
    return r.stdout.trim().split('\n').filter(Boolean).map((l) => {
      const [hash, ct, ...s] = l.split('\t');
      return { hash, t: Number(ct) * 1000, subject: s.join('\t') };
    });
  };
  const base = { repo, dir, url: baseUrl, branch, head, checked: seen.length };

  if (full.length) {
    // Prefer the newest fully matching commit that's on the branch.
    let match = null;
    for (const c of full) if (await isAncestor(c.hash)) { match = c; break; }
    if (!match) {
      const c = full[0];
      const br = await git(repo, ['branch', '--all', '--contains', c.hash, '--format=%(refname:short)']);
      return { ...base, status: 'off-branch', live: c, branches: br.stdout.trim().split('\n').filter(Boolean).slice(0, 3) };
    }
    // Older commits with identical static files: the live one could be any of them.
    const twins = full.filter((c) => c.i > match.i).length;
    const behind = await countAfter(match.hash);
    if (!behind) return { ...base, status: 'current', live: match, twins };
    return { ...base, status: 'behind', live: match, twins, behind, unreleased: await listAfter(match.hash) };
  }
  if (workingMatches) {
    const closest = scored.sort((a, b) => b.score - a.score || a.i - b.i)[0];
    return { ...base, status: 'uncommitted', closest };
  }
  const closest = [...scored].sort((a, b) => b.score - a.score || a.i - b.i)[0];
  const differing = seen.filter((p) => (trees[closest.i].get(p)?.blob ?? null) !== (live.get(p).blob ?? null));
  return { ...base, status: 'unknown', closest, differing };
}

export async function inspectDeploys(cfg, opts = {}) {
  const sites = cfg.sites.filter((s) => s.deploy?.repo && s.deploy?.url);
  return pool(sites, 2, async (site) => ({ site, ...(await inspectDeploy(site, opts)) }));
}

const day = (t) => new Date(t).toISOString().slice(0, 10);
const commitLine = (c) => `\`${c.hash.slice(0, 7)}\` ${day(c.t)} "${c.subject}"`;

export function driftFindings(results, cfg, { now = Date.now() } = {}) {
  const out = [];
  const releaseDays = cfg.thresholds?.unreleasedDays ?? 7;
  for (const r of results) {
    const name = r.site.name ?? new URL(r.site.url).hostname;
    const key = new URL(r.site.url).hostname;
    const client = r.site.client ?? null;
    const build = r.site.deploy.build ? `cd ${shq(r.repo)}\n${r.site.deploy.build}\n` : '';
    const upload = r.site.deploy.upload ?? 'Upload the build (wp-admin → Appearance → Themes → Add New → Upload Theme → Replace current).';

    if (r.status === 'behind') {
      const oldest = r.unreleased.at(-1)?.t ?? now;
      const waiting = Math.floor((now - oldest) / DAY_MS);
      out.push(finding({
        key: `drift:behind:${key}`,
        severity: waiting >= releaseDays ? 'amber' : 'info',
        category: 'deploy',
        subject: name,
        client,
        title: `${name} is ${plural(r.behind, 'commit')} behind its repo`,
        detail:
          `Live matches ${commitLine(r.live)}${r.twins ? ` (or one of ${plural(r.twins, 'earlier commit')} with the same static files)` : ''}. ` +
          `Committed but not on the site, the oldest for ${plural(waiting, 'day')}:\n` +
          r.unreleased.map((c) => `- ${commitLine(c)}`).join('\n') +
          (r.behind > r.unreleased.length ? `\n- … and ${r.behind - r.unreleased.length} more` : ''),
        fix: `${build}${upload}`,
      }));
    } else if (r.status === 'uncommitted') {
      out.push(finding({
        key: `drift:uncommitted:${key}`,
        severity: 'amber',
        category: 'deploy',
        subject: name,
        client,
        title: `${name} runs changes that were never committed`,
        detail: `The live files match the working copy in \`${r.repo}\`, not any commit. If this Mac's copy is lost, so is the only record of what's live.`,
        fix: `cd ${shq(r.repo)}\ngit status\ngit add -A && git commit -m "…" && git push`,
      }));
    } else if (r.status === 'unknown') {
      out.push(finding({
        key: `drift:unknown:${key}`,
        severity: 'amber',
        category: 'deploy',
        subject: name,
        client,
        title: `${name} matches no commit in its repo`,
        detail:
          `Closest is ${commitLine(r.closest)}, but ${plural(r.differing.length, 'file')} on the live site differ from it:\n` +
          r.differing.slice(0, 10).map((p) => `- \`${p}\``).join('\n') +
          `\n\nEither someone edited files on the server, or the upload was built from work that was never committed. ` +
          `Edits on the server are lost on the next upload, and unexpected changes can also mean the site was tampered with.`,
        fix: `# See what differs, e.g.:\ncurl -s ${r.url}${r.differing[0] ?? 'style.css'} | diff - ${shq(path.join(r.repo, r.dir, r.differing[0] ?? 'style.css'))}`,
      }));
    } else if (r.status === 'off-branch') {
      out.push(finding({
        key: `drift:off-branch:${key}`,
        severity: 'amber',
        category: 'deploy',
        subject: name,
        client,
        title: `${name} runs a commit that isn't on ${r.branch === 'HEAD' ? 'the checked-out branch' : r.branch}`,
        detail: `Live matches ${commitLine(r.live)}, found on ${r.branches.join(', ') || 'another branch'}. The next upload from ${r.branch === 'HEAD' ? 'this branch' : r.branch} will remove those changes.`,
        fix: `cd ${shq(r.repo)}\ngit log --oneline ${r.branch}..${r.live.hash.slice(0, 7)}   # then merge it`,
      }));
    } else if (r.status === 'not-found') {
      out.push(finding({
        key: `drift:not-found:${key}`,
        severity: 'info',
        category: 'deploy',
        subject: name,
        client,
        title: `${name}: theme files not found at ${r.url}`,
        detail: `None of the ${r.files} files checked exist there. The site may use a different theme folder or have moved; check "deploy.url" in boma.config.json.`,
      }));
    } else if (r.status === 'no-repo' || r.status === 'no-history') {
      out.push(finding({
        key: `drift:config:${key}`,
        severity: 'info',
        category: 'deploy',
        subject: name,
        client,
        title: `${name}: can't read the repo set in "deploy"`,
        detail: `\`${r.repo}\` ${r.status === 'no-repo' ? `has no ${r.branch}` : `has no commits under \`${r.dir}\``}.`,
      }));
    }
  }
  return out;
}

/** What the report needs, without the commit lists. */
export function storableDeploy(r) {
  const c = r.live ?? r.closest ?? null;
  return {
    name: r.site.name ?? r.site.url,
    client: r.site.client ?? null,
    status: r.status,
    live: c ? { hash: c.hash, t: c.t, subject: c.subject } : null,
    head: r.head ?? null,
    behind: r.behind ?? 0,
    differing: r.differing?.length ?? 0,
    checked: r.checked ?? 0,
  };
}
