import { finding } from '../findings.mjs';
import { pool, plural, DAY_MS } from '../util.mjs';

const UA = 'Boma/1.0 (site monitor)';

/**
 * GET a URL and keep at most `maxBytes` of the body (decoded byte-for-byte),
 * so probing a 2 GB backup file costs 64 KB. Never throws.
 */
export async function grab(url, { redirect = 'manual', maxBytes = 64 * 1024, timeout = 15_000, fetchImpl = fetch } = {}) {
  try {
    const res = await fetchImpl(url, { redirect, headers: { 'user-agent': UA }, signal: AbortSignal.timeout(timeout) });
    let text = '';
    if (res.body?.getReader) {
      const reader = res.body.getReader();
      const chunks = [];
      let n = 0;
      while (n < maxBytes) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        n += value.length;
      }
      reader.cancel().catch(() => {});
      text = Buffer.concat(chunks.map((c) => Buffer.from(c))).subarray(0, maxBytes).toString('latin1');
    } else {
      text = (await res.text()).slice(0, maxBytes);
    }
    return {
      status: res.status,
      type: res.headers.get('content-type') ?? '',
      location: res.headers.get('location'),
      text,
    };
  } catch (e) {
    return { status: 0, error: e.cause?.code || e.name, text: '', type: '' };
  }
}

const isHtml = (r) => /text\/html/i.test(r.type) || /^\s*(<!doctype html|<html)/i.test(r.text);
const ok200 = (r) => r.status === 200;

/**
 * Files that must never be downloadable from a website. Each probe confirms
 * the *content*, because many servers answer 200 with the homepage for any path.
 */
export const PROBES = [
  {
    id: 'env', label: 'environment file', severity: 'red', paths: ['/.env', '/.env.production', '/.env.local'],
    confirm: (r) => ok200(r) && !isHtml(r) && /^\s*[A-Z][A-Z0-9_]{2,}\s*=/m.test(r.text),
    why: 'It holds the site\'s passwords and API keys in plain text.',
  },
  {
    id: 'git', label: 'git repository', severity: 'red', paths: ['/.git/HEAD', '/.git/config'],
    confirm: (r) => ok200(r) && !isHtml(r) && (/^ref: refs\//m.test(r.text) || /^[0-9a-f]{40}\s*$/.test(r.text) || /\[core\]/.test(r.text)),
    why: 'Anyone can download the whole source code and history with standard tools, including any secrets ever committed.',
  },
  {
    id: 'wp-config-backup', label: 'backup of wp-config.php', severity: 'red',
    paths: ['/wp-config.php.bak', '/wp-config.php~', '/wp-config.php.old', '/wp-config.php.save', '/wp-config.old', '/wp-config.txt', '/wp-config.php.orig'],
    confirm: (r) => ok200(r) && /DB_PASSWORD/.test(r.text),
    why: 'Unlike wp-config.php itself, a backup copy is served as plain text: database password and auth keys included.',
  },
  {
    id: 'sql-dump', label: 'database dump', severity: 'red', paths: ['/backup.sql', '/dump.sql', '/db.sql', '/database.sql', '/wp-content/backup.sql'],
    confirm: (r) => ok200(r) && !isHtml(r) && /(CREATE TABLE|INSERT INTO)/i.test(r.text),
    why: 'It contains the site\'s data: users, password hashes, form submissions.',
  },
  {
    id: 'debug-log', label: 'PHP debug log', severity: 'amber', paths: ['/wp-content/debug.log', '/debug.log', '/error_log'],
    confirm: (r) => ok200(r) && !isHtml(r) && /PHP (Warning|Notice|Fatal error|Deprecated|Parse error)/.test(r.text),
    why: 'It reveals server paths, plugin internals and sometimes submitted data. WP_DEBUG_LOG should be off in production, or the log moved outside the web root.',
  },
  {
    id: 'phpinfo', label: 'phpinfo() page', severity: 'amber', paths: ['/phpinfo.php', '/info.php', '/php.php', '/test.php'],
    confirm: (r) => ok200(r) && /phpinfo\(\)/.test(r.text) && /PHP Version/.test(r.text),
    why: 'It lists the server\'s full configuration and environment, a map for attackers.',
  },
  {
    id: 'dir-listing', label: 'directory listing', severity: 'amber', paths: ['/wp-content/uploads/', '/wp-content/plugins/', '/uploads/'],
    confirm: (r) => ok200(r) && /<title>\s*Index of \//i.test(r.text),
    why: 'Every file in the folder can be browsed, including ones never linked.',
  },
  {
    id: 'ds-store', label: '.DS_Store file', severity: 'info', paths: ['/.DS_Store'],
    confirm: (r) => ok200(r) && r.text.startsWith('\x00\x00\x00\x01Bud1'),
    why: 'A Mac Finder file uploaded by accident; it lists the names of the files in the folder.',
  },
];

export function cmpVer(a, b) {
  const pa = String(a).split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pb = String(b).split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return Math.sign(d);
  }
  return 0;
}

export function isWordPress(html) {
  return /\/wp-(content|includes)\//.test(html ?? '');
}

export function wpVersionFromHtml(html) {
  return html?.match(/<meta[^>]+name=["']generator["'][^>]+content=["']WordPress ([\d.]+)/i)?.[1] ?? null;
}

export function wpVersionFromFeed(xml) {
  return xml?.match(/<generator>https?:\/\/wordpress\.org\/\?v=([\d.]+)<\/generator>/i)?.[1] ?? null;
}

export function pluginSlugs(html) {
  const set = new Set();
  for (const m of (html ?? '').matchAll(/\/wp-content\/plugins\/([a-z0-9][a-z0-9_-]{1,60})\//gi)) set.add(m[1].toLowerCase());
  return [...set].slice(0, 20);
}

export function readmeStableTag(txt) {
  const m = txt?.match(/^\s*Stable tag:\s*([\d.]+)\s*$/im);
  return m ? m[1] : null;
}

/** Security headers on the homepage response. */
export function headerFindings(site, headers, { client } = {}) {
  const out = [];
  if (!headers) return out;
  const origin = new URL(site.url).origin;
  const name = site.name ?? origin;
  const https = site.url.startsWith('https:');
  const csp = headers['content-security-policy'] ?? '';

  if (https && !headers['strict-transport-security']) {
    out.push(finding({
      key: `hdr:hsts:${origin}`, severity: 'amber', category: 'hardening', subject: name, client,
      title: `${name} doesn't send HSTS`,
      detail: 'Without Strict-Transport-Security, a visitor on hostile Wi-Fi can be served a fake http:// version of the site before the redirect to https.',
      fix: 'Add the header (Cloudflare: SSL/TLS → Edge Certificates → HSTS; Apache/LiteSpeed .htaccess: Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains").',
    }));
  }
  const missing = [];
  if (!/nosniff/i.test(headers['x-content-type-options'] ?? '')) missing.push('X-Content-Type-Options: nosniff');
  if (!headers['x-frame-options'] && !/frame-ancestors/i.test(csp)) missing.push('X-Frame-Options (or CSP frame-ancestors): stops the site being framed for clickjacking');
  if (!csp) missing.push('Content-Security-Policy: limits what scripts can run if something is injected');
  if (!headers['referrer-policy']) missing.push('Referrer-Policy');
  if (missing.length) {
    out.push(finding({
      key: `hdr:missing:${origin}`, severity: 'info', category: 'hardening', subject: name, client,
      title: `${name} is missing ${plural(missing.length, 'security header')}`,
      detail: missing.map((m) => `- ${m}`).join('\n'),
      fix: 'Set them at the edge (Cloudflare Transform Rules / vercel.json headers / .htaccess).',
    }));
  }
  const php = (headers['x-powered-by'] ?? '').match(/PHP\/(\d+\.\d+)(\.\d+)?/i);
  if (php) {
    // PHP 8.1 security support ended 31 Dec 2025; 8.2 ends 31 Dec 2026.
    const eol = cmpVer(php[1], '8.2') < 0;
    out.push(finding({
      key: `hdr:php:${origin}`, severity: eol ? 'amber' : 'info', category: 'hardening', subject: name, client,
      title: eol ? `${name} runs PHP ${php[1]}, which no longer gets security fixes` : `${name} announces its PHP version (${php[1]})`,
      detail: `The X-Powered-By header says ${headers['x-powered-by']}.${eol ? ' Ask the host to move it to PHP 8.3 or later.' : ''}`,
      fix: 'Hide it with expose_php = Off in php.ini (or cPanel → MultiPHP INI Editor)' + (eol ? ', and upgrade PHP in cPanel → MultiPHP Manager.' : '.'),
    }));
  }
  return out;
}

async function wpOrgLatest(cache, key, url, now, pick) {
  const c = cache[key];
  if (c && now - c.at < DAY_MS) return c.value;
  try {
    const r = await fetch(url, { headers: { 'user-agent': UA }, signal: AbortSignal.timeout(15_000) });
    if (!r.ok) return c?.value ?? null;
    const value = pick(await r.json());
    cache[key] = { value, at: now };
    return value;
  } catch {
    return c?.value ?? null;
  }
}

async function wpscan(cache, kind, slug, token, now) {
  const key = `${kind}:${slug}`;
  const c = cache[key];
  if (c && now - c.at < 7 * DAY_MS) return c.value;
  try {
    const r = await fetch(`https://wpscan.com/api/v3/${kind}/${slug}`, {
      headers: { Authorization: `Token token=${token}`, 'user-agent': UA }, signal: AbortSignal.timeout(15_000),
    });
    if (r.status === 404) {
      cache[key] = { value: [], at: now };
      return [];
    }
    if (!r.ok) return c?.value ?? null;
    const j = await r.json();
    const entry = Object.values(j)[0] ?? {};
    const value = (entry.vulnerabilities ?? []).map((v) => ({ title: v.title, fixedIn: v.fixed_in ?? null, cve: v.references?.cve?.[0] ?? null }));
    cache[key] = { value, at: now };
    return value;
  } catch {
    return c?.value ?? null;
  }
}

/**
 * Daily, read-only probes of one site: leaked files, then WordPress specifics.
 * At most ~40 small GETs per site per day.
 */
export async function probeSite(site, page, state, { now = Date.now(), env = process.env, grabImpl = grab } = {}) {
  const origin = new URL(site.url).origin;
  const name = site.name ?? origin;
  const client = site.client ?? null;
  const out = [];

  for (const p of PROBES) {
    for (const pth of p.paths) {
      const r = await grabImpl(origin + pth);
      if (p.confirm(r)) {
        out.push(finding({
          key: `probe:${p.id}:${origin}`, severity: p.severity, category: 'exposure', subject: name, client,
          title: `${name} serves its ${p.label} to anyone: ${pth}`,
          detail: `${origin}${pth} answered 200 and the content is the real thing, not an error page. ${p.why}`,
          fix: `Delete it from the server (or block it), then check the access logs for who fetched it. curl -sI ${origin}${pth} should then answer 403 or 404.` +
            (p.severity === 'red' ? '\nAssume everything in it is compromised: rotate those credentials.' : ''),
        }));
        break;
      }
    }
  }

  if (!isWordPress(page)) return out;
  const cache = (state.wp ??= {});

  // Usernames: the REST API and /?author=N both hand them out by default.
  const users = new Set();
  const u = await grabImpl(`${origin}/wp-json/wp/v2/users`, { redirect: 'follow' });
  if (u.status === 200 && /^\s*\[/.test(u.text)) {
    try {
      for (const x of JSON.parse(u.text)) if (x?.slug) users.add(x.slug);
    } catch {
      for (const m of u.text.matchAll(/"slug"\s*:\s*"([^"]+)"/g)) users.add(m[1]);
    }
  }
  const a = await grabImpl(`${origin}/?author=1`);
  const am = a.location?.match(/\/author\/([^/?#]+)/);
  if (am) users.add(decodeURIComponent(am[1]));
  if (users.size) {
    out.push(finding({
      key: `wp:users:${origin}`, severity: 'amber', category: 'hardening', subject: name, client,
      title: `${name} publishes its WordPress login names`,
      detail: `Anyone can read ${plural(users.size, 'username')}: ${[...users].slice(0, 8).join(', ')}. That's half of every login; attackers then only need the password.`,
      fix: 'Block /wp-json/wp/v2/users for logged-out visitors and stop ?author=N redirects (Wordfence, Solid Security, or a small mu-plugin).',
    }));
  }

  const x = await grabImpl(`${origin}/xmlrpc.php`);
  if (/XML-RPC server accepts POST requests only/i.test(x.text)) {
    out.push(finding({
      key: `wp:xmlrpc:${origin}`, severity: 'amber', category: 'hardening', subject: name, client,
      title: `${name} has xmlrpc.php open`,
      detail: 'XML-RPC lets an attacker try hundreds of passwords in a single request, bypassing most login rate limits. Few sites still need it (Jetpack and the old mobile app are the usual reasons).',
      fix: 'Block it at Cloudflare (WAF rule: URI path equals /xmlrpc.php → Block) or in .htaccess.',
    }));
  }

  // Core version
  let version = wpVersionFromHtml(page);
  if (!version) version = wpVersionFromFeed((await grabImpl(`${origin}/feed/`, { redirect: 'follow' })).text);
  const latestCore = await wpOrgLatest(cache, 'core', 'https://api.wordpress.org/core/version-check/1.7/', now, (j) => j.offers?.[0]?.current ?? j.offers?.[0]?.version);
  if (version && latestCore && cmpVer(version, latestCore) < 0) {
    out.push(finding({
      key: `wp:core:${origin}`, severity: 'amber', category: 'updates', subject: name, client,
      title: `${name} runs WordPress ${version}; ${latestCore} is out`,
      detail: 'WordPress only patches the latest release line, and minor releases are mostly security fixes.',
      fix: 'Dashboard → Updates, after a backup. Consider enabling automatic minor updates.',
    }));
  }
  if (version && wpVersionFromHtml(page)) {
    out.push(finding({
      key: `wp:generator:${origin}`, severity: 'info', category: 'hardening', subject: name, client,
      title: `${name} announces its WordPress version in the page source`,
      detail: `<meta name="generator" content="WordPress ${version}"> tells scanners exactly which vulnerabilities to try.`,
      fix: "remove_action('wp_head', 'wp_generator'); in the theme's functions.php",
    }));
  }

  // Plugins seen in the page, their installed version from readme.txt, the latest from wordpress.org.
  const token = env.WPSCAN_API_TOKEN;
  const behind = [];
  const vulns = [];
  for (const slug of pluginSlugs(page)) {
    const installed = readmeStableTag((await grabImpl(`${origin}/wp-content/plugins/${slug}/readme.txt`)).text);
    const latest = await wpOrgLatest(cache, `plugin:${slug}`,
      `https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=${encodeURIComponent(slug)}&request[fields][sections]=0`,
      now, (j) => j.version ?? null);
    if (installed && latest && cmpVer(installed, latest) < 0) behind.push(`${slug} ${installed} → ${latest}`);
    if (token && installed) {
      for (const v of (await wpscan(cache, 'plugins', slug, token, now)) ?? []) {
        if (v.fixedIn && cmpVer(installed, v.fixedIn) < 0) vulns.push(`${slug} ${installed}: ${v.title}${v.cve ? ` (CVE-${v.cve})` : ''}, fixed in ${v.fixedIn}`);
      }
    }
  }
  if (token && version) {
    for (const v of (await wpscan(cache, 'wordpresses', version.replace(/\./g, ''), token, now)) ?? []) {
      vulns.push(`WordPress ${version}: ${v.title}${v.fixedIn ? `, fixed in ${v.fixedIn}` : ''}`);
    }
  }
  if (vulns.length) {
    out.push(finding({
      key: `wp:vuln:${origin}`, severity: 'red', category: 'updates', subject: name, client,
      title: `${name} runs ${plural(vulns.length, 'version')} with known vulnerabilities`,
      detail: vulns.slice(0, 15).map((v) => `- ${v}`).join('\n'),
      fix: 'Update each one now (Dashboard → Updates), after a backup.',
    }));
  }
  if (behind.length) {
    out.push(finding({
      key: `wp:plugins:${origin}`, severity: 'info', category: 'updates', subject: name, client,
      title: `${plural(behind.length, 'plugin')} on ${name} ${behind.length === 1 ? 'is' : 'are'} behind`,
      detail: behind.map((b) => `- ${b}`).join('\n') + (token ? '' : '\n\nAdd WPSCAN_API_TOKEN to .env to check these against known vulnerabilities.'),
      fix: 'Dashboard → Plugins → update, after a backup.',
    }));
  }
  return out;
}

export async function probeSites(siteResults, state, opts = {}) {
  const reachable = siteResults.filter((r) => r.http.ok && r.http.status < 500 && !r.http.challenge);
  const lists = await pool(reachable, 3, async (r) => {
    const f = headerFindings(r.site, r.http.headers, { client: r.site.client });
    return f.concat(await probeSite(r.site, r.page, state, opts));
  });
  return lists.flat();
}
