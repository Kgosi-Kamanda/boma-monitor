import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { probeSite, headerFindings, cmpVer, pluginSlugs, readmeStableTag, PROBES } from '../src/checks/probes.mjs';
import { trackChanges, changeFindings, parseSpf, parseDmarc, mailAuth, snapshot } from '../src/checks/dns.mjs';
import { fingerprintHost } from '../src/checks/sites.mjs';
import { uptimeStats, uptimeStrip, recordUptime, readUptime } from '../src/uptime.mjs';
import { tryLock } from '../src/lock.mjs';
import { scan, familyOf } from '../src/scan.mjs';
import { saveState, loadState } from '../src/state.mjs';
import { tmpdir, testConfig, sh, write, commitAll } from './helpers.mjs';

const HOME_HTML = `<!doctype html><html><head><meta name="generator" content="WordPress 6.1.1">
<link rel="stylesheet" href="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=6.1.1">
<link rel="stylesheet" href="/wp-content/plugins/my-custom-thing/x.css"></head><body>Welcome</body></html>`;

/** A WordPress site that leaks a .env and, like many hosts, answers 200 + homepage for every unknown path. */
function fakeWordPress() {
  return http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    const send = (code, type, body, extra = {}) => res.writeHead(code, { 'content-type': type, ...extra }).end(body);
    if (u.pathname === '/.env') return send(200, 'text/plain', 'APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n');
    if (u.pathname === '/wp-json/wp/v2/users') return send(200, 'application/json', JSON.stringify([{ id: 1, slug: 'site-admin' }]));
    if (u.pathname === '/' && u.searchParams.get('author') === '1') return send(301, 'text/html', '', { location: '/author/site-admin/' });
    if (u.pathname === '/xmlrpc.php') return send(405, 'text/plain', 'XML-RPC server accepts POST requests only.');
    if (u.pathname === '/wp-content/plugins/contact-form-7/readme.txt') return send(200, 'text/plain', '=== CF7 ===\nStable tag: 5.0.0\n');
    return send(200, 'text/html; charset=UTF-8', HOME_HTML); // soft 404
  });
}

async function listen(server) {
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return `http://127.0.0.1:${server.address().port}`;
}

test('probes confirm content: real leaks found, soft-404 pages ignored', async () => {
  const server = fakeWordPress();
  const origin = await listen(server);
  const now = Date.now();
  const state = { wp: { core: { value: '6.8.3', at: now }, 'plugin:contact-form-7': { value: '6.1', at: now }, 'plugin:my-custom-thing': { value: null, at: now } } };
  try {
    const f = await probeSite({ name: 'Fake', url: origin + '/' }, HOME_HTML, state, { now, env: {} });
    const keys = Object.fromEntries(f.map((x) => [x.key.split(':').slice(0, 2).join(':'), x]));
    assert.equal(keys['probe:env']?.severity, 'red');
    assert.ok(!keys['probe:env'].detail.includes('hunter2'), 'never echo leaked content');
    for (const id of ['git', 'wp-config-backup', 'sql-dump', 'debug-log', 'phpinfo', 'dir-listing', 'ds-store']) {
      assert.ok(!keys[`probe:${id}`], `false positive on soft-404: ${id}`);
    }
    assert.match(keys['wp:users'].detail, /site-admin/);
    assert.equal(keys['wp:xmlrpc'].severity, 'amber');
    assert.match(keys['wp:core'].title, /6\.1\.1; 6\.8\.3 is out/);
    assert.ok(keys['wp:generator']);
    assert.match(keys['wp:plugins'].detail, /contact-form-7 5\.0\.0 → 6\.1/);
  } finally {
    server.close();
  }
});

test('a non-WordPress site only gets the file probes', async () => {
  const server = http.createServer((req, res) => res.writeHead(404).end('nope'));
  const origin = await listen(server);
  try {
    const f = await probeSite({ url: origin + '/' }, '<html>Next.js</html>', {}, {});
    assert.deepEqual(f, []);
  } finally {
    server.close();
  }
});

test('every probe rejects an HTML homepage', () => {
  const r = { status: 200, type: 'text/html', text: HOME_HTML + ' DB_PASSWORD INSERT INTO [core] ref: refs/heads/main PHP Warning' };
  for (const p of PROBES.filter((x) => !['wp-config-backup', 'phpinfo', 'dir-listing'].includes(x.id))) assert.equal(p.confirm(r), false, p.id);
});

test('helpers: versions, plugin slugs, readme, hosting', () => {
  assert.equal(cmpVer('6.1.1', '6.8.3'), -1);
  assert.equal(cmpVer('6.8', '6.8.0'), 0);
  assert.equal(cmpVer('10.0', '9.9'), 1);
  assert.deepEqual(pluginSlugs(HOME_HTML), ['contact-form-7', 'my-custom-thing']);
  assert.equal(readmeStableTag('Stable tag: 5.8.1\n'), '5.8.1');
  assert.equal(fingerprintHost({ server: 'Vercel', 'x-vercel-id': 'x' }), 'Vercel');
  assert.equal(fingerprintHost({ server: 'cloudflare', 'cf-ray': 'x', 'x-turbo-charged-by': 'LiteSpeed' }), 'LiteSpeed via Cloudflare');
});

test('security headers', () => {
  const site = { name: 'S', url: 'https://s.example/' };
  const bare = headerFindings(site, { 'x-powered-by': 'PHP/7.4.33' });
  const sev = Object.fromEntries(bare.map((f) => [f.key.split(':')[1], f.severity]));
  assert.equal(sev.hsts, 'amber');
  assert.equal(sev.missing, 'info');
  assert.equal(sev.php, 'amber');
  const good = headerFindings(site, {
    'strict-transport-security': 'max-age=31536000', 'x-content-type-options': 'nosniff',
    'content-security-policy': "default-src 'self'; frame-ancestors 'none'", 'referrer-policy': 'strict-origin',
  });
  assert.deepEqual(good, []);
});

test('DNS changes must repeat before they count, and expire after 7 days', () => {
  const state = {};
  const t = 1_000_000;
  trackChanges(state, { 'a.com|A': ['1.1.1.1'], 'a.com|NS': ['ns1.host.com'] }, t);
  assert.equal(trackChanges(state, { 'a.com|A': ['2.2.2.2'], 'a.com|NS': ['ns1.host.com'] }, t + 1).length, 0, 'one sighting is pending');
  assert.equal(trackChanges(state, { 'a.com|A': ['1.1.1.1'], 'a.com|NS': null }, t + 2).length, 0, 'flapped back; failed lookup ignored');
  trackChanges(state, { 'a.com|NS': ['ns1.evil.net'] }, t + 3);
  const c = trackChanges(state, { 'a.com|NS': ['ns1.evil.net'] }, t + 4);
  assert.equal(c.length, 1);
  const f = changeFindings(state, t + 5);
  assert.equal(f.length, 1);
  assert.equal(f[0].severity, 'red');
  assert.match(f[0].detail, /Was: ns1\.host\.com\nNow: ns1\.evil\.net/);
  assert.equal(changeFindings(state, t + 8 * 86_400_000).length, 0);
});

test('SPF and DMARC parsing', () => {
  assert.equal(parseSpf([]).state, 'missing');
  assert.equal(parseSpf(['v=spf1 include:_spf.google.com ~all']).state, 'ok');
  assert.equal(parseSpf(['v=spf1 +all']).state, 'pass-all');
  assert.equal(parseSpf(['v=spf1 a mx all']).state, 'pass-all');
  assert.equal(parseSpf(['v=spf1 ?all']).state, 'neutral');
  assert.equal(parseSpf(['v=spf1 include:x']).state, 'no-all');
  assert.equal(parseSpf(['v=spf1 -all', 'v=spf1 ~all']).state, 'multiple');
  assert.equal(parseSpf(['v=spf1 redirect=_spf.host.com']).state, 'ok');
  assert.deepEqual(parseDmarc(['v=DMARC1; p=none']), { state: 'none', policy: 'none', pct: 100, rua: false, record: 'v=DMARC1; p=none' });
  assert.equal(parseDmarc(['v=DMARC1; p=reject; pct=50; rua=mailto:x@y']).pct, 50);
  assert.equal(parseDmarc([]).state, 'missing');
});

/** A resolver stand-in: zone maps "name|TYPE" to records. */
function mockResolver(zone) {
  const get = (name, type) => {
    const v = zone[`${name}|${type}`];
    if (v === undefined) throw Object.assign(new Error('no data'), { code: 'ENODATA' });
    return v;
  };
  return {
    resolve4: async (n) => get(n, 'A'), resolve6: async (n) => get(n, 'AAAA'), resolveCname: async (n) => get(n, 'CNAME'),
    resolveNs: async (n) => get(n, 'NS'), resolveMx: async (n) => get(n, 'MX'), resolveTxt: async (n) => get(n, 'TXT'),
  };
}

test('snapshot + mail auth on a mock zone', async () => {
  const res = mockResolver({
    'bank.co.ke|A': ['203.0.113.5'], 'bank.co.ke|AAAA': ['64:ff9b::cb00:7105'],
    'bank.co.ke|NS': ['ns1.host.ke'], 'bank.co.ke|MX': [{ priority: 10, exchange: 'mail.bank.co.ke' }],
    'bank.co.ke|TXT': [['v=spf1 a mx ', '~all'], ['google-site-verification=x']],
    '_dmarc.bank.co.ke|TXT': [['v=DMARC1; p=none']],
    'default._domainkey.bank.co.ke|TXT': [['v=DKIM1; k=rsa; p=MIIB']],
  });
  const snap = await snapshot(['bank.co.ke'], res);
  assert.deepEqual(snap['bank.co.ke|AAAA'], [], 'NAT64-synthesized addresses are dropped');
  assert.deepEqual(snap['bank.co.ke|SPF'], ['v=spf1 a mx ~all']);
  const { findings, mail } = await mailAuth(['bank.co.ke'], snap, res);
  assert.deepEqual(mail['bank.co.ke'].dkim, ['default']);
  assert.deepEqual(findings.map((f) => [f.key, f.severity]), [['mail:dmarc:bank.co.ke', 'amber']]);
  assert.match(findings[0].detail, /no rua=/);
});

test('uptime: weighted by time, sleep gaps capped, strip marks outages', () => {
  const dir = tmpdir();
  const url = 'https://a/';
  const min = 60_000;
  const t0 = Date.now() - 24 * 60 * min;
  const samples = [];
  for (let i = 0; i < 96; i++) samples.push({ t: t0 + i * 15 * min, url, up: i !== 40, ms: 500 });
  fs.writeFileSync(path.join(dir, 'uptime.jsonl'), samples.map((s) => JSON.stringify(s)).join('\n') + '\n');
  recordUptime(dir, [{ site: { url }, http: { ok: true, status: 200, ms: 400 } }]);
  const all = readUptime(dir);
  assert.equal(all.length, 97);
  const st = uptimeStats(all, url, { windowMs: 86_400_000 });
  assert.equal(st.downEvents, 1);
  assert.ok(st.pct > 98.9 && st.pct < 99.1, `pct ${st.pct}`);
  assert.equal(uptimeStrip(all, url).filter((c) => c === 'down').length, 1);
});

test('lock: one run at a time, stale locks recovered', () => {
  const dir = tmpdir();
  const release = tryLock(dir);
  assert.ok(release);
  assert.equal(tryLock(dir), null);
  release();
  fs.writeFileSync(path.join(dir, 'boma.lock'), JSON.stringify({ pid: 999999, at: Date.now() }));
  const again = tryLock(dir);
  assert.ok(again, 'dead holder → stale');
  again();
});

test('sites-only runs carry repo and probe findings forward untouched', async () => {
  const root = tmpdir();
  const repo = path.join(root, 'proj');
  fs.mkdirSync(repo);
  sh(repo, 'init', '-q');
  write(path.join(repo, 'a.txt'), 'a\n');
  commitAll(repo);
  const server = fakeWordPress();
  const origin = await listen(server);
  const cfg = testConfig({ roots: [root], sites: [{ name: 'Fake', url: origin + '/' }], dns: { enabled: false }, github: { enabled: false } });
  const now = Date.now();
  const seeded = loadState(cfg.stateDir);
  seeded.wp = { core: { value: '6.8.3', at: now }, 'plugin:contact-form-7': { value: '6.1', at: now }, 'plugin:my-custom-thing': { value: null, at: now } };
  seeded.domains = { '0.1': { expires: '2099-01-01T00:00:00Z', checkedAt: now } };
  saveState(cfg.stateDir, seeded);
  try {
    const full = await scan(cfg, { quiet: true, noAlerts: true });
    const repoKey = `repo:no-remote:${repo}`;
    assert.ok(full.findings.some((f) => f.key === repoKey));
    assert.ok(full.findings.some((f) => f.key.startsWith('probe:env:')));

    const light = await scan(cfg, { quiet: true, noAlerts: true, sitesOnly: true });
    assert.equal(light.mode, 'sites');
    assert.equal(light.resolved.length, 0, 'nothing resolved just because it was not re-checked');
    const carried = light.findings.find((f) => f.key === repoKey);
    assert.ok(carried);
    assert.equal(carried.detail, full.findings.find((f) => f.key === repoKey).detail);
    assert.ok(light.findings.some((f) => f.key.startsWith('probe:env:')));
    assert.equal(readUptime(cfg.stateDir).length, 2);
    assert.ok(fs.readFileSync(path.join(cfg.stateDir, 'latest.html'), 'utf8').includes('<i class="up">'));
  } finally {
    server.close();
  }
  assert.equal(familyOf('hdr:hsts:x'), 'probe');
  assert.equal(familyOf('github:public'), 'repo');
});

test('bot-challenge pages are recognised and not probed', async () => {
  const { checkSites, siteFindings } = await import('../src/checks/sites.mjs');
  const { probeSites } = await import('../src/checks/probes.mjs');
  const server = http.createServer((req, res) => res.writeHead(200, { 'content-type': 'text/html' }).end('<html><head><title>One moment, please...</title></head></html>'));
  const origin = await listen(server);
  const cfg = testConfig({ sites: [{ name: 'Guarded', url: origin + '/' }] });
  try {
    const results = await checkSites(cfg, { domains: { '0.1': { expires: '2099-01-01T00:00:00Z', checkedAt: Date.now() } } }, { retryDelay: 10 });
    assert.equal(results[0].http.challenge, 'One moment, please');
    assert.ok(siteFindings(results, cfg).some((f) => f.key.startsWith('site:challenge:')));
    assert.deepEqual(await probeSites(results, {}), []);
  } finally {
    server.close();
  }
});
