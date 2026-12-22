import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { gitBlobId, inspectDeploy, driftFindings } from '../src/checks/drift.mjs';
import { syncWatch } from '../src/watch.mjs';
import { readUptime } from '../src/uptime.mjs';
import { trustedSamples, outages, monthRange, clientData, renderClientReport } from '../src/client-report.mjs';
import { reconcile } from '../src/state.mjs';
import { finding } from '../src/findings.mjs';
import { tmpdir, testConfig, sh, write, commitAll } from './helpers.mjs';

async function listen(server) {
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return `http://127.0.0.1:${server.address().port}`;
}

/** Serve a map of path → content; anything else gets the homepage with 200 (a soft 404). */
function staticServer(files) {
  return http.createServer((req, res) => {
    const p = decodeURIComponent(new URL(req.url, 'http://x').pathname).replace(/^\/theme\//, '');
    if (files.has(p)) return res.writeHead(200, { 'content-type': p.endsWith('.css') ? 'text/css' : 'application/javascript' }).end(files.get(p));
    res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><html>home</html>');
  });
}

test('gitBlobId matches git hash-object', () => {
  const dir = tmpdir();
  const f = path.join(dir, 'a.css');
  fs.writeFileSync(f, 'body { color: red }\n');
  const want = execFileSync('git', ['hash-object', f]).toString().trim();
  assert.equal(gitBlobId(fs.readFileSync(f)), want);
});

test('drift: finds the live commit, counts what is unreleased, spots uncommitted and unknown builds', async () => {
  const repo = tmpdir('boma-drift-');
  sh(repo, 'init', '-q');
  const T = (p) => path.join(repo, 'theme', p);
  write(T('style.css'), '/* Theme Name: T */\n');
  write(T('app.js'), 'a();\n');
  write(T('functions.php'), '<?php // 1\n');
  commitAll(repo, 'first');
  write(T('app.js'), 'b();\n');
  commitAll(repo, 'second: new script');
  write(T('functions.php'), '<?php // 2\n');
  commitAll(repo, 'third: PHP only');
  write(T('app.js'), 'c();\n');
  write(T('new.css'), '.x{}\n');
  commitAll(repo, 'fourth: not uploaded yet');

  const files = new Map([['style.css', '/* Theme Name: T */\n'], ['app.js', 'b();\n']]); // new.css missing → soft 404
  const server = staticServer(files);
  const origin = await listen(server);
  const site = { name: 'Example', url: `${origin}/`, client: 'Acme', deploy: { repo, dir: 'theme', url: `${origin}/theme/`, branch: 'HEAD', build: 'make zip' } };
  try {
    let r = await inspectDeploy(site);
    assert.equal(r.status, 'behind');
    assert.equal(r.live.subject, 'third: PHP only'); // newest commit with these static files
    assert.equal(r.twins, 1); // "second" looks identical from outside
    assert.equal(r.behind, 1);
    assert.deepEqual(r.unreleased.map((c) => c.subject), ['fourth: not uploaded yet']);
    const cfg = testConfig();
    let [f] = driftFindings([{ site, ...r }], cfg, { now: Date.now() });
    assert.equal(f.key, `drift:behind:127.0.0.1`);
    assert.equal(f.severity, 'info'); // unreleased for < 7 days
    assert.match(f.fix, /make zip/);
    [f] = driftFindings([{ site, ...r }], cfg, { now: Date.now() + 10 * 86_400_000 });
    assert.equal(f.severity, 'amber');

    // Up to date
    files.set('app.js', 'c();\n');
    files.set('new.css', '.x{}\n');
    r = await inspectDeploy(site);
    assert.equal(r.status, 'current');
    assert.equal(driftFindings([{ site, ...r }], cfg).length, 0);

    // Live runs edits that exist only in the working copy
    write(T('app.js'), 'd();\n');
    files.set('app.js', 'd();\n');
    r = await inspectDeploy(site);
    assert.equal(r.status, 'uncommitted');

    // Live matches nothing: edited on the server
    files.set('app.js', 'evil();\n');
    r = await inspectDeploy(site);
    assert.equal(r.status, 'unknown');
    assert.deepEqual(r.differing, ['app.js']);
    [f] = driftFindings([{ site, ...r }], cfg);
    assert.equal(f.key, 'drift:unknown:127.0.0.1');
    assert.equal(f.severity, 'amber');
    assert.ok(!f.detail.includes('evil'), 'file contents never copied into findings');

    // Theme folder not there at all
    r = await inspectDeploy({ ...site, deploy: { ...site.deploy, url: `${origin}/nowhere/` } });
    assert.equal(r.status, 'not-found');
  } finally {
    server.close();
  }
});

test('watch: pushes sites, pulls Cloudflare checks into uptime once, flags a quiet or unreachable watcher', async () => {
  const now = Date.now();
  let lastRun = now - 60_000;
  const pushed = [];
  const samples = [
    { t: now - 600_000, url: 'https://a.example/', up: true, status: 200, ms: 300 },
    { t: now - 300_000, url: 'https://a.example/', up: false, status: 503, ms: 900 },
    { t: now - 300_000, url: 'https://gone.example/', up: true, status: 200, ms: 100 },
  ];
  const seenAuth = [];
  const server = http.createServer((req, res) => {
    seenAuth.push(req.headers.authorization);
    const u = new URL(req.url, 'http://x');
    let body = '';
    req.on('data', (d) => (body += d)).on('end', () => {
      const send = (o) => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(o));
      if (req.method === 'PUT' && u.pathname === '/sites') return pushed.push(JSON.parse(body)), send({ ok: true, sites: 1 });
      if (u.pathname === '/status') return send({ lastRun, sites: [], channels: { ntfy: true, telegram: false } });
      if (u.pathname === '/samples') return send({ samples: samples.filter((s) => s.t > Number(u.searchParams.get('since'))) });
      res.writeHead(404).end('{}');
    });
  });
  const origin = await listen(server);
  const cfg = testConfig({ watch: { url: origin }, sites: [{ name: 'A', url: 'https://a.example/' }] });
  const env = { BOMA_WATCH_TOKEN: 'tok' };
  const state = {};
  try {
    let r = await syncWatch(cfg, state, { now, env });
    assert.deepEqual(r.findings, []);
    assert.equal(r.pushed, true);
    assert.equal(pushed[0].sites[0].url, 'https://a.example/');
    assert.equal(r.pulled, 2); // the removed site's sample is ignored
    assert.ok(seenAuth.every((a) => a === 'Bearer tok'));
    let up = readUptime(cfg.stateDir);
    assert.equal(up.length, 2);
    assert.ok(up.every((s) => s.src === 'cf'));

    r = await syncWatch(cfg, state, { now, env });
    assert.equal(r.pushed, false, 'sites only pushed when they change');
    assert.equal(r.pulled, 0, 'samples pulled once');
    assert.equal(readUptime(cfg.stateDir).length, 2);

    lastRun = now - 3 * 3_600_000;
    r = await syncWatch(cfg, state, { now, env });
    assert.deepEqual(r.findings.map((f) => f.key), ['site:watcher-quiet']);
  } finally {
    server.close();
  }
  const r = await syncWatch(cfg, state, { now, env });
  assert.deepEqual(r.findings.map((f) => f.key), ['site:watcher-unreachable']);
  assert.equal((await syncWatch(testConfig(), {}, { now, env: {} })).configured, false);
});

test('client report: trusts Cloudflare checks, ignores moments the Mac was offline, measures outages', () => {
  const m = 60_000;
  const t0 = Date.UTC(2026, 10, 1);
  const s = [
    // Mac offline at t0+15m: every site failed at once → not counted
    { t: t0, url: 'https://a/', up: true }, { t: t0, url: 'https://b/', up: true },
    { t: t0 + 15 * m, url: 'https://a/', up: false }, { t: t0 + 15 * m, url: 'https://b/', up: false },
    { t: t0 + 30 * m, url: 'https://a/', up: false }, { t: t0 + 30 * m, url: 'https://b/', up: true }, // a really down
    { t: t0 + 45 * m, url: 'https://a/', up: true }, { t: t0 + 45 * m, url: 'https://b/', up: true },
    // c has Cloudflare checks: its Mac checks are ignored entirely
    { t: t0, url: 'https://c/', up: false }, { t: t0 + 5 * m, url: 'https://c/', up: true, src: 'cf' },
  ];
  const by = trustedSamples(s, ['https://a/', 'https://b/', 'https://c/']);
  assert.equal(by.get('https://a/').length, 3);
  assert.equal(by.get('https://b/').length, 3);
  assert.deepEqual(by.get('https://c/').map((x) => x.src), ['cf']);
  const o = outages(by.get('https://a/'), { intervalMs: 15 * m });
  assert.equal(o.length, 1);
  assert.equal(o[0].start, t0 + 30 * m);
  assert.equal(o[0].ms, 15 * m);

  const r = monthRange('2026-11', Date.UTC(2026, 11, 6));
  assert.equal(r.label, 'November 2026');
  assert.equal(r.partial, false);
  assert.equal(monthRange(null, Date.UTC(2026, 0, 15)).key, '2025-12');
});

test('client report: lists fixes in plain words, keeps internal findings out, writes to the client', async () => {
  const now = Date.UTC(2026, 11, 2, 9);
  const cfg = testConfig({
    sites: [
      { name: 'Acme Site', url: 'https://acme.example/', client: 'Acme' },
      { name: 'Mine', url: 'https://mine.example/', client: 'Me', report: false },
    ],
    reports: { from: 'Your Name', website: 'studio.example' },
  });
  const state = { findings: {}, snoozed: {}, history: [] };
  const mk = (key, severity, title, client = 'Acme') => finding({ key, severity, category: 'x', subject: 'Acme Site', title, client });
  // November: xmlrpc and a repo finding open, then resolved
  reconcile(state, [mk('wp:xmlrpc:https://acme.example', 'amber', 'xmlrpc open'), mk('repo:unpushed:/x', 'amber', 'unpushed'), mk('mail:dmarc:acme.example', 'amber', 'no dmarc')], Date.UTC(2026, 10, 3));
  reconcile(state, [mk('mail:dmarc:acme.example', 'amber', 'no dmarc')], Date.UTC(2026, 10, 20));
  assert.equal(state.history.length, 2);
  assert.equal(state.history[0].client, 'Acme', 'history keeps the client');

  const range = monthRange('2026-11', now);
  const uptime = [{ t: Date.UTC(2026, 10, 10), url: 'https://acme.example/', up: true, status: 200, ms: 800 }];
  const d = await clientData(cfg, 'Acme', { state, range, uptime, now });
  assert.equal(d.fixed.length, 1);
  assert.match(d.fixed[0].text, /XML-RPC/);
  assert.equal(d.nextSteps.length, 1);
  assert.match(d.nextSteps[0].text, /DMARC/);
  const html = renderClientReport(d, { range, cfg, now });
  assert.match(html, /Your website, November 2026/);
  assert.match(html, /Prepared for Acme/);
  assert.ok(!/unpushed|repo:/.test(html), 'internal findings stay out of client reports');
  assert.ok(!/Mine/.test(html));
});
