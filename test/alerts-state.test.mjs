import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { reconcile, isSnoozed, loadState, saveState } from '../src/state.mjs';
import { finding } from '../src/findings.mjs';
import { syncClickup } from '../src/alerts/clickup.mjs';
import { siteFindings, checkSites } from '../src/checks/sites.mjs';
import { renderHtml } from '../src/report.mjs';
import { testConfig, tmpdir } from './helpers.mjs';

const f = (key, severity, title = key) => finding({ key, severity, category: 'test', subject: 's', title });

test('reconcile tracks new, escalated and resolved findings', () => {
  const state = loadState(tmpdir());
  let r = reconcile(state, [f('a', 'amber'), f('b', 'info')], 1000);
  assert.deepEqual(r.fresh.map((x) => x.key), ['a', 'b']);
  state.findings.a.clickupTaskId = 'T1';

  r = reconcile(state, [f('a', 'red'), f('c', 'amber')], 2000);
  assert.deepEqual(r.fresh.map((x) => x.key), ['c']);
  assert.deepEqual(r.escalated.map((x) => x.key), ['a']);
  assert.deepEqual(r.resolved.map((x) => x.key), ['b']);
  assert.equal(state.findings.a.clickupTaskId, 'T1', 'task id survives');
  assert.equal(state.findings.a.firstSeen, 1000);

  r = reconcile(state, [f('a', 'amber'), f('c', 'amber')], 3000);
  assert.equal(r.fresh.length + r.escalated.length + r.resolved.length, 0, 'de-escalation is not news');
});

test('state survives a round trip and snoozes expire', () => {
  const dir = tmpdir();
  const s = loadState(dir);
  s.snoozed.k = Date.now() + 1000;
  s.snoozed.old = Date.now() - 1;
  saveState(dir, s);
  const t = loadState(dir);
  assert.ok(isSnoozed(t, 'k'));
  assert.ok(!isSnoozed(t, 'old'));
  reconcile(t, []);
  assert.ok(!('old' in t.snoozed));
});

test('ClickUp: one task per new red, comment on resolve, cap respected', async () => {
  const calls = [];
  let n = 0;
  const fetchImpl = async (url, opts) => {
    calls.push({ url, method: opts.method, body: opts.body ? JSON.parse(opts.body) : null, auth: opts.headers.Authorization });
    return { ok: true, status: 200, text: async () => JSON.stringify({ id: `task${++n}` }) };
  };
  const cfg = testConfig({ alerts: { clickup: { enabled: true, minSeverity: 'red', maxTasksPerRun: 2, closedStatus: 'complete' } } });
  const env = { CLICKUP_API_TOKEN: 'pk_test', CLICKUP_LIST_ID: '42' };
  const state = loadState(tmpdir());
  const current = [f('r1', 'red'), f('r2', 'red'), f('r3', 'red'), f('a1', 'amber')];
  const { fresh } = reconcile(state, current, 1);

  const log = await syncClickup({ cfg, state, fresh, escalated: [], resolved: [], reportPath: '/x', fetchImpl, env });
  assert.equal(log.created, 2);
  assert.equal(log.skipped, 1);
  assert.equal(calls[0].url, 'https://api.clickup.com/api/v2/list/42/task');
  assert.equal(calls[0].auth, 'pk_test');
  assert.equal(calls[0].body.priority, 1);
  assert.match(calls[0].body.name, /^\[Boma\] r\d$/);
  assert.ok(!calls.some((c) => c.body?.name?.includes('a1')), 'amber below threshold');

  const { resolved } = reconcile(state, [f('r3', 'red'), f('a1', 'amber')], 2);
  calls.length = 0;
  const log2 = await syncClickup({ cfg, state, fresh: [], escalated: [], resolved, reportPath: '/x', fetchImpl, env });
  assert.equal(log2.commented, 2);
  assert.equal(log2.closed, 2);
  assert.ok(calls.some((c) => c.method === 'PUT' && c.body.status === 'complete'));
});

test('ClickUp: enabled without credentials reports instead of throwing', async () => {
  const cfg = testConfig({ alerts: { clickup: { enabled: true } } });
  const log = await syncClickup({ cfg, state: loadState(tmpdir()), fresh: [f('r', 'red')], escalated: [], resolved: [], reportPath: '/x', env: {} });
  assert.equal(log.created, 0);
  assert.match(log.errors[0], /CLICKUP_API_TOKEN/);
});

test('site findings: down, cert and domain expiry, error page', () => {
  const now = Date.parse('2026-12-06T00:00:00Z');
  const day = 86_400_000;
  const cfg = testConfig();
  const results = [
    { site: { name: 'Down', url: 'https://down.example.com/' }, host: 'down.example.com',
      http: { ok: false, error: 'ECONNREFUSED' }, tls: { ok: false, error: 'ECONNREFUSED' }, domain: { name: 'example.com', expires: new Date(now + 400 * day) } },
    { site: { name: 'Expiring', url: 'https://exp.co.ke/' }, host: 'exp.co.ke',
      http: { ok: true, status: 200, ms: 300 }, tls: { ok: true, authorized: true, validTo: new Date(now + 5 * day), issuer: "Let's Encrypt" },
      domain: { name: 'exp.co.ke', expires: new Date(now + 20 * day) } },
    { site: { name: 'WP', url: 'https://wp.org/' }, host: 'wp.org',
      http: { ok: true, status: 200, ms: 300, wpError: 'Error establishing a database connection' }, tls: { ok: true, authorized: true, validTo: new Date(now + 80 * day) },
      domain: { name: 'wp.org', expires: null } },
  ];
  const out = siteFindings(results, cfg, { now });
  const sev = Object.fromEntries(out.map((x) => [x.key, x.severity]));
  assert.equal(sev['site:down:https://down.example.com/'], 'red');
  assert.equal(sev['site:tls-expiry:exp.co.ke'], 'red');
  assert.equal(sev['site:domain-expiry:exp.co.ke'], 'amber');
  assert.equal(sev['site:error-page:https://wp.org/'], 'red');
  assert.equal(sev['site:domain-unknown:wp.org'], 'info');
});

test('checkSites retries once and reads the page', async () => {
  let hits = 0;
  const server = http.createServer((req, res) => {
    hits++;
    if (hits === 1) {
      res.writeHead(503).end('busy');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' }).end('<h1>Welcome to Acme</h1>');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}/`;
  const cfg = testConfig({ sites: [{ name: 'local', url, expectText: 'Welcome' }] });
  const state = { domains: { '0.1': { expires: '2099-01-01T00:00:00Z', checkedAt: Date.now() } } };
  try {
    const [r] = await checkSites(cfg, state, { retryDelay: 10 });
    assert.equal(hits, 2);
    assert.equal(r.http.status, 200);
    assert.equal(r.http.textFound, true);
    assert.equal(r.tls, null);
    assert.equal(siteFindings([r], cfg).filter((x) => x.severity !== 'info').length, 0);
  } finally {
    server.close();
  }
});

test('report renders every section and escapes titles', () => {
  const state = loadState(tmpdir());
  const list = [f('x', 'red', '<img src=x onerror=alert(1)>'), f('y', 'amber'), f('z', 'info')];
  reconcile(state, list);
  const html = renderHtml({ findings: list, fresh: list, state, repos: [], sites: [] });
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.ok(!html.includes('<img src=x'));
  for (const s of ['Needs you now', 'Deal with this week', 'Worth knowing']) assert.ok(html.includes(s));
});

test('report draws the fence from real checks and survives having none', () => {
  const now = Date.now();
  const url = 'https://acme.example/';
  const sites = [{ site: { name: 'Acme <b>', url }, http: { ok: false, error: 'ECONNREFUSED' }, tls: null, domain: null }];
  const uptime = [{ t: now - 900_000, url, up: true, ms: 200 }, { t: now - 60_000, url, up: false, ms: null }];
  const base = { findings: [f('site:down:x', 'red')], state: { findings: {} }, repos: [], sites, now };
  const html = renderHtml({ ...base, uptime });
  assert.equal(html.match(/<line class="down"/g)?.length, 1);
  assert.ok(html.includes('1 thing needs you now'));
  assert.ok(html.includes('1 of 1 site is down.'));
  assert.ok(!html.includes('Acme <b>'), 'site names are escaped');
  assert.ok(!renderHtml(base).includes('<figure'), 'no history, no fence');
  assert.ok(renderHtml({ ...base, findings: [{ ...f('old', 'info'), category: undefined }] }).includes('Other'), 'a finding without a category still renders');
  assert.ok(renderHtml({ findings: [], state: {}, repos: [], sites: [] }).includes('All quiet'));
});
