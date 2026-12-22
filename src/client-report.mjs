import fs from 'node:fs';
import path from 'node:path';
import { loadState } from './state.mjs';
import { readUptime, uptimeStats } from './uptime.mjs';
import { registrableDomain } from './checks/sites.mjs';
import { familyOf } from './findings.mjs';
import { escapeHtml as h, expandHome, git, run, pool, DAY_MS } from './util.mjs';

/**
 * A one-page monthly report per client, written to them: how their sites did,
 * what was fixed, what shipped, and what to do next. HTML, plus a PDF when a
 * Chromium browser is installed.
 *
 *   boma report            last month
 *   boma report 2026-12    a given month (the current one is month-to-date)
 */

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];

export function monthRange(month, now = Date.now()) {
  let y, m;
  if (month) [y, m] = month.split('-').map(Number);
  else {
    const d = new Date(now);
    y = d.getFullYear();
    m = d.getMonth(); // previous month, 1-based
    if (m === 0) {
      y -= 1;
      m = 12;
    }
  }
  const start = new Date(y, m - 1, 1).getTime();
  const end = new Date(y, m, 1).getTime();
  return { key: `${y}-${String(m).padStart(2, '0')}`, start, end: Math.min(end, now), fullEnd: end, label: `${MONTHS[m - 1]} ${y}`, partial: end > now };
}

/**
 * Samples a client should be judged on. Checks from Cloudflare (src "cf") are
 * independent of this Mac's network, so when a site has them for the period,
 * use only those. Otherwise drop the Mac's checks at moments when *every* site
 * failed at once: that's the Mac offline, not the sites down.
 */
export function trustedSamples(samples, urls) {
  const byUrl = new Map(urls.map((u) => [u, []]));
  const cf = new Set(samples.filter((s) => s.src === 'cf').map((s) => s.url));
  const allSites = new Set(samples.map((s) => s.url));
  const atT = new Map();
  for (const s of samples) {
    if (s.src === 'cf') continue;
    const a = atT.get(s.t) ?? { n: 0, down: 0 };
    a.n++;
    if (!s.up) a.down++;
    atT.set(s.t, a);
  }
  const macOffline = (t) => {
    const a = atT.get(t);
    return a && allSites.size > 1 && a.n >= Math.min(allSites.size, 2) && a.down === a.n;
  };
  for (const s of samples) {
    if (!byUrl.has(s.url)) continue;
    if (cf.has(s.url) ? s.src !== 'cf' : macOffline(s.t)) continue;
    byUrl.get(s.url).push(s);
  }
  for (const list of byUrl.values()) list.sort((a, b) => a.t - b.t);
  return byUrl;
}

/** Contiguous runs of failed checks, as { start, end, ms }. */
export function outages(samples, { intervalMs = 15 * 60_000, now } = {}) {
  const out = [];
  let cur = null;
  for (let i = 0; i < samples.length; i++) {
    const s = samples[i];
    if (!s.up) {
      if (!cur) cur = { start: s.t, end: s.t };
      const next = samples[i + 1]?.t ?? Math.min(now ?? s.t + intervalMs, s.t + intervalMs);
      cur.end = Math.min(next, s.t + 2 * intervalMs);
    } else if (cur) {
      out.push({ ...cur, ms: cur.end - cur.start });
      cur = null;
    }
  }
  if (cur) out.push({ ...cur, ms: cur.end - cur.start });
  return out;
}

const interval = (list) => {
  if (list.length < 2) return 15 * 60_000;
  const gaps = list.slice(1).map((s, i) => s.t - list[i].t).sort((a, b) => a - b);
  return Math.max(60_000, Math.min(15 * 60_000, gaps[Math.floor(gaps.length / 2)]));
};

/** What a finding means to a client, in their terms. [done, still open]. */
const PLAIN = [
  [/^wp:xmlrpc:/, 'Closed XML-RPC, a WordPress back door attackers use to try thousands of passwords at once', 'Close XML-RPC, a back door attackers use to try thousands of passwords at once'],
  [/^wp:users:/, 'Hid the site’s login names from the public, so attackers have to guess both halves of a login', 'Hide the site’s login names, which are currently public, so attackers have to guess both halves of a login'],
  [/^wp:generator:/, 'Stopped the site announcing its WordPress version, which tells attackers which known flaws to try', 'Stop the site announcing its WordPress version to attackers'],
  [/^wp:core:/, 'Updated WordPress to a supported version', 'Update WordPress, which is behind the current release'],
  [/^wp:plugins:/, 'Brought plugins up to date', 'Update plugins that are behind their current release'],
  [/^wp:vuln:/, 'Patched software with a publicly known vulnerability', 'Patch software with a publicly known vulnerability'],
  [/^hdr:hsts:/, 'Made browsers always use the secure (https) connection', 'Make browsers always use the secure (https) connection (HSTS)'],
  [/^hdr:missing:/, 'Added browser security headers that block clickjacking and content injection', 'Add browser security headers that block clickjacking and content injection'],
  [/^hdr:php:/, 'Stopped the server announcing its software versions', 'Stop the server announcing its software versions'],
  [/^probe:/, 'Removed a sensitive file that could be downloaded from the site', 'Remove a sensitive file that can be downloaded from the site'],
  [/^mail:dmarc:/, 'Protected your domain from email spoofing (DMARC), so fake emails “from you” get rejected', 'Turn on DMARC enforcement so emails faked to look like they’re from you get rejected'],
  [/^mail:spf:/, 'Fixed the record that tells mail servers who may send email as you (SPF)', 'Fix the record that tells mail servers who may send email as you (SPF)'],
  [/^mail:dkim:/, 'Set up email signing (DKIM), which helps your emails reach the inbox', 'Set up email signing (DKIM) to help your emails reach the inbox'],
  [/^site:tls-/, 'Renewed and fixed the site’s security certificate', 'Renew the site’s security certificate'],
  [/^site:domain-expiry:/, 'Renewed the domain name', 'Renew the domain name before it lapses'],
  [/^site:error-page:/, 'Fixed an error page visitors were seeing', 'Fix an error page visitors are seeing'],
  [/^site:slow:/, 'Brought page load time back under 4 seconds', 'Speed the site up: the home page takes over 4 seconds to load, and visitors leave'],
  [/^site:(status|text):/, 'Fixed the home page answering wrongly', 'Fix the home page, which isn’t answering as it should'],
];
const plain = (key, done) => PLAIN.find(([re]) => re.test(key))?.[done ? 1 : 2] ?? null;
// Not for a client's eyes: our own repo hygiene, deploy bookkeeping, DNS churn, the watcher.
const CLIENT_FAMILIES = new Set(['site', 'probe', 'mail']);
const clientFacing = (key) => CLIENT_FAMILIES.has(familyOf(key)) && !/^site:(down|challenge|hosting|watcher|domain-unknown)/.test(key);

async function commitsIn(repos, start, end) {
  const seen = new Map();
  await pool(repos, 3, async (repo) => {
    const r = await git(repo, ['log', '--all', '--no-merges', `--since=@${Math.floor(start / 1000)}`, `--until=@${Math.floor(end / 1000)}`, '--format=%H%x09%ct%x09%s']);
    if (!r.ok) return;
    for (const line of r.stdout.trim().split('\n').filter(Boolean)) {
      const [hash, ct, ...s] = line.split('\t');
      if (!seen.has(hash)) seen.set(hash, { hash, t: Number(ct) * 1000, subject: s.join('\t') });
    }
  });
  // Commit messages are written for developers; drop pure housekeeping.
  return [...seen.values()]
    .filter((c) => !/^(wip|merge|bump|chore|lint|format|typo|fixup!|squash!)\b/i.test(c.subject))
    .sort((a, b) => b.t - a.t);
}

const fmtDay = (t) => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
const fmtFull = (t) => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
const dur = (ms) => {
  const m = Math.max(1, Math.round(ms / 60_000));
  return m >= 90 ? `${(m / 60).toFixed(m >= 600 ? 0 : 1)} hours` : `${m} minutes`;
};
const pct = (p) => (p == null ? '—' : p >= 99.995 ? '100%' : `${p.toFixed(p >= 99 ? 2 : 1)}%`);
const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'client';

export async function clientData(cfg, client, { state, range, uptime, now = Date.now() }) {
  const sites = cfg.sites.filter((s) => (s.client ?? s.name) === client && s.report !== false);
  const urls = sites.map((s) => s.url);
  const inRange = uptime.filter((s) => s.t >= range.start && s.t < range.end);
  const trusted = trustedSamples(inRange, urls);
  const inv = state.inventory ?? {};

  const siteRows = sites.map((site) => {
    const list = trusted.get(site.url) ?? [];
    const step = interval(list);
    const st = uptimeStats(list, site.url, { now: range.end, windowMs: range.end - range.start, intervalMs: step });
    const outs = outages(list, { intervalMs: step, now: range.end }).filter((o) => o.ms >= 5 * 60_000 || list.length < 50);
    const days = [];
    for (let d = range.start; d < range.fullEnd; d += DAY_MS) {
      const dayEnd = Math.min(d + DAY_MS, range.end);
      if (d >= range.end) {
        days.push({ t: d, state: 'future' });
        continue;
      }
      const ds = uptimeStats(list.filter((x) => x.t < dayEnd), site.url, { now: dayEnd, windowMs: dayEnd - d, intervalMs: step });
      days.push({ t: d, state: !ds ? 'none' : ds.pct >= 99.9 ? 'up' : ds.pct >= 98 ? 'dip' : 'down', pct: ds?.pct });
    }
    const live = (inv.sites ?? []).find((r) => r.site.url === site.url);
    return {
      site, stats: st, outages: outs, days, coverageFrom: list[0]?.t ?? null, fromCloudflare: list.some((s) => s.src === 'cf'),
      tlsTo: live?.tls?.validTo ? new Date(live.tls.validTo) : null,
      domain: live?.domain?.name ?? registrableDomain(new URL(site.url).hostname),
      domainTo: live?.domain?.expires ? new Date(live.domain.expires) : null,
    };
  });

  const mine = (f) => f.client === client || sites.some((s) => s.name && `${f.subject ?? ''} ${f.title ?? ''}`.includes(s.name));
  const fixed = (state.history ?? [])
    .filter((x) => x.resolvedAt >= range.start && x.resolvedAt < range.end && clientFacing(x.key) && !/^site:(slow|status|text):/.test(x.key) && mine(x) && plain(x.key, true))
    .map((x) => ({ text: plain(x.key, true), t: x.resolvedAt }));
  const fixedUnique = [...new Map(fixed.map((f) => [f.text, f])).values()].sort((a, b) => a.t - b.t);

  const open = Object.entries(state.findings ?? {})
    .map(([key, v]) => ({ key, ...v }))
    .filter((f) => clientFacing(f.key) && mine(f) && f.severity !== 'info' && plain(f.key, false) && !(state.snoozed?.[f.key] > now));
  const nextSteps = [...new Map(open.sort((a, b) => (a.severity === 'red' ? -1 : 0) - (b.severity === 'red' ? -1 : 0)).map((f) => [plain(f.key, false), f])).values()]
    .map((f) => ({ text: plain(f.key, false), urgent: f.severity === 'red' }));

  const repos = [...new Set(sites.flatMap((s) => [...(s.repos ?? []), ...(s.deploy?.repo ? [s.deploy.repo] : [])]).map(expandHome))];
  const commits = await commitsIn(repos, range.start, range.end);

  const domains = [...new Set(siteRows.map((r) => r.domain))];
  const mail = domains.map((d) => ({ domain: d, ...(inv.mail?.[d] ?? {}) })).filter((m) => m.spf);

  return { client, sites: siteRows, fixed: fixedUnique, nextSteps, commits, mail };
}

function headline(d) {
  const withStats = d.sites.filter((s) => s.stats);
  if (!withStats.length) return 'Monitoring for your website has started. Next month’s report will show its full record.';
  const worst = withStats.reduce((a, b) => (a.stats.pct <= b.stats.pct ? a : b));
  const outs = withStats.reduce((n, s) => n + s.outages.length, 0);
  const one = withStats.length === 1;
  const who = one ? 'Your website' : 'Your websites';
  if (!outs) return `${who} stayed up for the whole period: every check found ${one ? 'it' : 'them'} answering.`;
  return `${who} ${one ? 'was' : 'were'} up ${pct(worst.stats.pct)} of the time${one ? '' : ' or better'}, with ${outs === 1 ? 'one interruption' : `${outs} interruptions`}, detailed below.`;
}

export function renderClientReport(d, { range, cfg, now = Date.now() }) {
  const from = cfg.reports?.from ?? 'Your web team';
  const site = cfg.reports?.website;
  const period = range.partial ? `${range.label}, to date` : range.label;

  const siteBlocks = d.sites.map((r) => {
    const s = r.stats;
    const late = r.coverageFrom && r.coverageFrom - range.start > DAY_MS;
    const cells = r.days.map((x) => `<i class="${x.state}" title="${fmtDay(x.t)}${x.pct != null ? `: ${pct(x.pct)}` : ''}"></i>`).join('');
    const outs = r.outages.length
      ? `<ul class="outs">${r.outages.slice(0, 8).map((o) => `<li>${fmtDay(o.start)}, ${new Date(o.start).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}: unavailable for about ${dur(o.ms)}</li>`).join('')}${r.outages.length > 8 ? `<li>and ${r.outages.length - 8} shorter ones</li>` : ''}</ul>`
      : '';
    return `<div class="site">
      <div class="site-head"><h3>${h(r.site.name ?? r.site.url)}</h3><a href="${h(r.site.url)}">${h(new URL(r.site.url).hostname)}</a></div>
      <div class="kpis">
        <div><b>${pct(s?.pct)}</b><span>available</span></div>
        <div><b>${s ? (s.downEvents ? s.downEvents : 'None') : '—'}</b><span>${s?.downEvents === 1 ? 'interruption' : 'interruptions'}</span></div>
        <div><b>${s?.medianMs != null ? `${(s.medianMs / 1000).toFixed(1)}s` : '—'}</b><span>typical load time</span></div>
        <div><b>${s ? s.samples.toLocaleString('en-GB') : 0}</b><span>checks</span></div>
      </div>
      <div class="days" aria-label="Daily availability">${cells}</div>
      <div class="legend"><i class="up"></i>fully up <i class="dip"></i>brief dip <i class="down"></i>outage <i class="none"></i>not monitored</div>
      ${late ? `<p class="note">Monitoring began on ${fmtFull(r.coverageFrom)}.</p>` : ''}
      ${outs}
    </div>`;
  }).join('');

  const renewals = d.sites.filter((r) => r.domainTo || r.tlsTo).map((r) => `<tr><td>${h(r.domain)}</td>
      <td>${r.domainTo ? fmtFull(r.domainTo) : '—'}</td>
      <td>${r.tlsTo ? `${fmtFull(r.tlsTo)} <span class="muted">(renews automatically)</span>` : '—'}</td></tr>`).join('');

  const mailRows = d.mail.map((m) => {
    const spf = m.spf.state === 'ok' ? ['ok', 'In place'] : m.spf.state === 'missing' ? ['bad', 'Missing'] : ['warn', 'Needs fixing'];
    const dmarc = m.dmarc?.policy === 'reject' || m.dmarc?.policy === 'quarantine' ? ['ok', 'Enforced'] : m.dmarc?.policy === 'none' ? ['warn', 'Watching only'] : ['bad', 'Missing'];
    const dkim = m.dkim?.length ? ['ok', 'In place'] : ['warn', 'Not found'];
    const cell = ([c, t]) => `<td class="${c}">${t}</td>`;
    return `<tr><td>${h(m.domain)}</td>${cell(spf)}${cell(dmarc)}${cell(dkim)}</tr>`;
  }).join('');

  const shipped = d.commits.length
    ? `<section><h2>What changed</h2><p>${d.commits.length === 1 ? 'One update was' : `${d.commits.length} updates were`} made to your project this month.</p>
       <ul class="ticks">${d.commits.slice(0, 12).map((c) => `<li>${h(c.subject.replace(/\s*\(\d+\.\d+\.\d+\)\s*$/, ''))} <span class="muted">${fmtDay(c.t)}</span></li>`).join('')}</ul>
       ${d.commits.length > 12 ? `<p class="muted">and ${d.commits.length - 12} more.</p>` : ''}</section>`
    : '';

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${h(d.client)}: website report, ${h(range.label)}</title>
<style>
  @page { size: A4; margin: 16mm 15mm; }
  :root { --ink:#1c1b19; --muted:#6d6a63; --line:#e6e2da; --ok:#2f7d4f; --warn:#b7791f; --bad:#c0392b; --soft:#f6f4ef; --accent:#1c1b19; }
  * { box-sizing: border-box; }
  body { margin:0; color:var(--ink); font:10.5pt/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; background:#fff; }
  main { max-width: 760px; margin: 0 auto; padding: 32px 24px; }
  @media print { main { padding: 0; max-width: none; } }
  header.top { display:flex; justify-content:space-between; align-items:flex-end; border-bottom:2px solid var(--accent); padding-bottom:12px; }
  header.top h1 { font-size:20pt; letter-spacing:-.02em; margin:0; line-height:1.15; }
  header.top .for { color:var(--muted); font-size:10pt; margin-top:4px; }
  header.top .from { text-align:right; color:var(--muted); font-size:9pt; white-space:nowrap; }
  .lead { font-size:13pt; line-height:1.45; margin:18px 0 6px; }
  h2 { font-size:11pt; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin:26px 0 10px; }
  h3 { font-size:12pt; margin:0; }
  section, .site { break-inside: avoid; }
  .site { border:1px solid var(--line); border-radius:10px; padding:14px 16px; margin:10px 0; }
  .site-head { display:flex; justify-content:space-between; align-items:baseline; gap:10px; }
  .site-head a { color:var(--muted); font-size:9.5pt; text-decoration:none; }
  .kpis { display:grid; grid-template-columns:repeat(4, 1fr); gap:8px; margin:12px 0; }
  .kpis div { background:var(--soft); border-radius:8px; padding:8px 10px; }
  .kpis b { display:block; font-size:15pt; letter-spacing:-.01em; }
  .kpis span { color:var(--muted); font-size:8.5pt; }
  .days { display:flex; gap:2px; }
  .days i, .legend i { flex:1; height:16px; border-radius:2px; background:#ece9e2; display:block; -webkit-print-color-adjust:exact; print-color-adjust:exact; }
  .days i.up, .legend i.up { background:var(--ok); } .days i.dip, .legend i.dip { background:var(--warn); }
  .days i.down, .legend i.down { background:var(--bad); } .days i.future { background:transparent; border:1px dashed var(--line); }
  .legend { display:flex; gap:6px; align-items:center; color:var(--muted); font-size:8pt; margin-top:6px; }
  .legend i { flex:none; width:10px; height:10px; margin-left:8px; } .legend i:first-child { margin-left:0; }
  .note, .muted { color:var(--muted); font-size:9pt; }
  .outs { margin:8px 0 0; padding-left:18px; font-size:9.5pt; }
  ul.ticks { list-style:none; padding:0; margin:0; }
  ul.ticks li { padding:5px 0 5px 24px; position:relative; border-bottom:1px solid var(--line); }
  ul.ticks li:last-child { border-bottom:0; }
  ul.ticks li::before { content:"✓"; position:absolute; left:2px; color:var(--ok); font-weight:700; }
  ul.next li::before { content:"→"; color:var(--ink); }
  ul.next li.urgent::before { content:"!"; color:var(--bad); }
  table { width:100%; border-collapse:collapse; font-size:9.5pt; }
  th, td { text-align:left; padding:7px 8px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { color:var(--muted); font-weight:600; font-size:8.5pt; text-transform:uppercase; letter-spacing:.04em; }
  td.ok { color:var(--ok); font-weight:600; } td.warn { color:var(--warn); font-weight:600; } td.bad { color:var(--bad); font-weight:600; }
  footer { margin-top:28px; padding-top:10px; border-top:1px solid var(--line); color:var(--muted); font-size:8.5pt; }
</style></head>
<body><main>
  <header class="top">
    <div><h1>Your website, ${h(period)}</h1><div class="for">Prepared for ${h(d.client)}</div></div>
    <div class="from">${h(from)}${site ? `<br>${h(site)}` : ''}<br>${fmtFull(now)}</div>
  </header>
  <p class="lead">${h(headline(d))}</p>

  <section><h2>Availability</h2>${siteBlocks}</section>

  ${d.fixed.length ? `<section><h2>Kept safe this month</h2><ul class="ticks">${d.fixed.map((f) => `<li>${h(f.text)} <span class="muted">${fmtDay(f.t)}</span></li>`).join('')}</ul></section>` : ''}
  ${shipped}
  ${d.nextSteps.length ? `<section><h2>Recommended next</h2><ul class="ticks next">${d.nextSteps.map((n) => `<li class="${n.urgent ? 'urgent' : ''}">${h(n.text)}</li>`).join('')}</ul></section>` : ''}
  ${mailRows ? `<section><h2>Email protection</h2><table><thead><tr><th>Domain</th><th>Who may send (SPF)</th><th>Spoofing policy (DMARC)</th><th>Signing (DKIM)</th></tr></thead><tbody>${mailRows}</tbody></table></section>` : ''}
  ${renewals ? `<section><h2>Renewal dates</h2><table><thead><tr><th>Domain</th><th>Domain name renews by</th><th>Security certificate valid to</th></tr></thead><tbody>${renewals}</tbody></table></section>` : ''}

  <footer>Your site is checked around the clock${d.sites.some((s) => s.fromCloudflare) ? ', every 5 minutes, from outside your hosting network' : ''}. “Available” means it answered visitors without a server error. Load time is how long the home page took to arrive.</footer>
</main></body></html>`;
}

function findChromium() {
  const apps = ['Google Chrome', 'Brave Browser', 'Microsoft Edge', 'Chromium'];
  for (const a of apps) {
    const p = `/Applications/${a}.app/Contents/MacOS/${a}`;
    if (fs.existsSync(p)) return p;
  }
  return null;
}

export async function htmlToPdf(htmlFile, pdfFile) {
  const bin = findChromium();
  if (!bin) return { ok: false, error: 'no Chrome, Brave or Edge found' };
  const profile = fs.mkdtempSync(path.join(path.dirname(pdfFile), '.chrome-'));
  try {
    const r = await run(bin, [
      '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', `--user-data-dir=${profile}`,
      '--no-pdf-header-footer', `--print-to-pdf=${pdfFile}`, `file://${htmlFile}`,
    ], { timeout: 60_000 });
    return fs.existsSync(pdfFile) ? { ok: true } : { ok: false, error: (r.stderr || 'no output').split('\n').find(Boolean) };
  } finally {
    fs.rmSync(profile, { recursive: true, force: true });
  }
}

export async function buildClientReports(cfg, { month, client, pdf = true, now = Date.now(), state = loadState(cfg.stateDir) } = {}) {
  const range = monthRange(month, now);
  const uptime = readUptime(cfg.stateDir, range.start);
  const clients = [...new Set(cfg.sites.filter((s) => s.report !== false).map((s) => s.client ?? s.name))].filter((c) => !client || c.toLowerCase() === client.toLowerCase());
  const dir = path.join(cfg.stateDir, 'client-reports', range.key);
  fs.mkdirSync(dir, { recursive: true });
  const reports = [];
  let pdfError = null;
  for (const c of clients) {
    const data = await clientData(cfg, c, { state, range, uptime, now });
    const html = renderClientReport(data, { range, cfg, now });
    const base = path.join(dir, `${slug(c)}-${range.key}`);
    fs.writeFileSync(`${base}.html`, html);
    const out = { client: c, html: `${base}.html`, pdf: null };
    if (pdf) {
      const r = await htmlToPdf(`${base}.html`, `${base}.pdf`);
      if (r.ok) out.pdf = `${base}.pdf`;
      else pdfError = r.error;
    }
    reports.push(out);
  }
  return { month: range.key, label: range.label, dir, reports, pdfError };
}

/** Called by the daily scan: on the first days of a month, write last month's reports once. */
export async function monthlyReportsDue(cfg, state, now = Date.now()) {
  if (new Date(now).getDate() > 3) return null;
  const range = monthRange(null, now);
  if (state.reports?.lastMonth === range.key) return null;
  if (!cfg.sites.some((s) => s.report !== false)) return null;
  const r = await buildClientReports(cfg, { month: range.key, now, state });
  state.reports = { lastMonth: range.key, dir: r.dir, at: now };
  return r;
}

