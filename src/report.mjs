import fs from 'node:fs';
import path from 'node:path';
import { counts, sortFindings } from './findings.mjs';
import { escapeHtml as h, shq, tilde, plural, daysBetween, daysUntil, DAY_MS } from './util.mjs';
import { uptimeStats, uptimeStrip } from './uptime.mjs';
import { CSS, SCRIPT } from './report-style.mjs';

/** Tiny formatter for finding text: `code`, "- " lists, paragraphs. Escapes everything first. */
export function richText(text) {
  const blocks = String(text ?? '').trim().split(/\n{2,}/);
  return blocks
    .map((b) => {
      const lines = b.split('\n');
      const inline = (s) => h(s).replace(/`([^`]+)`/g, '<code>$1</code>');
      if (lines.every((l) => l.startsWith('- '))) return `<ul>${lines.map((l) => `<li>${inline(l.slice(2))}</li>`).join('')}</ul>`;
      const head = lines.filter((l) => !l.startsWith('- '));
      const items = lines.filter((l) => l.startsWith('- '));
      return `<p>${head.map(inline).join('<br>')}</p>${items.length ? `<ul>${items.map((l) => `<li>${inline(l.slice(2))}</li>`).join('')}</ul>` : ''}`;
    })
    .join('');
}

const LABEL = { red: 'Needs you now', amber: 'Deal with this week', info: 'Worth knowing' };
const fmtDate = (t) => (t ? new Date(t).toISOString().slice(0, 10) : '–');

function item(f, { isNew, since, snoozedUntil, open } = {}) {
  const cat = f.category || 'other'; // findings saved by older versions may have none
  const area = cat === 'dns' ? 'DNS' : cat[0].toUpperCase() + cat.slice(1);
  const who = f.client || area;
  return `
      <details class="item" data-sev="${f.severity}" data-client="${h(f.client ?? '')}"${open ? ' open' : ''}>
        <summary><span class="title">${h(f.title)}${isNew ? '<span class="new">New</span>' : ''}</span><span class="who">${h(who)}</span></summary>
        <div class="body">
          ${richText(f.detail)}
          ${f.fix ? `<div class="fix"><strong>What to do</strong><pre>${h(f.fix)}</pre><button type="button" class="copy" hidden>Copy</button></div>` : ''}
          <p class="more">${snoozedUntil ? `Snoozed until ${fmtDate(snoozedUntil)}. ` : ''}${since ? `Open since ${fmtDate(since)}. ` : ''}To hide this for 30 days: <code>boma snooze ${h(shq(f.key))} 30</code></p>
        </div>
      </details>`;
}

/**
 * The fence: one ring per site, one post per 12 hours, oldest to newest
 * clockwise from the gate at the bottom. Shows the five least reliable sites.
 */
function fence(sites, uptime, now) {
  const rings = (sites ?? [])
    .map(({ site }) => ({ name: site.name ?? site.url, url: site.url, st: uptimeStats(uptime, site.url, { now, windowMs: 30 * DAY_MS }) }))
    .filter((r) => r.st?.pct != null)
    .sort((a, b) => a.st.pct - b.st.pct)
    .slice(0, 5);
  if (!rings.length) return '';
  const cells = 60;
  const len = 13;
  const svg = rings.map((r, n) => {
    const outer = 144 - n * 19;
    const posts = uptimeStrip(uptime, r.url, { now, hours: 720, cells }).map((state, i) => {
      const a = ((100 + (340 * (i + 0.5)) / cells) * Math.PI) / 180;
      const at = (d) => `${(150 + d * Math.cos(a)).toFixed(1)}" y#="${(150 + d * Math.sin(a)).toFixed(1)}`;
      return `<line class="${state}" x1="${at(outer - len).replace('#', '1')}" x2="${at(outer).replace('#', '2')}"/>`;
    }).join('');
    return `<g class="ring" style="animation-delay:${n * 90}ms"><title>${h(r.name)}: ${pct(r.st.pct)} up over 30 days</title>${posts}</g>`;
  }).join('');
  const broken = rings.filter((r) => r.st.downEvents).length;
  const mean = rings.reduce((t, r) => t + r.st.pct, 0) / rings.length;
  const label = `Uptime over 30 days. ${rings.map((r) => `${r.name} ${pct(r.st.pct)}`).join(', ')}.`;
  return `<figure class="fence"><svg viewBox="0 0 300 300" role="img" aria-label="${h(label)}">${svg}
      <text x="150" y="156" text-anchor="middle">${pct(mean)}</text><text class="sub" x="150" y="174" text-anchor="middle">up, 30 days</text></svg>
    <figcaption>One ring per site, one post per 12 hours.${broken ? ' Orange posts are outages.' : ' No outages.'}</figcaption></figure>`;
}

const pct = (p) => (p >= 99.995 ? '100%' : `${p.toFixed(p >= 99 ? 2 : 1)}%`);

function pctCell(st, label) {
  if (!st) return `<td class="muted" data-label="${label}">–</td>`;
  const p = st.pct;
  const cls = p >= 99.9 ? 'ok' : p >= 99 ? 'amber' : 'red';
  return `<td class="${cls}" data-label="${label}" title="${plural(st.samples, 'check')}, ${plural(st.downEvents, 'outage')}">${pct(p)}</td>`;
}

function sitesTable(sites, now, uptime = []) {
  if (!sites?.length) return '<p class="soft">No sites configured. Add them under "sites" in boma.config.json.</p>';
  const rows = sites.map(({ site, http, tls, domain }) => {
    const up = http.ok && http.status < 500;
    const tlsDays = tls?.validTo ? daysUntil(tls.validTo, now) : null;
    const domDays = domain?.expires ? daysUntil(domain.expires, now) : null;
    const tone = (d, amber, red) => (d === null ? '' : d <= red ? 'red' : d <= amber ? 'amber' : 'ok');
    const stats = (days) => uptimeStats(uptime, site.url, { now, windowMs: days * DAY_MS });
    const strip = uptimeStrip(uptime, site.url, { now })
      .map((c) => `<i class="${c}"></i>`).join('');
    const expected = http.status === (site.expectStatus ?? 200);
    const word = !up ? 'Down' : http.challenge ? 'Challenge page' : expected ? 'Up' : 'Unexpected reply';
    const code = http.ok ? http.status : http.error;
    return `<tr>
      <td><a href="${h(site.url)}">${h(site.name ?? site.url)}</a><div class="soft">${h([new URL(site.url).hostname, http.hosting].filter(Boolean).join(' on '))}</div>
        <div class="strip" title="Last 24 hours">${strip}</div></td>
      <td class="${!up ? 'red' : expected ? 'ok' : 'amber'}" data-label="Now">${word}${up && expected && !http.challenge ? '' : ` <span class="soft">${h(code)}</span>`}</td>
      <td data-label="Response">${http.ms != null ? `${(http.ms / 1000).toFixed(2)}s` : '–'}</td>
      ${pctCell(stats(1), '24 hours')}${pctCell(stats(7), '7 days')}${pctCell(stats(30), '30 days')}
      <td class="${tls ? (tls.ok && tls.authorized ? tone(tlsDays, 14, 7) : 'red') : ''}" data-label="Certificate">${tls ? (tlsDays !== null ? plural(tlsDays, 'day') : h(tls.error ?? '–')) : 'None'}</td>
      <td class="${tone(domDays, 45, 14)}" data-label="Domain">${domDays !== null ? plural(domDays, 'day') : 'Unknown'}</td>
    </tr>`;
  });
  return `<div class="panel scroll"><table class="sites"><thead><tr><th>Site, last 24 hours</th><th>Now</th><th>Response</th><th>24 hours</th><th>7 days</th><th>30 days</th><th>Certificate</th><th>Domain</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
}

function mailTable(mail) {
  if (!mail || !Object.keys(mail).length) return '';
  const spfCell = (s) => {
    const cls = s.state === 'ok' ? 'ok' : s.state === 'pass-all' ? 'red' : 'amber';
    const label = { ok: s.qualifier === 'redirect' ? 'redirect' : `${s.qualifier}all`, missing: 'missing', multiple: '2 records', 'pass-all': '+all', neutral: '?all', 'no-all': 'no all' }[s.state];
    return `<td class="${cls}" title="${h(s.record ?? '')}">${h(label)}</td>`;
  };
  const dmarcCell = (d) => {
    const cls = d.policy === 'reject' ? 'ok' : d.policy === 'quarantine' ? 'ok' : 'amber';
    return `<td class="${cls}" title="${h(d.record ?? '')}">${h(d.policy ? `p=${d.policy}${d.pct < 100 ? ` ${d.pct}%` : ''}` : 'missing')}</td>`;
  };
  const rows = Object.entries(mail).map(([d, m]) => `<tr>
      <td>${h(d)}</td>${spfCell(m.spf)}${dmarcCell(m.dmarc)}
      <td class="${m.dkim.length ? 'ok' : m.mx.length ? 'muted' : ''}">${m.dkim.length ? h(m.dkim.join(', ')) : m.mx.length ? 'not found' : '–'}</td>
      <td class="muted">${h(m.mx.map((x) => x.split(' ')[1]).join(', ') || 'no MX')}</td>
      <td class="muted">${h(m.ns.join(', '))}</td></tr>`);
  return `<section><h2>Email protection</h2><div class="panel scroll"><table><thead><tr><th>Domain</th><th>SPF</th><th>DMARC</th><th>DKIM</th><th>Mail servers</th><th>Nameservers</th></tr></thead><tbody>${rows.join('')}</tbody></table></div></section>`;
}

function deploysTable(deploys) {
  if (!deploys?.length) return '';
  const label = {
    current: ['ok', 'up to date'], behind: ['amber', null], uncommitted: ['amber', 'uncommitted work'], unknown: ['red', 'matches no commit'],
    'off-branch': ['amber', 'other branch'], 'not-found': ['muted', 'not found'], unreachable: ['muted', 'unreachable'],
    'no-repo': ['muted', 'repo missing'], 'no-history': ['muted', 'no history'], 'no-static-files': ['muted', 'nothing to compare'],
  };
  const rows = deploys.map((d) => {
    const [cls, txt] = label[d.status] ?? ['muted', d.status];
    const live = d.live ? `<code>${h(d.live.hash.slice(0, 7))}</code> ${fmtDate(d.live.t)}<div class="soft">${h(d.live.subject)}</div>` : '–';
    return `<tr><td>${h(d.name)}${d.client ? `<div class="soft">${h(d.client)}</div>` : ''}</td>
      <td class="${cls}">${h(txt ?? `${d.behind} behind`)}${d.status === 'unknown' ? `<div class="soft">${d.differing} of ${d.checked} files differ</div>` : ''}</td>
      <td>${live}</td><td>${d.head ? `<code>${h(d.head.slice(0, 7))}</code>` : '–'}</td></tr>`;
  });
  return `<section><h2>Deploys</h2><div class="panel scroll"><table><thead><tr><th>Site</th><th>Live vs repo</th><th>Live is running</th><th>Repo head</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>
  <p class="soft small">Matched by hashing the live site's static files against git history. Changes to PHP alone can't be seen from outside.</p></section>`;
}

function reposTable(repos, now) {
  if (!repos?.length) return '';
  const sorted = [...repos].sort((a, b) => (b.lastCommit ?? 0) - (a.lastCommit ?? 0));
  const rows = sorted.map((r) => {
    const dirty = r.changed + r.untracked;
    const flags = [
      r.broad && '<span class="tag red">broad</span>',
      r.thirdParty && '<span class="tag">third-party</span>',
      !r.remotes.length && '<span class="tag amber">no remote</span>',
      r.ahead && r.behind && '<span class="tag amber">diverged</span>',
      r.stashes && `<span class="tag">${r.stashes} stash</span>`,
    ].filter(Boolean).join(' ');
    return `<tr>
      <td><code>${h(tilde(r.path))}</code> ${flags}${r.remote ? `<div class="soft">${h(r.remote)}</div>` : ''}</td>
      <td>${h(r.head ?? '–')}</td>
      <td class="${dirty ? 'amber' : ''}">${r.broad ? `${r.changed}+` : dirty}</td>
      <td class="${r.unpushedTotal ? 'amber' : ''}">${r.unpushedTotal}</td>
      <td>${r.upstream ? `+${r.ahead} / −${r.behind}` : '–'}</td>
      <td>${r.lastCommit ? plural(daysBetween(r.lastCommit, now), 'day') : '–'}</td>
      <td>${r.lastFetch ? plural(daysBetween(r.lastFetch, now), 'day') : 'Never'}</td>
    </tr>`;
  });
  return `<div class="panel scroll"><table><thead><tr><th>Repository</th><th>Branch</th><th>Uncommitted</th><th>Unpushed</th><th>Ahead / behind</th><th>Last commit</th><th>Fetched</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
}

const FAVICON = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%2310201d'/%3E%3Ccircle cx='16' cy='16' r='9' fill='none' stroke='%237fb69d' stroke-width='5' stroke-dasharray='2.2 2.5'/%3E%3C/svg%3E";

function summary(c, sites) {
  const down = (sites ?? []).filter(({ http }) => !http.ok || http.status >= 500).length;
  const head = c.red ? `${plural(c.red, 'thing')} ${c.red === 1 ? 'needs' : 'need'} you now`
    : c.amber ? 'Nothing urgent today' : 'All quiet';
  const lead = [
    sites?.length ? (down ? `${down} of ${plural(sites.length, 'site')} ${down === 1 ? 'is' : 'are'} down.` : sites.length === 1 ? 'Your site is up.' : `All ${sites.length} sites are up.`) : '',
    c.amber ? `${c.red ? `${plural(c.amber, 'other thing')}` : plural(c.amber, 'thing')} can wait until later this week.` : c.red ? '' : 'Nothing needs you. Boma will keep watching.',
  ].filter(Boolean).join(' ');
  return { head, lead };
}

export function renderHtml({ findings, snoozed = [], fresh = [], resolved = [], state, repos, sites, uptime = [], mail, deploys, now = Date.now(), durationMs, mode = 'full', reposAt, notice }) {
  const freshKeys = new Set(fresh.map((f) => f.key));
  const c = counts(findings);
  const sorted = sortFindings(findings);
  const groups = ['red', 'amber', 'info'].map((sev) => {
    const list = sorted.filter((f) => f.severity === sev);
    if (!list.length) return '';
    return `<div class="group"><h3><span class="mark ${sev}" aria-hidden="true"></span>${LABEL[sev]} <span class="n">${list.length}</span></h3>
    <div class="list">${list.map((f) => item(f, { isNew: freshKeys.has(f.key), since: state.findings?.[f.key]?.firstSeen, open: f === sorted[0] })).join('')}
    </div></div>`;
  }).join('');
  const clients = [...new Set(findings.map((f) => f.client).filter(Boolean))].sort();
  const button = (key, label, n) => `<button type="button" data-filter="${key}" aria-pressed="${key === 'all'}"><b>${n}</b>${label}</button>`;
  const { head, lead } = summary(c, sites);
  const ring = fence(sites, uptime, now);
  const when = (t, dateStyle) => new Date(t).toLocaleString('en-GB', { dateStyle, timeStyle: 'short' });
  const facts = [
    `${plural(sites?.length ?? 0, 'site')} and ${plural(repos?.length ?? 0, 'repository', 'repositories')} checked${durationMs ? ` in ${(durationMs / 1000).toFixed(1)} seconds` : ''}.`,
    mode === 'sites' && reposAt ? `Repositories were last checked ${when(reposAt, 'medium')}.` : '',
  ].filter(Boolean).join(' ');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Boma · ${fmtDate(now)}</title>
<link rel="icon" href="${FAVICON}">
<style>${CSS}</style>
</head>
<body><main>
  ${notice ? `<p class="notice">${h(notice)}</p>` : ''}
  <header class="hero${ring ? '' : ' plain'}">
    <div><p class="brand"><b>Boma</b>${when(now, 'long')}</p>
      <h1>${head}</h1><p class="lead">${lead}</p></div>
    ${ring}
  </header>
  ${findings.length ? `<section class="findings"><h2>What needs attention</h2>
    <div class="tools" hidden>
      ${button('all', 'All', findings.length)}${button('red', 'Now', c.red)}${button('amber', 'This week', c.amber)}${button('info', 'Worth knowing', c.info)}
      ${clients.length > 1 ? `<select id="client" aria-label="Client"><option value="">Every client</option>${clients.map((x) => `<option>${h(x)}</option>`).join('')}</select>` : ''}
      <button type="button" id="expand" class="end">Open all</button>
    </div>
    ${groups}
    <p class="none-left" hidden>Nothing matches this filter.</p></section>` : ''}
  ${resolved.length ? `<section><h2>Fixed since the last run</h2><ul>${resolved.map((r) => `<li>${h(r.title)}</li>`).join('')}</ul></section>` : ''}
  <section><h2>Sites</h2>${sitesTable(sites, now, uptime)}</section>
  ${deploysTable(deploys)}
  ${mailTable(mail)}
  ${repos?.length ? `<section><h2>Repositories</h2>${reposTable(repos, now)}</section>` : ''}
  ${snoozed.length ? `<section><h2>Snoozed</h2><div class="list">${snoozed.map((f) => item(f, { snoozedUntil: state.snoozed[f.key] })).join('')}</div></section>` : ''}
  <footer>${facts} This report never contains secret values, only file names, line numbers and credential types.</footer>
</main>
<script>${SCRIPT}</script>
</body></html>`;
}

export function renderText({ findings, fresh = [], resolved = [], reportPath }) {
  const c = counts(findings);
  const freshKeys = new Set(fresh.map((f) => f.key));
  const icon = { red: '●', amber: '◐', info: '○' };
  const lines = [`Boma: ${c.red} red, ${c.amber} amber, ${c.info} info${fresh.length ? ` (${fresh.length} new)` : ''}${resolved.length ? `, ${resolved.length} resolved` : ''}`, ''];
  for (const f of sortFindings(findings)) lines.push(`${icon[f.severity]} ${f.severity.padEnd(5)} ${freshKeys.has(f.key) ? 'NEW ' : '    '}${f.title}`);
  if (reportPath) lines.push('', `Report: ${reportPath}`);
  return lines.join('\n');
}

export function writeReport(dir, html, now = Date.now(), keep = 30, { archive = true } = {}) {
  const rdir = path.join(dir, 'reports');
  fs.mkdirSync(rdir, { recursive: true });
  const latest = path.join(dir, 'latest.html');
  fs.writeFileSync(latest + '.tmp', html);
  fs.renameSync(latest + '.tmp', latest);
  if (!archive) return latest;
  const stamp = new Date(now).toISOString().slice(0, 16).replace(/[T:]/g, '-');
  fs.writeFileSync(path.join(rdir, `boma-${stamp}.html`), html);
  const old = fs.readdirSync(rdir).filter((f) => f.startsWith('boma-') && f.endsWith('.html')).sort();
  for (const f of old.slice(0, Math.max(0, old.length - keep))) fs.unlinkSync(path.join(rdir, f));
  return path.join(dir, 'latest.html');
}
