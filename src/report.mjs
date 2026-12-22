import fs from 'node:fs';
import path from 'node:path';
import { counts, sortFindings } from './findings.mjs';
import { escapeHtml as h, tilde, daysBetween, daysUntil, DAY_MS } from './util.mjs';
import { uptimeStats, uptimeStrip } from './uptime.mjs';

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
const fmtDate = (t) => (t ? new Date(t).toISOString().slice(0, 10) : '—');

function card(f, { isNew, since, snoozedUntil }) {
  return `
  <article class="card ${f.severity}">
    <header>
      <span class="dot" aria-hidden="true"></span>
      <h3>${h(f.title)}</h3>
      ${isNew ? '<span class="badge new">new</span>' : ''}
      ${snoozedUntil ? `<span class="badge">snoozed to ${fmtDate(snoozedUntil)}</span>` : ''}
    </header>
    <div class="meta">${h(f.category)}${f.client ? ` · ${h(f.client)}` : ''}${since ? ` · open since ${fmtDate(since)}` : ''} · <code class="key">${h(f.key)}</code></div>
    <div class="detail">${richText(f.detail)}</div>
    ${f.fix ? `<details open><summary>Fix</summary><pre>${h(f.fix)}</pre></details>` : ''}
  </article>`;
}

function pctCell(st) {
  if (!st) return '<td class="muted">—</td>';
  const p = st.pct;
  const cls = p >= 99.9 ? 'ok' : p >= 99 ? 'amber' : 'red';
  const txt = p >= 99.995 ? '100%' : `${p.toFixed(p >= 99 ? 2 : 1)}%`;
  return `<td class="${cls}" title="${st.samples} checks, ${st.downEvents} outage(s)">${txt}</td>`;
}

function sitesTable(sites, now, uptime = []) {
  if (!sites?.length) return '<p class="muted">No sites configured. Add them under "sites" in boma.config.json.</p>';
  const rows = sites.map(({ site, http, tls, domain }) => {
    const up = http.ok && http.status < 500;
    const tlsDays = tls?.validTo ? daysUntil(tls.validTo, now) : null;
    const domDays = domain?.expires ? daysUntil(domain.expires, now) : null;
    const tone = (d, amber, red) => (d === null ? '' : d <= red ? 'red' : d <= amber ? 'amber' : 'ok');
    const stats = (days) => uptimeStats(uptime, site.url, { now, windowMs: days * DAY_MS });
    const strip = uptimeStrip(uptime, site.url, { now })
      .map((c) => `<i class="${c}"></i>`).join('');
    return `<tr>
      <td><a href="${h(site.url)}">${h(site.name ?? site.url)}</a><div class="muted">${h([site.client, http.hosting].filter(Boolean).join(' · '))}</div>
        <div class="strip" title="last 24 hours">${strip}</div></td>
      <td class="${!up ? 'red' : http.status === (site.expectStatus ?? 200) ? 'ok' : 'amber'}">${up ? `${http.status}` : h(http.error ?? http.status)}${http.challenge ? '<div class="muted">challenge page</div>' : ''}</td>
      <td>${http.ms != null ? `${(http.ms / 1000).toFixed(2)}s` : '—'}</td>
      ${pctCell(stats(1))}${pctCell(stats(7))}${pctCell(stats(30))}
      <td class="${tls ? (tls.ok && tls.authorized ? tone(tlsDays, 14, 7) : 'red') : ''}">${tls ? (tlsDays !== null ? `${tlsDays}d` : h(tls.error ?? '—')) : 'http'}</td>
      <td class="${tone(domDays, 45, 14)}">${domDays !== null ? `${domDays}d` : '?'}</td>
    </tr>`;
  });
  return `<table><thead><tr><th>Site</th><th>HTTP</th><th>Time</th><th>24h</th><th>7d</th><th>30d</th><th>Cert</th><th>Domain</th></tr></thead><tbody>${rows.join('')}</tbody></table>`;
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
      <td class="${m.dkim.length ? 'ok' : m.mx.length ? 'muted' : ''}">${m.dkim.length ? h(m.dkim.join(', ')) : m.mx.length ? 'not found' : '—'}</td>
      <td class="muted">${h(m.mx.map((x) => x.split(' ')[1]).join(', ') || 'no MX')}</td>
      <td class="muted">${h(m.ns.join(', '))}</td></tr>`);
  return `<section><h2>DNS &amp; email</h2><table><thead><tr><th>Domain</th><th>SPF</th><th>DMARC</th><th>DKIM</th><th>Mail servers</th><th>Nameservers</th></tr></thead><tbody>${rows.join('')}</tbody></table></section>`;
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
    const live = d.live ? `<code>${h(d.live.hash.slice(0, 7))}</code> ${fmtDate(d.live.t)}<div class="muted">${h(d.live.subject)}</div>` : '—';
    return `<tr><td>${h(d.name)}${d.client ? `<div class="muted">${h(d.client)}</div>` : ''}</td>
      <td class="${cls}">${h(txt ?? `${d.behind} behind`)}${d.status === 'unknown' ? `<div class="muted">${d.differing} of ${d.checked} files differ</div>` : ''}</td>
      <td>${live}</td><td>${d.head ? `<code>${h(d.head.slice(0, 7))}</code>` : '—'}</td></tr>`;
  });
  return `<section><h2>Deploys</h2><table><thead><tr><th>Site</th><th>Live vs repo</th><th>Live is running</th><th>Repo head</th></tr></thead><tbody>${rows.join('')}</tbody></table>
  <p class="muted">Matched by hashing the live site's static files against git history. Changes to PHP alone can't be seen from outside.</p></section>`;
}

function reposTable(repos, now) {
  if (!repos?.length) return '';
  const sorted = [...repos].sort((a, b) => (b.lastCommit ?? 0) - (a.lastCommit ?? 0));
  const rows = sorted.map((r) => {
    const dirty = r.changed + r.untracked;
    const flags = [
      r.broad && '<span class="badge red">broad</span>',
      r.thirdParty && '<span class="badge">third-party</span>',
      !r.remotes.length && '<span class="badge amber">no remote</span>',
      r.ahead && r.behind && '<span class="badge amber">diverged</span>',
      r.stashes && `<span class="badge">${r.stashes} stash</span>`,
    ].filter(Boolean).join(' ');
    return `<tr>
      <td><code>${h(tilde(r.path))}</code> ${flags}<div class="muted">${h(r.remote ?? 'no remote')}</div></td>
      <td>${h(r.head ?? '—')}</td>
      <td class="${dirty ? 'amber' : ''}">${r.broad ? `${r.changed}+` : dirty}</td>
      <td class="${r.unpushedTotal ? 'amber' : ''}">${r.unpushedTotal}</td>
      <td>${r.upstream ? `+${r.ahead} / −${r.behind}` : '—'}</td>
      <td>${r.lastCommit ? `${daysBetween(r.lastCommit, now)}d` : '—'}</td>
      <td>${r.lastFetch ? `${daysBetween(r.lastFetch, now)}d` : 'never'}</td>
    </tr>`;
  });
  return `<table><thead><tr><th>Repository</th><th>Branch</th><th>Uncommitted</th><th>Unpushed</th><th>Ahead / behind</th><th>Last commit</th><th>Fetched</th></tr></thead><tbody>${rows.join('')}</tbody></table>`;
}

export function renderHtml({ findings, snoozed = [], fresh = [], resolved = [], state, repos, sites, uptime = [], mail, deploys, now = Date.now(), durationMs, mode = 'full', reposAt }) {
  const freshKeys = new Set(fresh.map((f) => f.key));
  const c = counts(findings);
  const groups = ['red', 'amber', 'info']
    .map((sev) => {
      const list = sortFindings(findings).filter((f) => f.severity === sev);
      if (!list.length) return '';
      return `<section data-sev="${sev}"><h2><span class="dot ${sev}"></span>${LABEL[sev]} <span class="count">${list.length}</span></h2>
        ${list.map((f) => card(f, { isNew: freshKeys.has(f.key), since: state.findings?.[f.key]?.firstSeen })).join('')}</section>`;
    })
    .join('');

  const allClear = !findings.length
    ? '<section class="clear"><h2>All quiet</h2><p>Nothing needs you. Boma will keep watching.</p></section>'
    : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Boma · ${fmtDate(now)}</title>
<style>
  :root { --bg:#f6f5f2; --panel:#fff; --ink:#1d1d1b; --muted:#6c6a64; --line:#e4e1da;
          --red:#c8372d; --amber:#c47f12; --info:#5b6b80; --ok:#2f7d4f; --code:#f0eee8; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#141413; --panel:#1d1d1b; --ink:#ecebe6; --muted:#9a988f; --line:#2e2d2a;
            --red:#ef6a5e; --amber:#e8a84a; --info:#8fa1b8; --ok:#5fbf86; --code:#26251f; }
  }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--ink); font:15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; }
  main { max-width: 980px; margin: 0 auto; padding: 40px 24px 80px; }
  .top { display:flex; align-items:baseline; justify-content:space-between; gap:16px; flex-wrap:wrap; }
  h1 { font-size: 28px; letter-spacing:-.02em; margin:0; }
  h1 small { font-weight:400; color:var(--muted); font-size:15px; margin-left:8px; }
  .chips { display:flex; gap:8px; margin:20px 0 8px; flex-wrap:wrap; }
  .chip { background:var(--panel); border:1px solid var(--line); border-radius:999px; padding:6px 14px; font-weight:600; }
  .chip.red { color:var(--red); } .chip.amber { color:var(--amber); } .chip.info { color:var(--info); }
  button.chip { font:inherit; font-weight:600; cursor:pointer; } button.chip:hover, button.chip[aria-pressed=true] { border-color:currentColor; }
  button.chip:focus-visible { outline:2px solid currentColor; outline-offset:2px; }
  .chip .n { font-variant-numeric: tabular-nums; margin-right:4px; }
  h2 { font-size:18px; margin:40px 0 12px; display:flex; align-items:center; gap:10px; }
  h2 .count { color:var(--muted); font-weight:400; }
  .dot { width:10px; height:10px; border-radius:50%; display:inline-block; flex:none; background:var(--info); }
  .dot.red, .card.red .dot { background:var(--red); } .dot.amber, .card.amber .dot { background:var(--amber); }
  .card { background:var(--panel); border:1px solid var(--line); border-left:4px solid var(--info); border-radius:10px; padding:16px 18px; margin:10px 0; }
  .card.red { border-left-color:var(--red); } .card.amber { border-left-color:var(--amber); }
  .card header { display:flex; align-items:flex-start; gap:10px; }
  .card header .dot { margin-top:7px; }
  .card h3 { overflow-wrap:anywhere; }
  .card h3 { font-size:15.5px; margin:0; flex:1; }
  .meta { color:var(--muted); font-size:12.5px; margin:4px 0 8px 20px; }
  .meta .key { font-size:11px; background:none; padding:0; opacity:.7; }
  .detail { margin-left:20px; } .detail p { margin:6px 0; } .detail ul { margin:6px 0; padding-left:18px; }
  details { margin:8px 0 0 20px; } summary { cursor:pointer; color:var(--muted); font-size:13px; }
  pre { background:var(--code); border-radius:8px; padding:10px 12px; overflow-x:auto; font-size:12.5px; white-space:pre-wrap; word-break:break-all; margin:6px 0 0; }
  code { font:12.5px ui-monospace, SFMono-Regular, Menlo, monospace; background:var(--code); padding:1px 5px; border-radius:4px; }
  .badge { font-size:11px; font-weight:600; text-transform:uppercase; letter-spacing:.04em; border:1px solid var(--line); border-radius:6px; padding:1px 6px; color:var(--muted); white-space:nowrap; }
  .badge.new { color:var(--panel); background:var(--ink); border-color:var(--ink); }
  .badge.red { color:var(--red); border-color:var(--red); } .badge.amber { color:var(--amber); border-color:var(--amber); }
  table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); border-radius:10px; overflow:hidden; font-size:13.5px; }
  th, td { text-align:left; padding:9px 12px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { font-size:12px; color:var(--muted); font-weight:600; text-transform:uppercase; letter-spacing:.04em; }
  tr:last-child td { border-bottom:0; }
  td.ok { color:var(--ok); font-weight:600; } td.red { color:var(--red); font-weight:600; } td.amber { color:var(--amber); font-weight:600; }
  .muted { color:var(--muted); font-size:12.5px; }
  .strip { display:flex; gap:1px; margin-top:6px; max-width:240px; }
  .strip i { flex:1; height:10px; border-radius:2px; background:var(--line); }
  .strip i.up { background:var(--ok); opacity:.75; } .strip i.down { background:var(--red); }
  td.muted { font-size:12px; }
  .clear { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:8px 20px; margin-top:24px; }
  .resolved li { color:var(--muted); }
  footer { margin-top:48px; color:var(--muted); font-size:12.5px; }
  a { color:inherit; }
  @media (max-width: 760px) { table { display:block; overflow-x:auto; } main { padding:24px 16px 56px; } }
</style>
</head>
<body><main>
  <div class="top">
    <h1>Boma <small>${new Date(now).toLocaleString('en-GB', { dateStyle: 'full', timeStyle: 'short' })}</small></h1>
    <span class="muted">${repos?.length ?? 0} repos · ${sites?.length ?? 0} sites${durationMs ? ` · ${mode === 'sites' ? 'site check' : 'full scan'} in ${(durationMs / 1000).toFixed(1)}s` : ''}${mode === 'sites' && reposAt ? ` · repos as of ${new Date(reposAt).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })}` : ''}</span>
  </div>
  <div class="chips">
    <button type="button" class="chip red" data-filter="red" aria-pressed="false"><span class="n">${c.red}</span>red</button>
    <button type="button" class="chip amber" data-filter="amber" aria-pressed="false"><span class="n">${c.amber}</span>amber</button>
    <button type="button" class="chip info" data-filter="info" aria-pressed="false"><span class="n">${c.info}</span>info</button>
    ${fresh.length ? `<span class="chip"><span class="n">${fresh.length}</span>new since last run</span>` : ''}
    ${resolved.length ? `<span class="chip" style="color:var(--ok)"><span class="n">${resolved.length}</span>resolved</span>` : ''}
  </div>
  ${allClear}${groups}
  ${resolved.length ? `<section class="resolved"><h2>Resolved since last run</h2><ul>${resolved.map((r) => `<li>${h(r.title)}</li>`).join('')}</ul></section>` : ''}
  <section><h2>Sites</h2>${sitesTable(sites, now, uptime)}</section>
  ${deploysTable(deploys)}
  ${mailTable(mail)}
  <section><h2>Repositories</h2>${reposTable(repos, now)}</section>
  ${snoozed.length ? `<section><h2>Snoozed <span class="count">${snoozed.length}</span></h2>${snoozed.map((f) => card(f, { snoozedUntil: state.snoozed[f.key] })).join('')}</section>` : ''}
  <footer>Generated by Boma. Secret values are never read into this report: only file names, line numbers and credential types.
  Snooze a finding with <code>boma snooze &lt;key&gt; 30</code>.</footer>
</main>
<script>
  // Choose a severity to see only those findings; choose it again to see them all.
  const chips = [...document.querySelectorAll('[data-filter]')];
  for (const chip of chips) chip.addEventListener('click', () => {
    const on = chip.getAttribute('aria-pressed') !== 'true';
    for (const c of chips) c.setAttribute('aria-pressed', String(on && c === chip));
    for (const s of document.querySelectorAll('[data-sev]')) s.hidden = on && s.dataset.sev !== chip.dataset.filter;
  });
</script>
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
