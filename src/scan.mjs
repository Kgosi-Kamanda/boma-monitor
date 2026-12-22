import fs from 'node:fs';
import path from 'node:path';
import { walk } from './walk.mjs';
import { inspectAll, repoFindings } from './checks/repos.mjs';
import { exposureFor } from './checks/exposure.mjs';
import { listGithub, githubFindings } from './checks/github.mjs';
import { checkSites, siteFindings, registrableDomain } from './checks/sites.mjs';
import { probeSites } from './checks/probes.mjs';
import { inspectDeploys, driftFindings, storableDeploy } from './checks/drift.mjs';
import { makeResolver, snapshot, trackChanges, changeFindings, mailAuth } from './checks/dns.mjs';
import { atLeast, counts, sortFindings, familyOf } from './findings.mjs';
import { monthlyReportsDue } from './client-report.mjs';
import { loadState, saveState, reconcile, isSnoozed } from './state.mjs';
import { renderHtml, renderText, writeReport } from './report.mjs';
import { recordUptime, readUptime, pruneUptime } from './uptime.mjs';
import { syncWatch } from './watch.mjs';
import { notify } from './alerts/macos.mjs';
import { syncClickup } from './alerts/clickup.mjs';
import { tryLock, waitLock } from './lock.mjs';
import { plural, DAY_MS } from './util.mjs';

export { familyOf } from './findings.mjs';

/** Strip a site result to what the report needs; never the page body. */
function storableSite({ site, host, http, tls, domain }) {
  const { headers, ...h } = http;
  return { site, host, http: h, tls, domain };
}

function hydrateSites(list = []) {
  return list.map((r) => ({
    ...r,
    tls: r.tls ? { ...r.tls, validTo: r.tls.validTo ? new Date(r.tls.validTo) : null } : null,
    domain: r.domain ? { ...r.domain, expires: r.domain.expires ? new Date(r.domain.expires) : null } : r.domain,
  }));
}

/**
 * mode "full"  (daily): repos, GitHub, sites, probes, DNS, email auth.
 * mode "sites" (every 15 min): sites and DNS changes only; carries every
 *              other finding forward untouched from the last full run.
 */
export async function scan(cfg, opts = {}) {
  const mode = opts.sitesOnly ? 'sites' : 'full';
  const say = opts.quiet ? () => {} : (m) => process.stderr.write(`${m}\n`);

  const release = mode === 'full' ? await waitLock(cfg.stateDir) : tryLock(cfg.stateDir);
  if (!release) return { skipped: true, text: 'Another Boma run is in progress; skipped.' };
  try {
    return await scanLocked(cfg, opts, mode, say);
  } finally {
    release();
  }
}

async function scanLocked(cfg, opts, mode, say) {
  const now = Date.now();
  const t0 = performance.now();
  const state = loadState(cfg.stateDir);
  const inv = (state.inventory ??= {});
  const ran = new Set();
  const findings = [];

  if (mode === 'full' && opts.repos !== false) {
    ran.add('repo');
    say(`Walking ${cfg.roots.join(', ')} …`);
    const { repos, sensitive } = walk(cfg);
    say(`Found ${plural(repos.length, 'repo')} and ${plural(sensitive.length, 'credential file')}. Inspecting …`);
    const infos = await inspectAll(repos, cfg);
    const exposure = await exposureFor(infos, sensitive);
    findings.push(...repoFindings(infos, cfg, { now, exposure }));
    if (cfg.github.enabled && cfg.owners.length) {
      say('Checking GitHub …');
      findings.push(...githubFindings(infos, await listGithub(cfg.owners), cfg));
    }
    inv.repos = infos;
    inv.reposAt = now;
  }

  let siteResults = null;
  if (opts.sites !== false && cfg.sites.length) {
    ran.add('site');
    say(`Checking ${plural(cfg.sites.length, 'site')} …`);
    siteResults = await checkSites(cfg, state, { now });
    findings.push(...siteFindings(siteResults, cfg, { now }));
    recordUptime(cfg.stateDir, siteResults, now);
    const watched = await syncWatch(cfg, state, { now, push: mode === 'full' });
    findings.push(...watched.findings);
    inv.sites = siteResults.map(storableSite);
    inv.sitesAt = now;

    if (cfg.dns?.enabled !== false) {
      ran.add('dns');
      const hosts = [...new Set(siteResults.flatMap((r) => [r.host, r.http.finalUrl ? new URL(r.http.finalUrl).hostname : r.host]))];
      const res = makeResolver(cfg.dns?.servers);
      const snap = await snapshot(hosts, res);
      trackChanges(state, snap, now);
      findings.push(...changeFindings(state, now));

      if (mode === 'full') {
        ran.add('mail');
        say('Checking DNS and email authentication …');
        const domains = [...new Set(hosts.map(registrableDomain))];
        const clients = Object.fromEntries(siteResults.map((r) => [registrableDomain(r.host), r.site.client ?? null]));
        const m = await mailAuth(domains, snap, res, { clients });
        findings.push(...m.findings);
        inv.mail = m.mail;
        inv.mailAt = now;
      }
    }

    if (mode === 'full' && cfg.probes?.enabled !== false) {
      ran.add('probe');
      say('Probing sites for exposed files and WordPress issues …');
      // Probe where visitors actually land (e.g. www.), not where the config points.
      const landed = siteResults.map((r) => (r.http.finalUrl ? { ...r, site: { ...r.site, url: r.http.finalUrl } } : r));
      findings.push(...(await probeSites(landed, state, { now })));
    }

    if (mode === 'full' && opts.drift !== false && cfg.sites.some((s) => s.deploy)) {
      ran.add('drift');
      say('Comparing live sites with their repos …');
      const deploys = await inspectDeploys(cfg, { now });
      findings.push(...driftFindings(deploys, cfg, { now }));
      inv.deploys = deploys.map(storableDeploy);
      inv.deploysAt = now;
    }
  }

  // Findings from families that didn't run this time stay exactly as they were.
  const carried = Object.entries(state.findings)
    .filter(([key]) => !ran.has(familyOf(key)))
    .map(([key, v]) => ({ key, severity: v.severity, category: v.category, subject: v.subject ?? '', title: v.title, detail: v.detail ?? '', fix: v.fix ?? '', client: v.client ?? null }));
  const all = [...findings, ...carried];

  const { fresh, escalated, resolved } = reconcile(state, all, now);
  const active = all.filter((f) => !isSnoozed(state, f.key, now));
  const snoozed = all.filter((f) => isSnoozed(state, f.key, now));
  const durationMs = performance.now() - t0;

  if (mode === 'full') pruneUptime(cfg.stateDir, now);
  const uptime = readUptime(cfg.stateDir, now - 31 * DAY_MS);
  const html = renderHtml({
    findings: active, snoozed, fresh, resolved, state, repos: inv.repos ?? [], sites: hydrateSites(inv.sites),
    uptime, mail: inv.mail, deploys: inv.deploys, now, durationMs, mode, reposAt: inv.reposAt,
  });
  const reportPath = writeReport(cfg.stateDir, html, now, 30, { archive: mode === 'full' });
  fs.writeFileSync(
    path.join(cfg.stateDir, 'latest.json'),
    JSON.stringify({ generatedAt: new Date(now).toISOString(), mode, counts: counts(active), findings: sortFindings(active) }, null, 2),
  );

  const alerts = { notified: false, clickup: null };
  if (!opts.noAlerts) {
    const live = (f) => !isSnoozed(state, f.key, now);
    const newOnes = [...fresh, ...escalated].filter(live);
    const toTell = sortFindings(newOnes.filter((f) => atLeast(f.severity, cfg.alerts.macos.minSeverity ?? 'amber')));
    const backUp = resolved.filter((r) => r.key.startsWith('site:down:'));
    const today = new Date(now).toISOString().slice(0, 10);
    const digestDue = mode === 'full' && (opts.digest || (new Date(now).getDay() === cfg.digestWeekday && state.lastDigest !== today));

    if (cfg.alerts.macos.enabled) {
      if (toTell.length) {
        const nc = counts(toTell);
        await notify({
          subtitle: [nc.red && `${nc.red} new red`, nc.amber && `${nc.amber} new amber`, nc.info && `${nc.info} new`].filter(Boolean).join(' · '),
          message: toTell.slice(0, 3).map((f) => f.title).join(' · ').slice(0, 220),
          sound: nc.red ? 'Basso' : 'Glass',
        });
        alerts.notified = true;
      }
      for (const r of backUp) {
        const mins = Math.max(1, Math.round((now - r.firstSeen) / 60_000));
        await notify({
          subtitle: 'Back up',
          message: `${r.title.replace(/ is down$/, '')} is answering again after ${mins >= 120 ? `${Math.round(mins / 60)} hours` : `${mins} min`}.`,
          sound: 'Glass',
        });
        alerts.notified = true;
      }
      if (digestDue && !toTell.length) {
        const c = counts(active);
        const top = sortFindings(active)[0];
        await notify({ subtitle: `Weekly: ${c.red} red · ${c.amber} amber open`, message: top ? top.title : 'All quiet. Nothing needs you.', sound: null });
        alerts.notified = true;
      }
      if (digestDue) state.lastDigest = today;
    }

    if (mode === 'full' && opts.reports !== false) {
      const rep = await monthlyReportsDue(cfg, state, now).catch((e) => ({ error: e.message }));
      if (rep?.reports?.length && cfg.alerts.macos.enabled) {
        await notify({ subtitle: `${rep.label} client reports ready`, message: `${rep.reports.map((r) => r.client).join(', ')}. Open: ${rep.dir}`, sound: null });
        alerts.notified = true;
      }
      alerts.reports = rep;
    }

    alerts.clickup = await syncClickup({ cfg, state, reportPath, fresh: fresh.filter(live), escalated: escalated.filter(live), resolved });
  }

  saveState(cfg.stateDir, state);
  return {
    mode, findings: active, snoozed, fresh, escalated, resolved, repos: inv.repos ?? [], sites: siteResults ?? [], reportPath, alerts, durationMs,
    text: renderText({ findings: active, fresh, resolved, reportPath }),
  };
}
