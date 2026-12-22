import fs from 'node:fs';
import path from 'node:path';
import { finding } from './findings.mjs';
import { ROOT } from './config.mjs';
import { shq } from './util.mjs';

/**
 * The Mac side of boma-watch (the Cloudflare Worker in ./worker).
 * - pushes the configured sites to it (on full scans, when they change)
 * - pulls its checks into ~/.boma/uptime.jsonl, tagged src:"cf", so uptime
 *   figures cover the hours the Mac was asleep
 * - raises a finding when the watcher itself has gone quiet
 */

const STALE_MS = 30 * 60_000; // the Worker runs every 5 minutes

export function watchConfigured(cfg, env = process.env) {
  return !!(cfg.watch?.url && env.BOMA_WATCH_TOKEN);
}

async function call(cfg, method, route, { body, env = process.env, fetchImpl = fetch } = {}) {
  const url = new URL(route, cfg.watch.url.endsWith('/') ? cfg.watch.url : cfg.watch.url + '/');
  const res = await fetchImpl(url, {
    method,
    headers: { authorization: `Bearer ${env.BOMA_WATCH_TOKEN}`, ...(body ? { 'content-type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(20_000),
  });
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    /* not JSON */
  }
  if (!res.ok) throw new Error(`${method} ${route}: HTTP ${res.status}${data?.error ? ` (${data.error})` : ''}`);
  return data;
}

export const watchStatus = (cfg, opts) => call(cfg, 'GET', 'status', opts);
export const watchTest = (cfg, opts) => call(cfg, 'POST', 'test', opts);
export const watchRun = (cfg, opts) => call(cfg, 'POST', 'run', opts);

export function sitesPayload(cfg) {
  return { sites: cfg.sites.map((s) => ({ url: s.url, name: s.name ?? new URL(s.url).hostname, expectStatus: s.expectStatus ?? null })) };
}

export async function watchPush(cfg, opts) {
  return call(cfg, 'PUT', 'sites', { ...opts, body: sitesPayload(cfg) });
}

/**
 * One sync, run on every scan. Never throws: problems become a finding.
 * Returns { findings, pulled, pushed }.
 */
export async function syncWatch(cfg, state, { now = Date.now(), push = false, env = process.env, fetchImpl = fetch } = {}) {
  if (!watchConfigured(cfg, env)) return { findings: [], pulled: 0, pushed: false, configured: false };
  const ws = (state.watch ??= { lastSample: 0, sitesHash: null });
  const opts = { env, fetchImpl };
  const out = { findings: [], pulled: 0, pushed: false, configured: true };
  try {
    const hash = JSON.stringify(sitesPayload(cfg));
    if (push || ws.sitesHash !== hash) {
      await watchPush(cfg, opts);
      ws.sitesHash = hash;
      out.pushed = true;
    }
    const status = await watchStatus(cfg, opts);
    const { samples } = await call(cfg, 'GET', `samples?since=${ws.lastSample || now - 31 * 86_400_000}`, opts);
    const known = new Set(cfg.sites.map((s) => s.url));
    const lines = samples
      .filter((s) => known.has(s.url))
      .map((s) => JSON.stringify({ t: s.t, url: s.url, up: !!s.up, status: s.status ?? null, ms: s.ms ?? null, src: 'cf' }));
    if (lines.length) {
      fs.mkdirSync(cfg.stateDir, { recursive: true });
      fs.appendFileSync(path.join(cfg.stateDir, 'uptime.jsonl'), lines.join('\n') + '\n');
    }
    if (samples.length) ws.lastSample = Math.max(ws.lastSample || 0, ...samples.map((s) => s.t));
    out.pulled = lines.length;
    ws.lastRun = status.lastRun;
    ws.channels = status.channels;
    ws.sites = status.sites;

    if (!status.lastRun || now - status.lastRun > STALE_MS) {
      out.findings.push(finding({
        key: 'site:watcher-quiet',
        severity: 'amber',
        category: 'sites',
        subject: 'boma-watch',
        title: 'The off-Mac watcher has stopped checking',
        detail: status.lastRun
          ? `boma-watch last checked your sites ${Math.round((now - status.lastRun) / 60_000)} minutes ago; it should run every 5. While it's quiet, nothing watches the sites when this Mac sleeps.`
          : 'boma-watch has never run its checks. The cron trigger may not be set up.',
        fix: `cd ${shq(path.join(ROOT, 'worker'))}\nnpx wrangler deployments list\nnpx wrangler tail`,
      }));
    }
    if (!status.channels?.ntfy && !status.channels?.telegram) {
      out.findings.push(finding({
        key: 'site:watcher-no-alerts',
        severity: 'amber',
        category: 'sites',
        subject: 'boma-watch',
        title: 'The off-Mac watcher has nowhere to send alerts',
        detail: 'boma-watch is checking your sites but has no ntfy topic or Telegram chat set, so a site that goes down at night tells no one.',
        fix: `cd ${shq(path.join(ROOT, 'worker'))}\nnpx wrangler secret put NTFY_TOPIC`,
      }));
    }
  } catch (e) {
    out.findings.push(finding({
      key: 'site:watcher-unreachable',
      severity: 'amber',
      category: 'sites',
      subject: 'boma-watch',
      title: "Boma can't reach the off-Mac watcher",
      detail: `${cfg.watch.url} answered: ${e.cause?.code || e.message}. The watcher may still be alerting, but its checks aren't reaching this report.`,
      fix: `node ${shq(path.join(ROOT, 'bin/boma.mjs'))} watch status`,
    }));
  }
  return out;
}
