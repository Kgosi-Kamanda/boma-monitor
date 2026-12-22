import fs from 'node:fs';
import path from 'node:path';
import { DAY_MS } from './util.mjs';

/**
 * Every site check appends one line per site to ~/.boma/uptime.jsonl:
 *   {"t":1765000000000,"url":"https://…","up":true,"status":200,"ms":812}
 * Small and append-only, so a crash mid-run can't corrupt earlier history.
 */
const FILE = (dir) => path.join(dir, 'uptime.jsonl');
const KEEP_DAYS = 400;

export function recordUptime(dir, results, now = Date.now()) {
  fs.mkdirSync(dir, { recursive: true });
  const lines = results.map(({ site, http }) =>
    JSON.stringify({ t: now, url: site.url, up: !!(http.ok && http.status < 500), status: http.status ?? null, ms: http.ms ?? null }),
  );
  if (lines.length) fs.appendFileSync(FILE(dir), lines.join('\n') + '\n');
}

export function readUptime(dir, since = 0) {
  let txt;
  try {
    txt = fs.readFileSync(FILE(dir), 'utf8');
  } catch {
    return [];
  }
  const out = [];
  for (const line of txt.split('\n')) {
    if (!line) continue;
    try {
      const r = JSON.parse(line);
      if (r.t >= since) out.push(r);
    } catch {
      /* skip a torn line */
    }
  }
  return out;
}

/** Drop samples older than KEEP_DAYS (run occasionally, e.g. on the daily scan). */
export function pruneUptime(dir, now = Date.now()) {
  const keep = readUptime(dir, now - KEEP_DAYS * DAY_MS);
  const tmp = FILE(dir) + '.tmp';
  fs.writeFileSync(tmp, keep.map((r) => JSON.stringify(r)).join('\n') + (keep.length ? '\n' : ''));
  fs.renameSync(tmp, FILE(dir));
}

/**
 * Uptime % over a window. Each sample stands for the gap until the next one
 * (capped at 2× the usual interval), so a missed check while the Mac slept
 * doesn't count as downtime, and one failed check counts for its real length.
 */
export function uptimeStats(samples, url, { now = Date.now(), windowMs, intervalMs = 15 * 60_000 } = {}) {
  const s = samples.filter((r) => r.url === url && r.t >= now - windowMs).sort((a, b) => a.t - b.t);
  if (!s.length) return null;
  let up = 0;
  let total = 0;
  let downEvents = 0;
  let downMs = 0;
  for (let i = 0; i < s.length; i++) {
    const next = i + 1 < s.length ? s[i + 1].t : Math.min(now, s[i].t + intervalMs);
    const span = Math.min(next - s[i].t, intervalMs * 2) || intervalMs;
    total += span;
    if (s[i].up) up += span;
    else {
      downMs += span;
      if (i === 0 || s[i - 1].up) downEvents++;
    }
  }
  const ms = s.map((r) => r.ms).filter((x) => x != null).sort((a, b) => a - b);
  return {
    pct: total ? (100 * up) / total : null,
    samples: s.length,
    downEvents,
    downMs,
    medianMs: ms.length ? ms[Math.floor(ms.length / 2)] : null,
  };
}

/** Bucket the last `hours` into `cells` slots for the report's strip: 'up' | 'down' | 'none'. */
export function uptimeStrip(samples, url, { now = Date.now(), hours = 24, cells = 48 } = {}) {
  const span = (hours * 3_600_000) / cells;
  const start = now - hours * 3_600_000;
  const strip = Array(cells).fill('none');
  for (const r of samples) {
    if (r.url !== url || r.t < start) continue;
    const i = Math.min(cells - 1, Math.floor((r.t - start) / span));
    if (!r.up) strip[i] = 'down';
    else if (strip[i] === 'none') strip[i] = 'up';
  }
  return strip;
}
