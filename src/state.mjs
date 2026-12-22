import fs from 'node:fs';
import path from 'node:path';
import { RANK } from './findings.mjs';

const EMPTY = () => ({ version: 1, lastRun: null, findings: {}, domains: {}, snoozed: {}, history: [] });

export function loadState(dir) {
  const file = path.join(dir, 'state.json');
  if (!fs.existsSync(file)) return EMPTY();
  try {
    return { ...EMPTY(), ...JSON.parse(fs.readFileSync(file, 'utf8')) };
  } catch {
    // A corrupt state file shouldn't stop the watchman; keep it for inspection.
    fs.renameSync(file, `${file}.corrupt-${Date.now()}`);
    return EMPTY();
  }
}

export function saveState(dir, state) {
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'state.json');
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2));
  fs.renameSync(tmp, file);
}

export function isSnoozed(state, key, now = Date.now()) {
  const until = state.snoozed?.[key];
  return typeof until === 'number' && until > now;
}

/**
 * Compare this run's findings with the last run's.
 * - fresh: never seen before (or seen, resolved, and back again)
 * - escalated: seen before, now more severe
 * - resolved: open last run, gone now
 * Then fold the current findings into state, keeping ClickUp task ids.
 */
export function reconcile(state, current, now = Date.now()) {
  const prev = state.findings ?? {};
  const next = {};
  const fresh = [];
  const escalated = [];

  for (const f of current) {
    const p = prev[f.key];
    if (!p) fresh.push(f);
    else if (RANK[f.severity] < RANK[p.severity]) escalated.push(f);
    next[f.key] = {
      title: f.title, severity: f.severity, category: f.category,
      subject: f.subject, detail: f.detail, fix: f.fix, client: f.client ?? null,
      firstSeen: p?.firstSeen ?? now, lastSeen: now,
      clickupTaskId: p?.clickupTaskId ?? null,
    };
  }

  const resolved = Object.entries(prev)
    .filter(([k]) => !next[k])
    .map(([key, v]) => ({ key, ...v, resolvedAt: now }));

  state.findings = next;
  state.lastRun = now;
  // Kept for a year (the monthly client reports list what was fixed), at most 2000 entries.
  state.history = [
    ...resolved.map(({ key, title, severity, category, subject, client, firstSeen, resolvedAt }) => ({ key, title, severity, category, subject, client, firstSeen, resolvedAt })),
    ...(state.history ?? []),
  ].filter((x) => now - x.resolvedAt < 400 * 86_400_000).slice(0, 2000);
  for (const [k, until] of Object.entries(state.snoozed ?? {})) if (until <= now) delete state.snoozed[k];

  return { fresh, escalated, resolved };
}
