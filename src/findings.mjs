export const SEVERITIES = ['red', 'amber', 'info'];
export const RANK = { red: 0, amber: 1, info: 2 };

export function atLeast(severity, min) {
  return RANK[severity] <= RANK[min];
}

/**
 * A finding is one thing that needs (or might need) your attention.
 * `key` must be stable between runs: it is how Boma knows a finding is new,
 * still open, escalated or resolved, and which ClickUp task belongs to it.
 */
export function finding({ key, severity, category, subject, title, detail = '', fix = '', client = null }) {
  if (!key || !RANK.hasOwnProperty(severity)) throw new Error(`bad finding: ${key} ${severity}`);
  return { key, severity, category, subject, title, detail, fix, client };
}

export function sortFindings(list) {
  return [...list].sort(
    (a, b) => RANK[a.severity] - RANK[b.severity] || a.category.localeCompare(b.category) || a.title.localeCompare(b.title),
  );
}

export function counts(list) {
  const c = { red: 0, amber: 0, info: 0 };
  for (const f of list) c[f.severity]++;
  return c;
}

/** Which check family produced a finding, from its key prefix. */
export function familyOf(key) {
  const p = key.split(':')[0];
  return { repo: 'repo', github: 'repo', site: 'site', dns: 'dns', mail: 'mail', probe: 'probe', hdr: 'probe', wp: 'probe', drift: 'drift' }[p] ?? p;
}
