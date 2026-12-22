import { Resolver } from 'node:dns/promises';
import { finding } from '../findings.mjs';
import { DAY_MS, plural } from '../util.mjs';
import { registrableDomain } from './sites.mjs';

// Public resolvers: the Mac's own resolver may synthesize NAT64 addresses or
// cache stale answers, which would read as "your DNS changed".
const SERVERS = ['1.1.1.1', '8.8.8.8', '9.9.9.9'];
const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 'k3', 'mail', 'dkim', 's1', 's2', 'zoho', 'zmail', 'smtp', 'mandrill', 'hs1', 'hs2', 'everlytickey1', 'mxvault'];
const CHANGE_DAYS = 7;
const SEVERITY = { NS: 'red', MX: 'amber', A: 'amber', AAAA: 'amber', CNAME: 'amber', SPF: 'amber', DMARC: 'amber' };

export function makeResolver(servers = SERVERS) {
  const r = new Resolver({ timeout: 4000, tries: 2 });
  r.setServers(servers);
  return r;
}

/** Query one record type. [] when the name has none; null when the lookup itself failed. */
export async function query(res, name, type) {
  try {
    switch (type) {
      case 'A': return (await res.resolve4(name)).sort();
      case 'AAAA': return (await res.resolve6(name)).filter((a) => !a.toLowerCase().startsWith('64:ff9b:')).sort();
      case 'CNAME': return (await res.resolveCname(name)).map((c) => c.toLowerCase().replace(/\.$/, '')).sort();
      case 'NS': return (await res.resolveNs(name)).map((n) => n.toLowerCase().replace(/\.$/, '')).sort();
      case 'MX': return (await res.resolveMx(name)).map((m) => `${m.priority} ${m.exchange.toLowerCase().replace(/\.$/, '')}`).sort();
      case 'TXT': return (await res.resolveTxt(name)).map((parts) => parts.join('')).sort();
      default: throw new Error(type);
    }
  } catch (e) {
    return ['ENODATA', 'ENOTFOUND', 'NXDOMAIN'].includes(e.code) ? [] : null;
  }
}

/** Everything Boma watches, as a flat { "name|TYPE": [values] } map. */
export async function snapshot(hosts, res) {
  const snap = {};
  const domains = [...new Set(hosts.map(registrableDomain))];
  for (const h of hosts) {
    const cname = await query(res, h, 'CNAME');
    if (cname?.length) snap[`${h}|CNAME`] = cname;
    else {
      snap[`${h}|A`] = await query(res, h, 'A');
      snap[`${h}|AAAA`] = await query(res, h, 'AAAA');
      if (cname) snap[`${h}|CNAME`] = cname;
    }
  }
  for (const d of domains) {
    snap[`${d}|NS`] = await query(res, d, 'NS');
    snap[`${d}|MX`] = await query(res, d, 'MX');
    const txt = await query(res, d, 'TXT');
    snap[`${d}|SPF`] = txt && txt.filter((t) => /^v=spf1\b/i.test(t));
    const dm = await query(res, `_dmarc.${d}`, 'TXT');
    snap[`${d}|DMARC`] = dm && dm.filter((t) => /^v=DMARC1\b/i.test(t));
  }
  return snap;
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/**
 * Fold a snapshot into state. A difference has to show up on two checks in a
 * row before it counts, so a resolver hiccup or a propagating TTL isn't news.
 * Returns the changes confirmed this time.
 */
export function trackChanges(state, snap, now = Date.now()) {
  const d = (state.dns ??= { records: {}, pending: {}, changes: [] });
  const confirmed = [];
  for (const [k, v] of Object.entries(snap)) {
    if (v === null || v === undefined) continue; // lookup failed: no opinion
    const known = d.records[k];
    if (!known) {
      d.records[k] = { value: v, at: now };
      continue;
    }
    if (same(known.value, v)) {
      delete d.pending[k];
      continue;
    }
    const p = d.pending[k];
    if (p && same(p.value, v)) {
      const [name, type] = k.split('|');
      const change = { name, type, before: known.value, after: v, at: now };
      d.changes.unshift(change);
      confirmed.push(change);
      d.records[k] = { value: v, at: now };
      delete d.pending[k];
    } else {
      d.pending[k] = { value: v, firstSeen: now };
    }
  }
  d.changes = d.changes.filter((c) => now - c.at < 90 * DAY_MS).slice(0, 200);
  return confirmed;
}

const show = (v) => (v?.length ? v.join(', ') : '(nothing)');

export function changeFindings(state, now = Date.now()) {
  return (state.dns?.changes ?? [])
    .filter((c) => now - c.at < CHANGE_DAYS * DAY_MS)
    .map((c) => finding({
      key: `dns:change:${c.name}:${c.type}:${c.at}`,
      severity: SEVERITY[c.type] ?? 'info', category: 'dns', subject: c.name,
      title: `${c.type} record for ${c.name} changed`,
      detail:
        `Was: ${show(c.before)}\nNow: ${show(c.after)}\nSeen ${new Date(c.at).toISOString().slice(0, 16).replace('T', ' ')} UTC.` +
        (c.type === 'NS' ? '\n\nA nameserver change hands the whole domain (site and email) to whoever runs the new nameservers.' : '') +
        (c.type === 'MX' ? '\n\nMail for this domain now goes to a different server.' : ''),
      fix: `If you or the client made this change, nothing to do: this clears itself after ${CHANGE_DAYS} days. If nobody did, log in to the registrar and DNS host now, and change those passwords.`,
    }));
}

export function parseSpf(records) {
  if (!records?.length) return { state: 'missing' };
  if (records.length > 1) return { state: 'multiple', record: records.join(' | ') };
  const r = records[0];
  const all = r.match(/(^|\s)([+~?-]?)all(\s|$)/i);
  if (r.match(/\sredirect=/i)) return { state: 'ok', record: r, qualifier: 'redirect' };
  if (!all) return { state: 'no-all', record: r };
  const q = all[2] || '+';
  return { state: q === '+' ? 'pass-all' : q === '?' ? 'neutral' : 'ok', record: r, qualifier: q };
}

export function parseDmarc(records) {
  if (!records?.length) return { state: 'missing' };
  const r = records[0];
  const p = r.match(/(?:^|;)\s*p\s*=\s*(\w+)/i)?.[1]?.toLowerCase() ?? null;
  const pct = +(r.match(/(?:^|;)\s*pct\s*=\s*(\d+)/i)?.[1] ?? 100);
  const rua = /(?:^|;)\s*rua\s*=/i.test(r);
  return { state: p ?? 'invalid', policy: p, pct, rua, record: r };
}

export async function dkimSelectors(res, domain) {
  const found = [];
  for (const s of DKIM_SELECTORS) {
    const t = await query(res, `${s}._domainkey.${domain}`, 'TXT');
    const c = t?.length ? t : await query(res, `${s}._domainkey.${domain}`, 'CNAME');
    if (t?.some((x) => /p=/.test(x)) || c?.length) found.push(s);
  }
  return found;
}

/** SPF / DMARC / DKIM for each domain. Returns { findings, mail: { domain: summary } }. */
export async function mailAuth(domains, snap, res, { clients = {} } = {}) {
  const out = [];
  const mail = {};
  for (const d of domains) {
    const mx = snap[`${d}|MX`] ?? [];
    const spf = parseSpf(snap[`${d}|SPF`]);
    const dmarc = parseDmarc(snap[`${d}|DMARC`]);
    const dkim = mx.length ? await dkimSelectors(res, d) : [];
    mail[d] = { mx, spf, dmarc, dkim, ns: snap[`${d}|NS`] ?? [] };
    const client = clients[d] ?? null;
    const sendsMail = mx.length > 0;
    const spoof = `Anyone can send email that claims to be from @${d}${sendsMail ? ', and your staff and clients\' mail servers will accept it' : ''}.`;

    if (snap[`${d}|SPF`] !== null) {
      const map = {
        missing: ['amber', `${d} has no SPF record`, `${spoof} SPF lists the servers allowed to send for the domain.`,
          sendsMail ? 'Add a TXT record at the root: v=spf1 include:<your mail provider> ~all (your provider documents the include).' : 'The domain sends no mail, so publish: v=spf1 -all'],
        multiple: ['amber', `${d} has two SPF records`, `Receivers treat two SPF records as an error and ignore both: ${spf.record}`, 'Merge them into a single v=spf1 record.'],
        'pass-all': ['red', `${d}'s SPF allows every server on the internet`, `The record ends in +all, which authorises the whole internet to send as @${d}: ${spf.record}`, 'Change +all to ~all (or -all once you\'re sure every sender is listed).'],
        neutral: ['amber', `${d}'s SPF ends in ?all, which protects nothing`, `?all tells receivers to take no position on unlisted senders: ${spf.record}`, 'Change ?all to ~all.'],
        'no-all': ['amber', `${d}'s SPF has no "all" rule`, `Without a closing ~all or -all, unlisted senders aren't rejected: ${spf.record}`, 'Add ~all at the end.'],
      };
      const m = map[spf.state];
      if (m) out.push(finding({ key: `mail:spf:${d}`, severity: m[0], category: 'email', subject: d, client, title: m[1], detail: m[2], fix: m[3] }));
    }

    if (snap[`${d}|DMARC`] !== null) {
      if (dmarc.state === 'missing' || dmarc.state === 'invalid') {
        out.push(finding({
          key: `mail:dmarc:${d}`, severity: 'amber', category: 'email', subject: d, client,
          title: `${d} has no DMARC policy`,
          detail: `${spoof} DMARC tells receivers to reject mail that fails SPF/DKIM, and sends you reports of who is sending as you.`,
          fix: `Add a TXT record at _dmarc.${d}: v=DMARC1; p=none; rua=mailto:dmarc@${d}\nWatch the reports for 2–4 weeks, then move to p=quarantine and p=reject.`,
        }));
      } else if (dmarc.policy === 'none') {
        out.push(finding({
          key: `mail:dmarc:${d}`, severity: 'amber', category: 'email', subject: d, client,
          title: `${d}'s DMARC is monitor-only (p=none)`,
          detail: `p=none means spoofed mail is still delivered; it only produces reports.${dmarc.rua ? '' : ' There is no rua= address either, so nobody receives those reports.'} Record: ${dmarc.record}`,
          fix: 'Once legitimate senders pass (check the reports), change p=none to p=quarantine, then p=reject.',
        }));
      } else if (dmarc.pct < 100) {
        out.push(finding({
          key: `mail:dmarc:${d}`, severity: 'info', category: 'email', subject: d, client,
          title: `${d}'s DMARC applies to only ${dmarc.pct}% of mail`,
          detail: `Record: ${dmarc.record}`, fix: 'Raise pct to 100 (or remove it).',
        }));
      }
    }

    if (sendsMail && !dkim.length) {
      out.push(finding({
        key: `mail:dkim:${d}`, severity: 'info', category: 'email', subject: d, client,
        title: `No DKIM key found for ${d} at the usual selectors`,
        detail: `Checked ${plural(DKIM_SELECTORS.length, 'common selector')}. Your provider may use a custom one; if mail isn't DKIM-signed, DMARC can only rely on SPF, which breaks on forwarding.`,
        fix: 'Turn on DKIM signing in the mail provider (Google Workspace: Apps → Gmail → Authenticate email; cPanel: Email Deliverability).',
      }));
    }
  }
  return { findings: out, mail };
}
