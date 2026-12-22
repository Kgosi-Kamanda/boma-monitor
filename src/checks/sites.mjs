import net from 'node:net';
import tls from 'node:tls';
import { finding } from '../findings.mjs';
import { run, daysUntil, DAY_MS, plural, pool } from '../util.mjs';

const UA = 'Boma/1.0 (site monitor)';

// Node gives each address only 250ms before trying the next. On a network that
// hands out unreachable NAT64 IPv6 addresses, a server >250ms away then looks
// "down" while curl reaches it fine. Give each address a fair chance.
net.setDefaultAutoSelectFamilyAttemptTimeout(2500);

// Second-level suffixes where the registrable domain has three labels.
const MULTI_SUFFIX = new Set([
  'co.ke', 'or.ke', 'ac.ke', 'go.ke', 'ne.ke', 'sc.ke', 'me.ke', 'mobi.ke', 'info.ke',
  'co.uk', 'org.uk', 'ac.uk', 'co.za', 'org.za', 'co.tz', 'or.tz', 'co.ug', 'or.ug',
  'com.au', 'com.ng', 'com.gh', 'co.rw', 'com.so',
]);

export function registrableDomain(host) {
  const labels = host.toLowerCase().replace(/\.$/, '').split('.');
  if (labels.length <= 2) return labels.join('.');
  const last2 = labels.slice(-2).join('.');
  return MULTI_SUFFIX.has(last2) ? labels.slice(-3).join('.') : last2;
}

/** Pull an expiry date out of raw whois text. */
export function parseWhoisExpiry(text) {
  const re = /^\s*(?:Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expiry Date|Expires On|Expiration Time|paid-till|expire|Expires):\s*(.+)$/gim;
  let m;
  while ((m = re.exec(text))) {
    const d = new Date(m[1].trim().replace(/\s+UTC$/i, 'Z'));
    if (!isNaN(d)) return d;
  }
  return null;
}

let rdapBootstrap = null;
async function rdapBase(tld) {
  if (!rdapBootstrap) {
    try {
      const r = await fetch('https://data.iana.org/rdap/dns.json', { signal: AbortSignal.timeout(15_000) });
      rdapBootstrap = (await r.json()).services;
    } catch {
      rdapBootstrap = [];
    }
  }
  const svc = rdapBootstrap.find(([tlds]) => tlds.includes(tld));
  return svc ? svc[1][0].replace(/\/?$/, '/') : null;
}

export async function domainExpiry(domain) {
  const tld = domain.split('.').pop();
  const base = await rdapBase(tld);
  if (base) {
    try {
      const r = await fetch(`${base}domain/${domain}`, {
        headers: { accept: 'application/rdap+json', 'user-agent': UA },
        signal: AbortSignal.timeout(20_000),
      });
      if (r.ok) {
        const j = await r.json();
        const ev = (j.events ?? []).find((e) => e.eventAction === 'expiration');
        if (ev) return { expires: new Date(ev.eventDate), source: 'rdap' };
      }
    } catch {
      /* fall through to whois */
    }
  }
  const w = await run('whois', [domain], { timeout: 30_000 });
  const d = parseWhoisExpiry(w.stdout);
  return d ? { expires: d, source: 'whois' } : { expires: null, source: null };
}

export function tlsInfo(host, port = 443, timeout = 15_000) {
  return new Promise((resolve) => {
    const sock = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout }, () => {
      const cert = sock.getPeerCertificate();
      resolve({
        ok: true,
        authorized: sock.authorized,
        error: sock.authorizationError ? String(sock.authorizationError) : null,
        validTo: cert?.valid_to ? new Date(cert.valid_to) : null,
        issuer: cert?.issuer?.O ?? cert?.issuer?.CN ?? null,
      });
      sock.end();
    });
    sock.on('timeout', () => {
      sock.destroy();
      resolve({ ok: false, error: 'TLS handshake timed out' });
    });
    sock.on('error', (e) => resolve({ ok: false, error: e.code || e.message }));
  });
}

async function httpOnce(url, timeout) {
  const t0 = performance.now();
  try {
    const res = await fetch(url, { redirect: 'follow', headers: { 'user-agent': UA }, signal: AbortSignal.timeout(timeout) });
    const body = (await res.text()).slice(0, 512 * 1024);
    const headers = Object.fromEntries([...res.headers].map(([k, v]) => [k.toLowerCase(), v]));
    return { ok: true, status: res.status, ms: Math.round(performance.now() - t0), finalUrl: res.url, body, headers };
  } catch (e) {
    return { ok: false, error: e.cause?.code || e.name || e.message, ms: Math.round(performance.now() - t0) };
  }
}

/** Fetch once; if it fails, wait and try again so one blip doesn't page you. */
export async function httpCheck(url, { timeout = 20_000, retryDelay = 5_000 } = {}) {
  let r = await httpOnce(url, timeout);
  if (!r.ok || r.status >= 500) {
    await new Promise((res) => setTimeout(res, retryDelay));
    r = await httpOnce(url, timeout);
  }
  return r;
}

/** Name the platform serving a response, from its headers. */
export function fingerprintHost(h) {
  const server = (h.server ?? '').toLowerCase();
  const parts = [];
  if (h['x-vercel-id'] || server === 'vercel') parts.push('Vercel');
  else if (h['x-nf-request-id'] || server.includes('netlify')) parts.push('Netlify');
  else if (server.includes('github.com') || h['x-github-request-id']) parts.push('GitHub Pages');
  else if (h['x-turbo-charged-by']?.toLowerCase().includes('litespeed') || server.includes('litespeed')) parts.push('LiteSpeed');
  else if (server.includes('nginx')) parts.push('nginx');
  else if (server.includes('apache')) parts.push('Apache');
  else if (h['x-served-by']?.includes('cache-') || server.includes('varnish')) parts.push('Fastly');
  else if (server && server !== 'cloudflare') parts.push(h.server);
  if (h['cf-ray'] || server === 'cloudflare') parts.push('via Cloudflare');
  return parts.join(' ') || 'unknown';
}

// Bot-protection interstitials: a 200 that proves only the challenge page is up.
const CHALLENGE = /<title>\s*(One moment, please|Just a moment|Attention Required! \| Cloudflare|DDoS-Guard|Checking your browser|Verifying you are human)/i;

const WP_ERRORS = /Error establishing a database connection|There has been a critical error on this website|Fatal error:|Parse error:|Briefly unavailable for scheduled maintenance/i;

export async function checkSites(cfg, state, { now = Date.now(), retryDelay } = {}) {
  const results = await pool(cfg.sites, 4, async (site) => {
    const url = new URL(site.url);
    const http = await httpCheck(site.url, { retryDelay });
    const tlsR = url.protocol === 'https:' ? await tlsInfo(url.hostname, +(url.port || 443)) : null;
    let page = null;
    if (http.body) {
      http.wpError = WP_ERRORS.exec(http.body)?.[0] ?? null;
      http.challenge = CHALLENGE.exec(http.body)?.[1] ?? null;
      http.textFound = site.expectText ? http.body.includes(site.expectText) : null;
      page = http.body; // kept in memory for the daily probes, never written to state
      delete http.body;
    }
    if (http.headers) http.hosting = fingerprintHost(http.headers);
    return { site, host: url.hostname, http, tls: tlsR, page };
  });

  // Domains: one lookup per registrable domain, cached between runs because expiry rarely moves.
  const cache = (state.domains ??= {});
  const domains = [...new Set(results.map((r) => registrableDomain(r.host)))];
  for (const d of domains) {
    const c = cache[d];
    const fresh = c && now - c.checkedAt < cfg.thresholds.domainRecheckDays * DAY_MS;
    const near = c?.expires && daysUntil(new Date(c.expires), now) <= cfg.thresholds.domain.amber;
    if (fresh && !near) continue;
    const r = await domainExpiry(d);
    cache[d] = { expires: r.expires?.toISOString() ?? null, source: r.source, checkedAt: now };
  }
  for (const r of results) {
    const c = cache[registrableDomain(r.host)];
    r.domain = { name: registrableDomain(r.host), expires: c?.expires ? new Date(c.expires) : null, source: c?.source };
  }
  return results;
}

export function siteFindings(results, cfg, { now = Date.now() } = {}) {
  const out = [];
  const th = cfg.thresholds;
  const seenDomains = new Set();

  for (const { site, host, http, tls: t, domain } of results) {
    const name = site.name ?? host;
    const client = site.client ?? null;

    if (!http.ok || http.status >= 500) {
      out.push(finding({
        key: `site:down:${site.url}`, severity: 'red', category: 'site', subject: name, client,
        title: `${name} is down`,
        detail: `${site.url} ${http.ok ? `answered HTTP ${http.status}` : `didn't answer (${http.error})`} twice in a row.`,
        fix: `curl -sSI ${site.url}`,
      }));
    } else {
      const expect = site.expectStatus ?? 200;
      if (http.status !== expect) {
        out.push(finding({
          key: `site:status:${site.url}`, severity: 'amber', category: 'site', subject: name, client,
          title: `${name} answers HTTP ${http.status} (expected ${expect})`,
          detail: `${site.url}${http.finalUrl && http.finalUrl !== site.url ? ` → ${http.finalUrl}` : ''}`,
          fix: `curl -sSIL ${site.url}`,
        }));
      }
      if (site.expectHosting && http.hosting && !http.hosting.toLowerCase().includes(site.expectHosting.toLowerCase())) {
        out.push(finding({
          key: `site:hosting:${site.url}`, severity: 'red', category: 'site', subject: name, client,
          title: `${name} is served by ${http.hosting}, not ${site.expectHosting}`,
          detail: `The app is deployed on ${site.expectHosting}, but the domain answers from ${http.hosting}. The DNS record most likely points at the wrong host, so visitors never reach the app.`,
          fix: `dig +short ${host} CNAME; dig +short ${host} A\nPoint the record at ${site.expectHosting} (in the ${site.expectHosting} dashboard: Domains → add ${host} for the exact record to set).`,
        }));
      }
      if (http.wpError) {
        out.push(finding({
          key: `site:error-page:${site.url}`, severity: 'red', category: 'site', subject: name, client,
          title: `${name} is up but showing an error`,
          detail: `The page contains "${http.wpError}".`,
          fix: 'Check the PHP error log and database on the host.',
        }));
      }
      if (http.challenge) {
        out.push(finding({
          key: `site:challenge:${site.url}`, severity: 'info', category: 'site', subject: name, client,
          title: `${name} shows automated checks a bot challenge ("${http.challenge}")`,
          detail: 'The host\'s firewall answers with an interstitial instead of the site, so a 200 here only proves the firewall is up. Exposure probes are skipped for this site while it does this.',
          fix: 'Allow-list the checker in the host\'s firewall (Imunify360 / Cloudflare: allow user agent "Boma/1.0"), or set expectText to a phrase from the real homepage.',
        }));
      }
      if (http.textFound === false) {
        out.push(finding({
          key: `site:text:${site.url}`, severity: 'amber', category: 'site', subject: name, client,
          title: `${name} loads but "${site.expectText}" is missing`,
          detail: 'The page answered, but not with the content Boma expects. It may be a parked page, a hack, or a broken deploy.',
          fix: `open ${site.url}`,
        }));
      }
      if (http.ms > th.slowMs) {
        out.push(finding({
          key: `site:slow:${site.url}`, severity: 'info', category: 'site', subject: name, client,
          title: `${name} took ${(http.ms / 1000).toFixed(1)}s to load`,
          detail: `Slower than the ${th.slowMs / 1000}s limit set in the config.`,
          fix: 'Check caching and the host.',
        }));
      }
    }

    if (t) {
      if (!t.ok) {
        out.push(finding({
          key: `site:tls-fail:${host}`, severity: 'red', category: 'site', subject: name, client,
          title: `${host}: TLS connection failed`, detail: t.error, fix: `openssl s_client -connect ${host}:443 -servername ${host}`,
        }));
      } else {
        const days = t.validTo ? daysUntil(t.validTo, now) : null;
        if (!t.authorized && !(days !== null && days < 0)) {
          out.push(finding({
            key: `site:tls-invalid:${host}`, severity: 'red', category: 'site', subject: name, client,
            title: `${host} has an invalid certificate`,
            detail: `Browsers will warn visitors: ${t.error}.`,
            fix: 'Reissue the certificate for this exact hostname at the host / Cloudflare.',
          }));
        }
        if (days !== null && days <= th.tls.amber) {
          out.push(finding({
            key: `site:tls-expiry:${host}`, severity: days <= th.tls.red ? 'red' : 'amber', category: 'site', subject: name, client,
            title: days < 0 ? `${host} certificate expired ${-days} days ago` : `${host} certificate expires in ${plural(days, 'day')}`,
            detail: `Issued by ${t.issuer ?? 'unknown'}, valid to ${t.validTo.toISOString().slice(0, 10)}. Auto-renewal should have run by now.`,
            fix: 'Check auto-renewal at the host (cPanel AutoSSL, Certbot, Cloudflare, Vercel).',
          }));
        }
      }
    }

    if (!seenDomains.has(domain.name)) {
      seenDomains.add(domain.name);
      if (!domain.expires) {
        out.push(finding({
          key: `site:domain-unknown:${domain.name}`, severity: 'info', category: 'domain', subject: domain.name, client,
          title: `Couldn't read the expiry date of ${domain.name}`,
          detail: 'Neither RDAP nor whois gave an expiry date. Check it at the registrar.',
        }));
      } else {
        const days = daysUntil(domain.expires, now);
        if (days <= th.domain.amber) {
          out.push(finding({
            key: `site:domain-expiry:${domain.name}`, severity: days <= th.domain.red ? 'red' : 'amber', category: 'domain', subject: domain.name, client,
            title: days < 0 ? `${domain.name} expired ${-days} days ago` : `${domain.name} expires in ${plural(days, 'day')}`,
            detail: `Registry expiry date: ${domain.expires.toISOString().slice(0, 10)}. When a domain lapses, the site and its email go down together.`,
            fix: 'Renew at the registrar, and turn on auto-renew.',
          }));
        }
      }
    }
  }
  return out;
}
