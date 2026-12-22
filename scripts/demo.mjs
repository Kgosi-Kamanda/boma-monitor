/**
 * Writes docs/index.html: a sample report about companies that don't exist.
 *
 * The repositories are real ones, built in a temporary home folder and scanned
 * by the real checks. The websites are simulated, because the .example domains
 * can't be visited, but their findings come from the same code as a live scan.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const ROOT = path.resolve(import.meta.dirname ?? path.dirname(new URL(import.meta.url).pathname), '..');
const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'boma-demo-')));
process.env.HOME = home; // before importing anything that reads it

const { DEFAULTS, deepMerge } = await import('../src/config.mjs');
const { walk } = await import('../src/walk.mjs');
const { inspectAll, repoFindings } = await import('../src/checks/repos.mjs');
const { exposureFor } = await import('../src/checks/exposure.mjs');
const { siteFindings } = await import('../src/checks/sites.mjs');
const { headerFindings } = await import('../src/checks/probes.mjs');
const { mailAuth, changeFindings } = await import('../src/checks/dns.mjs');
const { reconcile } = await import('../src/state.mjs');
const { renderHtml } = await import('../src/report.mjs');

const now = Date.now();
const DAY = 86_400_000;
const code = path.join(home, 'code');

const git = (cwd, daysAgo, ...args) => {
  const date = new Date(now - daysAgo * DAY).toISOString();
  execFileSync('git', ['-c', 'user.name=Demo', '-c', 'user.email=demo@example.invalid', '-c', 'init.defaultBranch=main', '-c', 'commit.gpgsign=false', ...args],
    { cwd, stdio: 'ignore', env: { ...process.env, GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date } });
};
const write = (file, text) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};
function repo(name, files, daysAgo) {
  const dir = path.join(code, name);
  fs.mkdirSync(dir, { recursive: true });
  git(dir, daysAgo, 'init', '-q');
  for (const [f, text] of Object.entries(files)) write(path.join(dir, f), text);
  git(dir, daysAgo, 'add', '-A');
  git(dir, daysAgo, 'commit', '-q', '-m', 'First version');
  return dir;
}
function publish(dir, name, daysAgo) {
  const bare = path.join(home, 'Library', `${name}.git`); // "Library" is never scanned
  fs.mkdirSync(bare, { recursive: true });
  git(bare, daysAgo, 'init', '-q', '--bare');
  git(dir, daysAgo, 'remote', 'add', 'origin', bare);
  git(dir, daysAgo, 'push', '-q', '-u', 'origin', 'main');
  git(dir, daysAgo, 'remote', 'set-url', 'origin', `https://github.com/studio/${name}.git`);
}

try {
  // A healthy repo, one with work never pushed, and one with no backup and a committed .env.
  publish(repo('bakery-site', { 'index.html': '<h1>Harbour Bakery</h1>\n' }, 3), 'bakery-site', 3);
  const clinic = repo('clinic-portal', { 'app.js': 'export default 1;\n' }, 60);
  publish(clinic, 'clinic-portal', 60);
  write(path.join(clinic, 'booking.js'), 'export const slots = [];\n');
  git(clinic, 21, 'add', '-A');
  git(clinic, 21, 'commit', '-q', '-m', 'Add booking');
  repo('quotes-tool', { '.env': 'API_KEY=not-a-real-key\n', 'index.js': 'console.log(1);\n' }, 40);

  const cfg = deepMerge(DEFAULTS, { roots: [code], broadPaths: [], owners: ['studio'] });
  const { repos, sensitive } = walk(cfg);
  const infos = await inspectAll(repos, cfg);
  const findings = repoFindings(infos, cfg, { now, exposure: await exposureFor(infos, sensitive) });

  const site = (name, host, client, http, certDays, domainDays) => ({
    site: { name, url: `https://${host}/`, client }, host,
    http: { ok: true, status: 200, ms: 640, ...http },
    tls: { ok: true, authorized: true, issuer: "Let's Encrypt", validTo: new Date(now + certDays * DAY + 3_600_000) },
    domain: { name: host, expires: new Date(now + domainDays * DAY + 3_600_000) },
  });
  const sites = [
    site('Harbour Bakery', 'bakery.example', 'Harbour Bakery', { hosting: 'Cloudflare' }, 61, 212),
    site('Lakeside Clinic', 'clinic.example', 'Lakeside Clinic', { ms: 1180, hosting: 'LiteSpeed' }, 5, 144),
    site('Summit Safaris', 'safaris.example', 'Summit Safaris', { status: 503, ms: 2210, hosting: 'nginx' }, 48, 26),
    site('Studio', 'studio.example', 'Own work', { ms: 310, hosting: 'Vercel' }, 74, 301),
  ];
  findings.push(...siteFindings(sites, cfg, { now }));
  findings.push(...headerFindings({ ...sites[1].site }, { 'x-powered-by': 'PHP/7.4.33', 'x-content-type-options': 'nosniff' }, { client: 'Lakeside Clinic' }));

  const state = { findings: {}, snoozed: {}, history: [], dns: { changes: [
    { name: 'safaris.example', type: 'A', before: ['192.0.2.10'], after: ['198.51.100.24'], at: now - 2 * DAY },
  ] } };
  findings.push(...changeFindings(state, now));
  const ns = ['ns1.dns.example', 'ns2.dns.example'];
  const snap = {
    'bakery.example|MX': ['10 mail.bakery.example'], 'bakery.example|SPF': ['v=spf1 mx -all'], 'bakery.example|DMARC': ['v=DMARC1; p=reject; rua=mailto:dmarc@bakery.example'], 'bakery.example|NS': ns,
    'clinic.example|MX': ['10 mail.clinic.example'], 'clinic.example|SPF': ['v=spf1 mx ~all'], 'clinic.example|DMARC': [], 'clinic.example|NS': ns,
  };
  const dkim = { resolveTxt: async (n) => { if (n.startsWith('default._domainkey')) return [['v=DKIM1; k=rsa; p=MIIB']]; throw Object.assign(new Error('none'), { code: 'ENOTFOUND' }); },
    resolveCname: async () => { throw Object.assign(new Error('none'), { code: 'ENOTFOUND' }); } };
  const mail = await mailAuth(['bakery.example', 'clinic.example'], snap, dkim);
  findings.push(...mail.findings);

  // Thirty days of checks every 15 minutes, with a few outages.
  const uptime = [];
  const downFor = { 'safaris.example': [[0, 40 / 1440], [9, 9.12]], 'clinic.example': [[4.4, 4.45]] };
  for (let t = now - 30 * DAY; t <= now; t += 900_000) for (const s of sites) {
    const ago = (now - t) / DAY;
    uptime.push({ t, url: s.site.url, up: !(downFor[s.host] ?? []).some(([a, b]) => ago >= a && ago <= b), ms: s.http.ms });
  }

  // Yesterday's run knew everything except today's outage.
  reconcile(state, findings.filter((f) => !f.key.startsWith('site:down')), now - DAY);
  const { fresh, resolved } = reconcile(state, findings, now);
  const html = renderHtml({ findings, fresh, resolved, state, repos: infos, sites, uptime, mail: mail.mail, now, durationMs: 0 })
    .replace('<main>', '<main>\n  <p class="chip" style="display:inline-block;margin:0 0 20px">Sample report. Every company and domain here is invented.</p>')
    .replaceAll(home, '/Users/you'); // finding keys hold full paths
  const out = path.join(ROOT, 'docs', 'index.html');
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, html);
  console.log(`Wrote ${path.relative(process.cwd(), out)} with ${findings.length} findings`);
} finally {
  fs.rmSync(home, { recursive: true, force: true });
}
