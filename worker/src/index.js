/**
 * boma-watch: Boma's off-Mac lookout.
 *
 * Every 5 minutes (cron) it checks each site from Cloudflare's network, keeps
 * the results in D1, and pushes an alert to your phone (ntfy, and/or Telegram)
 * when a site has failed DOWN_AFTER checks in a row, and again when it's back.
 * Boma on the Mac pushes the site list here and pulls the results into its
 * uptime history, so the 24h / 7d / 30d figures no longer have holes where
 * the Mac was asleep.
 *
 * HTTP API (all but /health need "Authorization: Bearer <BOMA_TOKEN>"):
 *   GET  /health            { ok }
 *   GET  /status            last run, each site's state
 *   GET  /samples?since=ms  checks since a time, oldest first
 *   PUT  /sites             { sites: [{ url, name, expectStatus? }] }
 *   POST /run               run the checks now
 *   POST /test              send a test alert
 */

const UA = 'Boma-Watch/1.0 (site monitor)';
const TIMEOUT_MS = 20_000;
const RETRY_MS = 5_000;

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS sites (
     url TEXT PRIMARY KEY, name TEXT, expect_status INTEGER,
     up INTEGER, since INTEGER, fails INTEGER NOT NULL DEFAULT 0, alerted INTEGER NOT NULL DEFAULT 0,
     last_status INTEGER, last_error TEXT, last_ms INTEGER, checked_at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS samples (t INTEGER NOT NULL, url TEXT NOT NULL, up INTEGER NOT NULL, status INTEGER, ms INTEGER, PRIMARY KEY (t, url))`,
  `CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)`,
];

let schemaReady = false;
async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch(SCHEMA.map((s) => db.prepare(s)));
  schemaReady = true;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function once(url) {
  const t0 = Date.now();
  try {
    const res = await fetch(url, { redirect: 'follow', headers: { 'user-agent': UA }, signal: AbortSignal.timeout(TIMEOUT_MS) });
    // Read (and discard) the body so the timing covers the whole page.
    await res.arrayBuffer();
    return { ok: true, status: res.status, ms: Date.now() - t0 };
  } catch (e) {
    return { ok: false, status: null, ms: Date.now() - t0, error: e?.name === 'TimeoutError' ? 'timeout' : String(e?.message ?? e).slice(0, 120) };
  }
}

/** Same rule as Boma on the Mac: answering, and not a 5xx. One retry before calling it down. */
export async function checkUrl(url) {
  let r = await once(url);
  if (!r.ok || r.status >= 500) {
    await sleep(RETRY_MS);
    r = await once(url);
  }
  return { ...r, up: r.ok && r.status < 500 };
}

function minutes(ms) {
  const m = Math.max(1, Math.round(ms / 60_000));
  return m >= 120 ? `${Math.round(m / 60)} hours` : `${m} min`;
}

async function alert(env, { title, message, priority = 3, tags = [], click }) {
  const sent = [];
  if (env.NTFY_TOPIC) {
    const headers = { Title: title, Priority: String(priority), Tags: tags.join(',') };
    if (click) headers.Click = click;
    if (env.NTFY_TOKEN) headers.Authorization = `Bearer ${env.NTFY_TOKEN}`;
    const r = await fetch(`${(env.NTFY_SERVER || 'https://ntfy.sh').replace(/\/$/, '')}/${env.NTFY_TOPIC}`, { method: 'POST', headers, body: message }).catch((e) => ({ ok: false, status: String(e) }));
    sent.push(`ntfy ${r.ok ? 'ok' : r.status}`);
  }
  if (env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID) {
    const r = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT_ID, text: `${title}\n${message}`, disable_web_page_preview: true }),
    }).catch((e) => ({ ok: false, status: String(e) }));
    sent.push(`telegram ${r.ok ? 'ok' : r.status}`);
  }
  return sent;
}

export async function runChecks(env, now = Date.now()) {
  const db = env.DB;
  await ensureSchema(db);
  const { results: sites } = await db.prepare('SELECT * FROM sites').all();
  const downAfter = Math.max(1, Number(env.DOWN_AFTER ?? 2));
  const t = Math.floor(now / 1000) * 1000;

  const checks = await Promise.all(sites.map(async (s) => ({ s, r: await checkUrl(s.url) })));
  const stmts = [];
  const alerts = [];
  for (const { s, r } of checks) {
    const fails = r.up ? 0 : s.fails + 1;
    const changed = s.up === null || !!s.up !== r.up;
    const since = changed ? t : s.since ?? t;
    let alerted = s.alerted;
    const label = s.name || new URL(s.url).hostname;
    if (!r.up && fails === downAfter && !s.alerted) {
      alerted = 1;
      alerts.push({ title: `${label} is down`, message: `Failed ${downAfter} checks in a row from Cloudflare: ${String(r.error ?? `HTTP ${r.status}`).replace(/\.$/, '')}. ${s.url}`, priority: 5, tags: ['rotating_light'], click: s.url });
    } else if (r.up && s.alerted) {
      alerted = 0;
      alerts.push({ title: `${label} is back up`, message: `Answering again (HTTP ${r.status}) after ${minutes(t - (s.since ?? t))}.`, priority: 3, tags: ['white_check_mark'], click: s.url });
    }
    stmts.push(
      db.prepare('INSERT OR REPLACE INTO samples (t, url, up, status, ms) VALUES (?, ?, ?, ?, ?)').bind(t, s.url, r.up ? 1 : 0, r.status, r.ms),
      db.prepare('UPDATE sites SET up = ?, since = ?, fails = ?, alerted = ?, last_status = ?, last_error = ?, last_ms = ?, checked_at = ? WHERE url = ?')
        .bind(r.up ? 1 : 0, since, fails, alerted, r.status, r.error ?? null, r.ms, t, s.url),
    );
  }
  const keepDays = Number(env.KEEP_DAYS ?? 35);
  stmts.push(db.prepare('DELETE FROM samples WHERE t < ?').bind(t - keepDays * 86_400_000));
  stmts.push(db.prepare("INSERT OR REPLACE INTO meta (k, v) VALUES ('last_run', ?)").bind(String(t)));
  await db.batch(stmts);
  for (const a of alerts) await alert(env, a);
  return { t, checked: checks.length, down: checks.filter((c) => !c.r.up).map((c) => c.s.url), alerts: alerts.length };
}

/** Constant-time comparison, so the token can't be guessed byte by byte from timings. */
function sameToken(a, b) {
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  let diff = ea.length ^ eb.length;
  for (let i = 0; i < Math.max(ea.length, eb.length); i++) diff |= (ea[i] ?? 0) ^ (eb[i] ?? 0);
  return diff === 0;
}

const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runChecks(env, event.scheduledTime));
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/health') return json({ ok: true });
    const auth = request.headers.get('authorization') ?? '';
    if (!env.BOMA_TOKEN || !auth.startsWith('Bearer ') || !sameToken(auth.slice(7), env.BOMA_TOKEN)) return json({ error: 'unauthorized' }, 401);

    const db = env.DB;
    await ensureSchema(db);
    const route = `${request.method} ${url.pathname}`;

    if (route === 'GET /status') {
      const { results } = await db.prepare('SELECT url, name, up, since, fails, alerted, last_status, last_error, last_ms, checked_at FROM sites ORDER BY name').all();
      const last = await db.prepare("SELECT v FROM meta WHERE k = 'last_run'").first('v');
      return json({ lastRun: last ? Number(last) : null, sites: results, channels: { ntfy: !!env.NTFY_TOPIC, telegram: !!(env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID) } });
    }

    if (route === 'GET /samples') {
      const since = Number(url.searchParams.get('since') ?? 0) || 0;
      const { results } = await db.prepare('SELECT t, url, up, status, ms FROM samples WHERE t > ? ORDER BY t LIMIT 20000').bind(since).all();
      return json({ samples: results.map((r) => ({ ...r, up: !!r.up })) });
    }

    if (route === 'PUT /sites') {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ error: 'expected JSON' }, 400);
      }
      const list = (body?.sites ?? []).filter((s) => /^https?:\/\//.test(s?.url ?? '')).slice(0, 50);
      const stmts = list.map((s) =>
        db.prepare('INSERT INTO sites (url, name, expect_status) VALUES (?, ?, ?) ON CONFLICT(url) DO UPDATE SET name = excluded.name, expect_status = excluded.expect_status')
          .bind(s.url, String(s.name ?? '').slice(0, 120), s.expectStatus ?? null),
      );
      const keep = list.map((s) => s.url);
      stmts.push(keep.length
        ? db.prepare(`DELETE FROM sites WHERE url NOT IN (${keep.map(() => '?').join(',')})`).bind(...keep)
        : db.prepare('DELETE FROM sites'));
      await db.batch(stmts);
      return json({ ok: true, sites: keep.length });
    }

    if (route === 'POST /run') return json(await runChecks(env, Date.now()));

    if (route === 'POST /test') {
      const sent = await alert(env, { title: 'Boma watch test', message: 'Alerts from Cloudflare reach this device.', priority: 3, tags: ['wave'] });
      return json({ ok: sent.length > 0, sent });
    }

    return json({ error: 'not found' }, 404);
  },
};
