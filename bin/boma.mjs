#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig, loadEnv, ROOT } from '../src/config.mjs';
import { scan } from '../src/scan.mjs';
import { loadState, saveState } from '../src/state.mjs';
import { notify } from '../src/alerts/macos.mjs';
import { checkClickup } from '../src/alerts/clickup.mjs';
import * as schedule from '../src/schedule.mjs';
import { watchConfigured, watchStatus, watchTest, watchPush, watchRun } from '../src/watch.mjs';
import { buildClientReports } from '../src/client-report.mjs';
import { run, DAY_MS } from '../src/util.mjs';

const HELP = `boma: a watchman for everything you've built and shipped

Usage
  boma scan [options]        scan repos, secrets and sites; alert on anything new
      --fetch                git fetch each repo first (slower, more accurate ahead/behind)
      --sites-only           only the sites + DNS check (what runs every 15 minutes)
      --no-sites             skip the site checks
      --no-repos             skip the repo and secret checks
      --no-alerts            don't notify or touch ClickUp
      --digest               send the summary notification even if nothing is new
      --open                 open the report when done
      --quiet                print nothing (for the scheduled run)
      --json                 print findings as JSON
  boma open                  open the latest report
  boma snooze <key> [days]   hide a finding from alerts for N days (default 30)
  boma unsnooze <key>
  boma schedule install [HH:MM]   full scan daily at 07:30 (or HH:MM), sites every 15 min
  boma schedule remove
  boma schedule status
  boma watch status|push|run|test   the off-Mac watcher (Cloudflare Worker in ./worker)
  boma watch connect <url>   point Boma at a deployed watcher (worker/deploy.sh does this)
  boma report [YYYY-MM]      monthly client reports (default: last month)
      --client <name>        only this client
      --no-pdf               HTML only
      --open                 open the reports folder when done
  boma doctor                check git, gh, ClickUp and notifications are set up

Config: ${path.join(ROOT, 'boma.config.json')}   Secrets: ${path.join(ROOT, '.env')}`;

/**
 * Open a file in the default *web browser*. Plain `open file.html` uses whatever
 * app owns .html files, which may be unset or an editor; the https handler is
 * always the browser.
 */
async function openInBrowser(file) {
  const prefs = path.join(process.env.HOME, 'Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist');
  const j = await run('plutil', ['-convert', 'json', '-o', '-', prefs]);
  let browser = null;
  try {
    browser = JSON.parse(j.stdout).LSHandlers?.find((h) => h.LSHandlerURLScheme === 'https')?.LSHandlerRoleAll ?? null;
  } catch {
    /* fall back to plain open */
  }
  const r = browser && browser !== '-' ? await run('open', ['-b', browser, file]) : { ok: false };
  if (!r.ok) await run('open', [file]);
  console.log(`Opened ${file}${browser && r.ok ? ` in ${browser}` : ''}`);
}

async function main(argv) {
  loadEnv();
  const cfg = loadConfig();
  const [cmd = 'help', ...rest] = argv;
  const flag = (f) => rest.includes(f);

  switch (cmd) {
    case 'scan': {
      if (flag('--fetch')) cfg.fetch = true;
      const res = await scan(cfg, {
        quiet: flag('--quiet') || flag('--json'),
        repos: !flag('--no-repos'),
        sitesOnly: flag('--sites-only'),
        sites: !flag('--no-sites'),
        noAlerts: flag('--no-alerts'),
        digest: flag('--digest'),
      }).catch(async (e) => {
        // A watchman that dies silently is worse than none: say so.
        if (flag('--quiet')) await notify({ subtitle: 'Scan failed', message: e.message });
        throw e;
      });
      if (res.skipped) {
        if (!flag('--quiet')) console.log(res.text);
        return 0;
      }
      if (flag('--json')) console.log(JSON.stringify({ findings: res.findings, reportPath: res.reportPath }, null, 2));
      else if (!flag('--quiet')) {
        console.log(res.text);
        const cu = res.alerts.clickup;
        if (cu && !cu.disabled) console.log(`ClickUp: ${cu.created} created, ${cu.commented} comments${cu.skipped ? `, ${cu.skipped} held back (per-run cap)` : ''}${cu.errors.length ? `\n  ! ${cu.errors.join('\n  ! ')}` : ''}`);
      } else {
        console.log(`${new Date().toISOString()} ${res.text.split('\n')[0]}`);
        const cu = res.alerts.clickup;
        if (cu?.created) console.log(`  ClickUp: ${cu.created} task(s) created`);
        for (const e of cu?.errors ?? []) console.log(`  ClickUp: ${e}`);
      }
      if (flag('--open')) await openInBrowser(res.reportPath);
      return res.findings.some((f) => f.severity === 'red') ? 2 : 0;
    }
    case 'open': {
      const p = path.join(cfg.stateDir, 'latest.html');
      if (!fs.existsSync(p)) {
        console.error('No report yet. Run `boma scan` first.');
        return 1;
      }
      await openInBrowser(p);
      return 0;
    }
    case 'snooze':
    case 'unsnooze': {
      const key = rest[0];
      if (!key) {
        console.error(`Usage: boma ${cmd} <key>${cmd === 'snooze' ? ' [days]' : ''}   (keys are shown on each card in the report)`);
        return 1;
      }
      const state = loadState(cfg.stateDir);
      if (cmd === 'snooze') {
        const days = Number(rest[1] ?? 30);
        state.snoozed[key] = Date.now() + days * DAY_MS;
        console.log(`Snoozed ${key} for ${days} days.`);
      } else {
        delete state.snoozed[key];
        console.log(`Unsnoozed ${key}.`);
      }
      saveState(cfg.stateDir, state);
      return 0;
    }
    case 'schedule': {
      const sub = rest[0] ?? 'status';
      if (sub === 'install') {
        const [hour, minute] = (rest[1] ?? '07:30').split(':').map(Number);
        const r = await schedule.install(cfg, { hour, minute });
        console.log(r.ok
          ? `Full scan daily at ${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}; sites + DNS every ${r.every} min.\n  ${r.daily.plist}\n  ${r.sites.plist ?? '(no sites configured)'}`
          : `launchctl refused: ${r.error}`);
        return r.ok ? 0 : 1;
      }
      if (sub === 'remove') {
        const r = await schedule.remove();
        console.log(r.removed ? 'Schedule removed.' : 'No schedule was installed.');
        return 0;
      }
      const s = await schedule.status();
      for (const [label, j] of Object.entries(s.jobs)) console.log(`${label}: installed ${j.installed}, loaded ${j.loaded}`);
      return 0;
    }
    case 'watch': {
      const sub = rest[0] ?? 'status';
      if (sub === 'connect') {
        const url = rest[1];
        if (!/^https:\/\//.test(url ?? '')) {
          console.error('Usage: boma watch connect https://boma-watch.<you>.workers.dev');
          return 1;
        }
        const raw = JSON.parse(fs.readFileSync(cfg.configFile, 'utf8'));
        raw.watch = { ...(raw.watch ?? {}), url };
        fs.writeFileSync(cfg.configFile, JSON.stringify(raw, null, 2) + '\n');
        console.log(`Boma now syncs with ${url}`);
        return 0;
      }
      if (!watchConfigured(cfg)) {
        console.error('boma-watch is not set up. Deploy it with worker/deploy.sh (it needs BOMA_WATCH_TOKEN in .env and watch.url in boma.config.json).');
        return 1;
      }
      if (sub === 'push') {
        const r = await watchPush(cfg);
        console.log(`Sent ${r.sites} site(s) to ${cfg.watch.url}`);
        return 0;
      }
      if (sub === 'test') {
        const r = await watchTest(cfg);
        console.log(r.ok ? `Test alert sent (${r.sent.join(', ')}). Check your phone.` : 'No alert channel is set on the Worker (NTFY_TOPIC or Telegram).');
        return r.ok ? 0 : 1;
      }
      if (sub === 'run') {
        const r = await watchRun(cfg);
        console.log(`Checked ${r.checked} site(s); ${r.down.length ? `down: ${r.down.join(', ')}` : 'all up'}.`);
        return 0;
      }
      const st = await watchStatus(cfg);
      const ago = st.lastRun ? `${Math.round((Date.now() - st.lastRun) / 60_000)} min ago` : 'never';
      console.log(`${cfg.watch.url}\nlast run ${ago} · alerts: ${[st.channels.ntfy && 'ntfy', st.channels.telegram && 'Telegram'].filter(Boolean).join(', ') || 'none set'}`);
      for (const x of st.sites) console.log(`  ${x.up === null ? '·' : x.up ? '✓' : '✗'} ${x.name}  ${x.last_status ?? x.last_error ?? ''}${x.last_ms != null ? `  ${(x.last_ms / 1000).toFixed(2)}s` : ''}`);
      return 0;
    }
    case 'report': {
      const opt = (f) => (rest.includes(f) ? rest[rest.indexOf(f) + 1] : undefined);
      const month = rest.find((a) => /^\d{4}-\d{2}$/.test(a));
      const r = await buildClientReports(cfg, { month, client: opt('--client'), pdf: !flag('--no-pdf') });
      if (!r.reports.length) {
        console.log(`No clients to report on for ${r.month}. Sites with "report": false are left out.`);
        return 0;
      }
      console.log(`Client reports for ${r.label}:`);
      for (const x of r.reports) console.log(`  ${x.client}: ${x.pdf ?? x.html}`);
      if (r.pdfError) console.log(`  (PDF skipped: ${r.pdfError})`);
      if (flag('--open')) await run('open', [r.dir]);
      return 0;
    }
    case 'doctor': {
      const checks = [
        ['git', (await run('git', ['--version'])).ok],
        ['gh signed in', (await run('gh', ['auth', 'status'])).ok],
        ['whois', (await run('which', ['whois'])).ok],
      ];
      for (const [name, ok] of checks) console.log(`${ok ? '✓' : '✗'} ${name}`);
      const cu = await checkClickup(cfg);
      console.log(`${cu.ok ? '✓' : '✗'} ClickUp: ${cu.note}`);
      if (watchConfigured(cfg)) {
        try {
          const st = await watchStatus(cfg);
          const fresh = st.lastRun && Date.now() - st.lastRun < 30 * 60_000;
          console.log(`${fresh ? '✓' : '✗'} boma-watch ${fresh ? 'checking every 5 min' : 'has stopped checking'}${st.channels.ntfy || st.channels.telegram ? '' : ' (no alert channel)'}`);
        } catch (e) {
          console.log(`✗ boma-watch unreachable: ${e.message}`);
        }
      } else console.log('· boma-watch not deployed (worker/deploy.sh)');
      const s = await schedule.status();
      console.log(`${s.loaded ? '✓' : '·'} schedule ${s.loaded ? 'installed' : 'not installed (boma schedule install)'}`);
      console.log(`· config ${cfg.configFile}\n· state  ${cfg.stateDir}`);
      if (flag('--notify')) await notify({ subtitle: 'Test', message: 'Notifications work.' });
      return checks.every(([, ok]) => ok) && cu.ok ? 0 : 1;
    }
    default:
      console.log(HELP);
      return cmd === 'help' || cmd === '--help' || cmd === '-h' ? 0 : 1;
  }
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (e) => {
    console.error(`boma: ${e.stack || e.message}`);
    process.exit(1);
  },
);
