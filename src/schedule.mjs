import fs from 'node:fs';
import path from 'node:path';
import { HOME, run, escapeHtml as x } from './util.mjs';
import { ROOT } from './config.mjs';

export const LABEL = 'dev.boma';
export const SITES_LABEL = 'dev.boma.sites';
const plistPath = (label) => path.join(HOME, 'Library', 'LaunchAgents', `${label}.plist`);
export const PLIST = plistPath(LABEL);

/**
 * process.execPath is the resolved binary (e.g. Homebrew's versioned Cellar path),
 * which vanishes on the next `brew upgrade`. Prefer a stable link on PATH that
 * points at the same binary.
 */
export function stableNode() {
  const real = fs.realpathSync(process.execPath);
  for (const dir of (process.env.PATH ?? '').split(':')) {
    const cand = path.join(dir, 'node');
    try {
      if (!dir.includes('/Cellar/') && fs.realpathSync(cand) === real) return cand;
    } catch {
      /* not here */
    }
  }
  return process.execPath;
}

export function plist({ label = LABEL, args = ['scan', '--quiet'], hour = 7, minute = 30, intervalSec = null, logDir }) {
  const node = stableNode();
  const bin = path.join(ROOT, 'bin', 'boma.mjs');
  const pathEnv = [path.dirname(node), '/opt/homebrew/bin', '/usr/local/bin', '/usr/bin', '/bin', '/usr/sbin', '/sbin'];
  const when = intervalSec
    ? `<key>StartInterval</key><integer>${intervalSec}</integer>`
    : `<key>StartCalendarInterval</key>
  <dict><key>Hour</key><integer>${hour}</integer><key>Minute</key><integer>${minute}</integer></dict>`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${x(node)}</string>
    <string>${x(bin)}</string>
${args.map((a) => `    <string>${x(a)}</string>`).join('\n')}
  </array>
  <key>WorkingDirectory</key><string>${x(ROOT)}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>${x([...new Set(pathEnv)].join(':'))}</string>
    <key>HOME</key><string>${x(HOME)}</string>
  </dict>
  ${when}
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>10</integer>
  <key>StandardOutPath</key><string>${x(path.join(logDir, `${label === LABEL ? 'boma' : 'sites'}.log`))}</string>
  <key>StandardErrorPath</key><string>${x(path.join(logDir, `${label === LABEL ? 'boma' : 'sites'}.log`))}</string>
</dict>
</plist>
`;
}

const domain = () => `gui/${process.getuid()}`;

async function load(label, content) {
  const file = plistPath(label);
  await run('launchctl', ['bootout', `${domain()}/${label}`]); // ignore "not loaded"
  fs.writeFileSync(file, content);
  const r = await run('launchctl', ['bootstrap', domain(), file]);
  return { ok: r.ok, plist: file, error: r.ok ? null : r.stderr.trim() };
}

/** Two jobs: the full scan once a day, and the light site + DNS check every N minutes. */
export async function install(cfg, { hour, minute } = {}) {
  const logDir = path.join(cfg.stateDir, 'logs');
  fs.mkdirSync(logDir, { recursive: true });
  fs.mkdirSync(path.dirname(PLIST), { recursive: true });
  const daily = await load(LABEL, plist({ label: LABEL, args: ['scan', '--quiet'], hour, minute, logDir }));
  const every = Math.max(5, cfg.sitesEveryMinutes ?? 15);
  const sites = cfg.sites.length
    ? await load(SITES_LABEL, plist({ label: SITES_LABEL, args: ['scan', '--sites-only', '--quiet'], intervalSec: every * 60, logDir }))
    : { ok: true, skipped: true };
  return { ok: daily.ok && sites.ok, daily, sites, every, error: daily.error || sites.error };
}

export async function remove() {
  let removed = false;
  for (const label of [LABEL, SITES_LABEL]) {
    await run('launchctl', ['bootout', `${domain()}/${label}`]);
    if (fs.existsSync(plistPath(label))) {
      fs.unlinkSync(plistPath(label));
      removed = true;
    }
  }
  return { removed };
}

export async function status() {
  const out = {};
  for (const label of [LABEL, SITES_LABEL]) {
    const r = await run('launchctl', ['print', `${domain()}/${label}`]);
    out[label] = { installed: fs.existsSync(plistPath(label)), loaded: r.ok, plist: plistPath(label) };
  }
  return { installed: out[LABEL].installed, loaded: out[LABEL].loaded, plist: PLIST, jobs: out };
}
