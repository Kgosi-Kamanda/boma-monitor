import { run } from '../util.mjs';

const esc = (s) => String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, ' ');

/** Show a native macOS notification. Quietly does nothing on other systems. */
export async function notify({ title = 'Boma', subtitle = '', message, sound = 'Glass' }) {
  if (process.platform !== 'darwin') return { ok: false, skipped: true };
  const script = `display notification "${esc(message)}" with title "${esc(title)}"` +
    (subtitle ? ` subtitle "${esc(subtitle)}"` : '') + (sound ? ` sound name "${esc(sound)}"` : '');
  return run('osascript', ['-e', script], { timeout: 10_000 });
}
