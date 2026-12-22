import fs from 'node:fs';
import path from 'node:path';

const STALE_MS = 30 * 60_000;

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === 'EPERM';
  }
}

/**
 * One Boma run at a time: the daily scan and the 15-minute site check share
 * state.json, and two writers would lose each other's updates.
 * Returns a release function, or null if another live run holds the lock.
 */
export function tryLock(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'boma.lock');
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = fs.openSync(file, 'wx');
      fs.writeSync(fd, JSON.stringify({ pid: process.pid, at: Date.now() }));
      fs.closeSync(fd);
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        try {
          fs.unlinkSync(file);
        } catch {
          /* already gone */
        }
      };
      process.once('exit', release);
      return release;
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      let holder = null;
      try {
        holder = JSON.parse(fs.readFileSync(file, 'utf8'));
      } catch {
        /* unreadable: treat as stale */
      }
      const stale = !holder || !alive(holder.pid) || Date.now() - holder.at > STALE_MS;
      if (!stale) return null;
      try {
        fs.unlinkSync(file);
      } catch {
        /* raced with someone else; retry */
      }
    }
  }
  return null;
}

export async function waitLock(dir, { timeoutMs = 5 * 60_000, pollMs = 2000 } = {}) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const release = tryLock(dir);
    if (release) return release;
    if (Date.now() > end) return null;
    await new Promise((r) => setTimeout(r, pollMs));
  }
}
