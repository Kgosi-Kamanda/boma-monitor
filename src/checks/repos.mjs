import fs from 'node:fs';
import path from 'node:path';
import { finding } from '../findings.mjs';
import {
  git, pool, tilde, isWithin, daysBetween, plural, normalizeRemote, remoteOwner, remoteName, shq,
} from '../util.mjs';

/** Parse `git status --porcelain=v2 --branch -z`. */
export function parseStatusV2(out) {
  const s = { head: null, upstream: null, ahead: 0, behind: 0, changed: 0, untracked: 0, conflicted: 0 };
  const tokens = out.split('\0');
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (!t) continue;
    if (t.startsWith('# branch.head ')) s.head = t.slice(14);
    else if (t.startsWith('# branch.upstream ')) s.upstream = t.slice(18);
    else if (t.startsWith('# branch.ab ')) {
      const m = t.match(/\+(\d+) -(\d+)/);
      if (m) {
        s.ahead = +m[1];
        s.behind = +m[2];
      }
    } else if (t.startsWith('1 ')) s.changed++;
    else if (t.startsWith('2 ')) {
      s.changed++;
      i++; // rename/copy entries carry the original path as the next token
    } else if (t.startsWith('u ')) {
      s.changed++;
      s.conflicted++;
    } else if (t.startsWith('? ')) s.untracked++;
  }
  return s;
}

function fetchHeadTime(gitDir) {
  try {
    return fs.statSync(path.join(gitDir, 'FETCH_HEAD')).mtimeMs;
  } catch {
    return null;
  }
}

/** Collect the state of one repository. Read-only unless cfg.fetch is on. */
export async function inspectRepo(dir, { cfg, nestedCount = 0 }) {
  const info = {
    path: dir, name: path.basename(dir), remoteUrl: null, remote: null, remotes: [], owner: null,
    thirdParty: false, broad: false, nestedCount, error: null, linkedTo: null, createdAt: null,
    head: null, upstream: null, ahead: 0, behind: 0, changed: 0, untracked: 0, conflicted: 0,
    branches: [], unpushedTotal: 0, oldestUnpushed: null, commitCount: null, stashes: 0,
    lastCommit: null, lastFetch: null, fetched: false,
  };

  const gd = await git(dir, ['rev-parse', '--absolute-git-dir', '--git-common-dir']);
  if (!gd.ok) {
    info.error = (gd.stderr || 'not a usable git repository').trim().split('\n')[0];
    // A worktree whose repository was moved or deleted: a .git file pointing nowhere.
    try {
      const ptr = fs.readFileSync(path.join(dir, '.git'), 'utf8').match(/^gitdir:\s*(.+)$/m)?.[1]?.trim();
      if (ptr && !fs.existsSync(path.resolve(dir, ptr))) info.orphanOf = path.resolve(dir, ptr);
    } catch {
      /* .git is a directory, or unreadable */
    }
    return info;
  }
  const [gitDir, commonRaw] = gd.stdout.trim().split('\n');
  const commonDir = path.resolve(dir, commonRaw);
  // A linked worktree shares branches with its main repo; judge those there, not here.
  if (commonDir !== gitDir && path.basename(commonDir) === '.git') info.linkedTo = path.dirname(commonDir);
  try {
    info.createdAt = fs.statSync(gitDir).birthtimeMs;
  } catch {
    /* ignore */
  }

  const rv = await git(dir, ['remote', '-v']);
  const remotes = new Map();
  for (const line of rv.stdout.split('\n')) {
    const m = line.match(/^(\S+)\s+(\S+)\s+\(fetch\)$/);
    if (m) remotes.set(m[1], m[2]);
  }
  info.remotes = [...remotes.keys()];
  info.remoteUrl = remotes.get('origin') ?? remotes.values().next().value ?? null;
  info.remote = normalizeRemote(info.remoteUrl);
  info.owner = remoteOwner(info.remote);
  info.thirdParty = !!(info.owner && cfg.owners.length && !cfg.owners.includes(info.owner));
  info.broad = !info.linkedTo && !info.thirdParty &&
    (cfg.broadPaths.includes(dir) || nestedCount >= cfg.broadNestedRepos);

  if (cfg.fetch && info.remotes.length && !info.thirdParty && !info.broad) {
    const f = await git(dir, ['fetch', '--all', '--prune', '--quiet'], { timeout: 60_000 });
    info.fetched = f.ok;
  }
  info.lastFetch = fetchHeadTime(gitDir);

  // Untracked files are counted everywhere except broad repos, where that would walk your whole disk.
  const st = await git(dir, ['status', '--porcelain=v2', '--branch', '-z', info.broad ? '-uno' : '-unormal'], { timeout: 90_000 });
  if (st.ok) Object.assign(info, parseStatusV2(st.stdout));
  else info.error = 'git status timed out or failed';

  const last = await git(dir, ['log', '-1', '--format=%ct']);
  if (last.ok && last.stdout.trim()) info.lastCommit = +last.stdout.trim() * 1000;

  const stash = await git(dir, ['stash', 'list']);
  info.stashes = stash.ok ? stash.stdout.split('\n').filter(Boolean).length : 0;

  if (info.remotes.length && !info.linkedTo) {
    const refs = await git(dir, ['for-each-ref', '--format=%(refname:short)', 'refs/heads']);
    for (const b of refs.stdout.split('\n').filter(Boolean)) {
      const lg = await git(dir, ['log', `refs/heads/${b}`, '--not', '--remotes', '--format=%ct', '--']);
      const times = lg.stdout.split('\n').filter(Boolean).map((t) => +t * 1000);
      if (times.length) {
        const oldest = Math.min(...times);
        info.branches.push({ name: b, unpushed: times.length, oldest });
        info.oldestUnpushed = info.oldestUnpushed ? Math.min(info.oldestUnpushed, oldest) : oldest;
      }
    }
    // Stacked branches share commits; count each commit once.
    if (info.branches.length) {
      const u = await git(dir, ['rev-list', '--count', '--branches', '--not', '--remotes']);
      info.unpushedTotal = u.ok ? +u.stdout.trim() : info.branches.reduce((n, b) => n + b.unpushed, 0);
    }
  } else if (!info.remotes.length) {
    const c = await git(dir, ['rev-list', '--count', '--all']);
    info.commitCount = c.ok ? +c.stdout.trim() : 0;
  }
  return info;
}

/** Count how many other repos live beneath each repo. */
export function nestedCounts(repos) {
  const m = new Map();
  for (const r of repos) m.set(r, repos.filter((o) => o !== r && isWithin(o, r)).length);
  return m;
}

export async function inspectAll(repos, cfg, concurrency = 6) {
  const nested = nestedCounts(repos);
  return pool(repos, concurrency, (r) => inspectRepo(r, { cfg, nestedCount: nested.get(r) }));
}

const ago = (t, now) => (t ? `${daysBetween(t, now)}d ago` : 'never');

/** Turn repo state into findings. `exposure` comes from checks/exposure.mjs. */
export function repoFindings(infos, cfg, { now = Date.now(), exposure = new Map() } = {}) {
  const out = [];
  const th = cfg.thresholds;
  const byPath = new Map(infos.map((r) => [r.path, r]));

  for (const r of infos) {
    const where = tilde(r.path);
    const ex = exposure.get(r.path) ?? { tracked: [], unignored: [], tokens: [] };
    if (r.thirdParty) continue; // someone else's code: listed in the inventory, not judged

    if (r.orphanOf) {
      out.push(finding({
        key: `repo:orphan:${r.path}`, severity: 'amber', category: 'backup', subject: where,
        title: `${where} is a leftover worktree whose repository is gone`,
        detail: `Its .git file points to ${tilde(r.orphanOf)}, which no longer exists. Nothing tracks the files here any more, so anything unique in this folder exists nowhere else.`,
        fix: `Move anything you need out of ${shq(r.path)}, then delete the folder.`,
      }));
      continue;
    }
    if (r.error) {
      out.push(finding({
        key: `repo:error:${r.path}`, severity: 'info', category: 'repo', subject: where,
        title: `Couldn't read ${where}`, detail: r.error,
      }));
      continue;
    }

    if (r.broad) {
      const remoteNote = r.remote
        ? `Its remote is ${r.remote}${remoteName(r.remote) !== r.name.toLowerCase() ? `, which has nothing to do with the folder name "${r.name}"` : ''}. `
        : '';
      const shown = ex.unignored.slice(0, 12).map((s) => `- ${tilde(s.path)} (${s.label})`);
      if (ex.unignored.length > 12) shown.push(`- …and ${ex.unignored.length - 12} more`);
      const exposed = ex.unignored.length
        ? `\n\nA \`git add -A\` anywhere inside it would stage:\n${shown.join('\n')}`
        : '';
      out.push(finding({
        key: `repo:broad:${r.path}`, severity: 'red', category: 'exposure', subject: where,
        title: `${where} is itself a git repository`,
        detail:
          `${remoteNote}It contains ${plural(r.nestedCount, 'other repo')} and every file beneath it, so any git command run in a folder without its own repo lands here.` +
          exposed,
        fix:
          `Check the commits first: git -C ${shq(r.path)} log --oneline -10\n` +
          `Then disarm it (reversible, deletes nothing): mv ${shq(path.join(r.path, '.git'))} ${shq(path.join(r.path, '.git-disabled-' + new Date(now).toISOString().slice(0, 10)))}`,
      }));
    }

    for (const s of ex.tracked) {
      out.push(finding({
        key: `repo:secret-tracked:${s.path}`, severity: 'red', category: 'exposure', subject: where,
        title: `${path.basename(s.path)} (${s.label}) is committed in ${where}`,
        detail: `${tilde(s.path)} is tracked by git (${s.why}). Anyone with access to ${r.remote ?? 'this repo'} can read it, including its history.`,
        fix:
          `git -C ${shq(r.path)} rm --cached ${shq(path.relative(r.path, s.path))} && echo ${shq('/' + path.relative(r.path, s.path))} >> ${shq(path.join(r.path, '.gitignore'))}\n` +
          `Then rotate every credential in it: removing the file doesn't remove it from history.`,
      }));
    }

    if (ex.tokens.length) {
      const lines = ex.tokens.map((t) => `- ${t.file}:${t.line} (${t.type})`).join('\n');
      const sev = ex.tokens.some((t) => t.severity === 'red') ? 'red' : 'amber';
      out.push(finding({
        key: `repo:tokens:${r.path}`, severity: sev, category: 'exposure', subject: where,
        title: `${plural(ex.tokens.length, 'credential')} hard-coded in tracked files of ${where}`,
        detail: `Values are not shown here.\n${lines}`,
        fix: 'Move each value into an environment variable or untracked .env, then rotate it at the provider.',
      }));
    }

    if (!r.broad) {
      for (const s of ex.unignored) {
        out.push(finding({
          key: `repo:secret-unignored:${s.path}`, severity: 'amber', category: 'exposure', subject: where,
          title: `${path.basename(s.path)} in ${where} is one \`git add -A\` from being committed`,
          detail: `${tilde(s.path)} is not in .gitignore (${s.why}).`,
          fix: `echo ${shq('/' + path.relative(r.path, s.path) + (s.isDir ? '/' : ''))} >> ${shq(path.join(r.path, '.gitignore'))}`,
        }));
      }
    }

    if (r.broad) continue;

    const parent = r.linkedTo ? byPath.get(r.linkedTo) : null;
    if (parent?.broad) {
      out.push(finding({
        key: `repo:worktree-of-broad:${r.path}`, severity: 'red', category: 'exposure', subject: where,
        title: `${where} is a worktree of ${tilde(parent.path)}, not its own repo`,
        detail:
          `The folder had no repository of its own, so a tool (some coding tools keep worktrees in a hidden folder) made a worktree of the ${tilde(parent.path)} repo instead. ` +
          `It is on branch ${r.head}, which tracks ${parent.remote ?? 'no remote'}, so anything committed or pushed here goes into that repo. ` +
          `It has ${r.changed} modified and ${r.untracked} untracked files.`,
        fix:
          `Copy anything you need out of it first, then:\ngit -C ${shq(parent.path)} worktree remove ${shq(r.path)}\n` +
          `and run git init in the project folder so it gets its own repo.`,
      }));
      continue;
    }

    if (!r.remotes.length && r.commitCount > 0) {
      out.push(finding({
        key: `repo:no-remote:${r.path}`, severity: 'amber', category: 'backup', subject: where,
        title: `${where} isn't backed up anywhere`,
        detail: `${plural(r.commitCount, 'commit')} and no remote. If this disk dies, so does the work. Last commit ${ago(r.lastCommit, now)}.`,
        fix: `gh repo create ${cfg.owners[0] ? cfg.owners[0] + '/' : ''}${r.name} --private --source ${shq(r.path)} --push`,
      }));
    }

    if (r.unpushedTotal > 0) {
      const ageDays = daysBetween(r.oldestUnpushed, now);
      const list = r.branches.map((b) => `- ${b.name}: ${plural(b.unpushed, 'commit')}, oldest ${daysBetween(b.oldest, now)}d ago`).join('\n');
      out.push(finding({
        key: `repo:unpushed:${r.path}`, severity: ageDays >= th.unpushedDays ? 'amber' : 'info', category: 'backup', subject: where,
        title: `${plural(r.unpushedTotal, 'commit')} in ${where} ${r.unpushedTotal === 1 ? 'exists' : 'exist'} only on this Mac${r.branches.length > 1 ? ` (${r.branches.length} branches)` : ''}`,
        detail: `Not on any remote branch:\n${list}`,
        fix: r.branches.map((b) => `git -C ${shq(r.path)} push -u origin ${b.name}`).join('\n'),
      }));
    }

    if (r.ahead > 0 && r.behind > 0) {
      out.push(finding({
        key: `repo:diverged:${r.path}`, severity: 'amber', category: 'drift', subject: where,
        title: `${r.head} in ${where} has split from ${r.upstream}`,
        detail: `${r.ahead} ahead, ${r.behind} behind (as of last fetch, ${ago(r.lastFetch, now)}). The longer this runs, the worse the merge.`,
        fix: `git -C ${shq(r.path)} fetch && git -C ${shq(r.path)} log --oneline --left-right HEAD...@{u} | head -20\nThen rebase or merge deliberately.`,
      }));
    }

    const dirty = r.changed + r.untracked;
    // A repo with no commits yet is judged by how long ago it was created.
    const sinceCommit = daysBetween(r.lastCommit ?? r.createdAt ?? 0, now);
    if (dirty > 0 && sinceCommit >= th.staleDays) {
      out.push(finding({
        key: `repo:stale-dirty:${r.path}`, severity: 'amber', category: 'drift', subject: where,
        title: `${plural(dirty, 'uncommitted change')} in ${where}, ${r.lastCommit ? `last commit ${sinceCommit} days ago` : `no commits in ${sinceCommit} days`}`,
        detail: `${r.changed} modified, ${r.untracked} untracked on ${r.head}. Either it matters (commit it) or it doesn't (discard it).`,
        fix: `git -C ${shq(r.path)} status`,
      }));
    }

    if (r.conflicted > 0) {
      out.push(finding({
        key: `repo:conflict:${r.path}`, severity: 'amber', category: 'drift', subject: where,
        title: `Unresolved merge conflict in ${where}`,
        detail: `${plural(r.conflicted, 'file')} still conflicted.`,
        fix: `git -C ${shq(r.path)} status`,
      }));
    }

    if (r.stashes > 0) {
      out.push(finding({
        key: `repo:stash:${r.path}`, severity: 'info', category: 'drift', subject: where,
        title: `${plural(r.stashes, 'stash', 'stashes')} parked in ${where}`,
        detail: 'Stashes are easy to forget and are never pushed.',
        fix: `git -C ${shq(r.path)} stash list`,
      }));
    }
  }

  // Several clones of the same remote: the classic "which copy did I edit?" trap.
  const groups = new Map();
  for (const r of infos) {
    if (!r.remote || r.thirdParty || r.broad || r.error || r.linkedTo) continue;
    if (!groups.has(r.remote)) groups.set(r.remote, []);
    groups.get(r.remote).push(r);
  }
  for (const [remote, copies] of groups) {
    if (copies.length < 2) continue;
    const newest = copies.reduce((a, b) => ((b.lastCommit ?? 0) > (a.lastCommit ?? 0) ? b : a));
    const risky = copies.some((c) => c.changed + c.untracked > 0 || c.unpushedTotal > 0);
    const lines = copies
      .map((c) => `- ${tilde(c.path)}: ${c.head}, last commit ${ago(c.lastCommit, now)}, ${c.changed + c.untracked} uncommitted, ${c.unpushedTotal} unpushed, fetched ${ago(c.lastFetch, now)}${c === newest ? ' (newest)' : ''}`)
      .join('\n');
    out.push(finding({
      key: `repo:duplicate:${remote}`, severity: risky ? 'amber' : 'info', category: 'drift', subject: remote,
      title: `${copies.length} local copies of ${remote}`,
      detail: `${lines}\n\n${risky ? 'At least one copy holds work the others don\'t have.' : 'None holds unique work.'}`,
      fix: `Keep ${tilde(newest.path)}. Before archiving another copy, make sure it shows 0 uncommitted and 0 unpushed.`,
    }));
  }
  return out;
}
