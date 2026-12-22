import { finding } from '../findings.mjs';
import { run, tilde, plural, normalizeRemote } from '../util.mjs';

/** List every repo each owner has on GitHub, via the gh CLI you're already signed in to. */
export async function listGithub(owners) {
  const repos = new Map();
  const failed = [];
  for (const owner of owners) {
    const res = await run('gh', ['repo', 'list', owner, '--limit', '400', '--json', 'nameWithOwner,isArchived,pushedAt,visibility,url'], { timeout: 60_000 });
    if (!res.ok) {
      failed.push(owner);
      continue;
    }
    for (const r of JSON.parse(res.stdout)) {
      repos.set(normalizeRemote(`github.com/${r.nameWithOwner}`), {
        name: r.nameWithOwner, archived: r.isArchived, pushedAt: Date.parse(r.pushedAt),
        visibility: r.visibility, url: r.url,
      });
    }
  }
  return { repos, failed };
}

export function githubFindings(infos, gh, cfg) {
  const out = [];
  if (!gh) return out;
  const local = new Map();
  for (const r of infos) if (r.remote && !r.broad) {
    if (!local.has(r.remote)) local.set(r.remote, []);
    local.get(r.remote).push(r);
  }

  // Local clones whose GitHub repo has gone (deleted, renamed, or moved to another owner).
  for (const r of infos) {
    if (!r.remote?.startsWith('github.com/') || r.thirdParty || r.broad) continue;
    if (gh.failed.includes(r.owner) || !cfg.owners.includes(r.owner)) continue;
    if (!gh.repos.has(r.remote)) {
      out.push(finding({
        key: `github:missing:${r.path}`, severity: 'amber', category: 'backup', subject: tilde(r.path),
        title: `${tilde(r.path)} pushes to a GitHub repo that no longer exists`,
        detail: `Remote ${r.remote} isn't in your GitHub account. It was deleted or renamed, so this clone may be the only copy.`,
        fix: `gh repo view ${r.remote.replace('github.com/', '')}   # renamed? then: git -C ${tilde(r.path)} remote set-url origin <new url>`,
      }));
    }
  }

  // GitHub got pushes (from another machine, a cloud session, a teammate) after this clone last fetched.
  const behind = [];
  for (const [remote, gr] of gh.repos) {
    for (const c of local.get(remote) ?? []) {
      if (c.lastFetch && gr.pushedAt > c.lastFetch + 60_000) behind.push({ c, gr });
    }
  }
  if (behind.length) {
    out.push(finding({
      key: 'github:newer-on-remote', severity: 'info', category: 'drift', subject: 'GitHub',
      title: `${plural(behind.length, 'clone')} ${behind.length === 1 ? "hasn't" : "haven't"} seen GitHub's latest pushes`,
      detail: behind
        .sort((a, b) => b.gr.pushedAt - a.gr.pushedAt)
        .map(({ c, gr }) => `- ${tilde(c.path)}: GitHub pushed ${new Date(gr.pushedAt).toISOString().slice(0, 10)}, last fetched ${new Date(c.lastFetch).toISOString().slice(0, 10)}`)
        .join('\n'),
      fix: 'Run `boma scan --fetch` or `git fetch` in each before starting work there.',
    }));
  }

  const onlyRemote = [...gh.repos].filter(([remote, gr]) => !local.has(remote) && !gr.archived);
  if (onlyRemote.length) {
    out.push(finding({
      key: 'github:not-cloned', severity: 'info', category: 'inventory', subject: 'GitHub',
      title: `${plural(onlyRemote.length, 'GitHub repo')} with no clone on this Mac`,
      detail: onlyRemote.map(([, gr]) => `- ${gr.name} (${gr.visibility.toLowerCase()}, last push ${new Date(gr.pushedAt).toISOString().slice(0, 10)})`).join('\n'),
      fix: 'Nothing to do unless you expected one of these here.',
    }));
  }

  const publicOnes = [...gh.repos.values()].filter((g) => g.visibility === 'PUBLIC' && !g.archived);
  if (publicOnes.length) {
    out.push(finding({
      key: 'github:public', severity: 'info', category: 'exposure', subject: 'GitHub',
      title: `${plural(publicOnes.length, 'repo')} on GitHub ${publicOnes.length === 1 ? 'is' : 'are'} public`,
      detail: publicOnes.map((g) => `- ${g.name}`).join('\n') + '\n\nClient sites and internal tools are usually meant to be private.',
      fix: 'gh repo edit <owner/name> --visibility private --accept-visibility-change-consequences',
    }));
  }
  return out;
}
