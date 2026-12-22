import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import { walk } from '../src/walk.mjs';
import { inspectAll, repoFindings } from '../src/checks/repos.mjs';
import { exposureFor } from '../src/checks/exposure.mjs';
import { tmpdir, sh, write, commitAll, testConfig, FAKE } from './helpers.mjs';

/**
 * Builds a small, realistic mess:
 *   root/                      ← itself a repo holding 3 others (broad)
 *     leaky/                   ← no remote; .env committed; token in code; wp-config.php not ignored
 *     copy-a/, copy-b/         ← two clones of one remote; copy-b has an unpushed commit
 *   remote.git                 ← bare "GitHub"
 */
function buildFixture() {
  const base = tmpdir();
  const root = path.join(base, 'root');
  fs.mkdirSync(root);

  const leaky = path.join(root, 'leaky');
  fs.mkdirSync(leaky);
  sh(leaky, 'init', '-q');
  write(path.join(leaky, '.env'), 'API_KEY=hunter2\n');
  write(path.join(leaky, 'src/config.js'), `export const token = "${FAKE.github}";\n`);
  write(path.join(leaky, 'README.md'), '# leaky\n');
  commitAll(leaky, 'initial');
  write(path.join(leaky, 'wp-config.php'), "<?php define('DB_PASSWORD','x');\n");

  const bare = path.join(base, 'remote.git');
  sh(base, 'init', '-q', '--bare', bare);
  const seed = path.join(base, 'seed');
  sh(base, 'clone', '-q', bare, seed);
  write(path.join(seed, 'index.html'), '<h1>hi</h1>\n');
  commitAll(seed, 'seed');
  sh(seed, 'push', '-q', 'origin', 'HEAD:main');

  const a = path.join(root, 'copy-a');
  const b = path.join(root, 'copy-b');
  sh(base, 'clone', '-q', '-b', 'main', bare, a);
  sh(base, 'clone', '-q', '-b', 'main', bare, b);
  write(path.join(b, 'page.html'), 'local only\n');
  commitAll(b, 'local work');
  write(path.join(b, '.gitignore'), '.env\n');
  write(path.join(b, '.env'), 'X=1\n');

  sh(root, 'init', '-q');
  write(path.join(root, 'notes.txt'), 'n\n');
  sh(root, 'add', 'notes.txt');
  sh(root, 'commit', '-q', '-m', 'oops');
  fs.mkdirSync(path.join(root, 'more'));
  sh(path.join(root, 'more'), 'init', '-q');

  // A project folder with no repo of its own, where a tool made a worktree of the broad root repo.
  const wt = path.join(root, 'proj', '.tool', 'worktrees', 'wt-1');
  fs.mkdirSync(path.dirname(wt), { recursive: true });
  sh(root, 'worktree', 'add', '-q', '-b', 'tool/wt-1', wt);
  write(path.join(wt, 'new-feature.js'), 'x\n');

  return { base, root, leaky, a, b, wt };
}

test('repo and exposure findings on a messy fixture', async () => {
  const fx = buildFixture();
  const cfg = testConfig({ roots: [fx.root], broadNestedRepos: 3 });
  const { repos, sensitive } = walk(cfg);

  assert.deepEqual(repos.sort(), [fx.root, fx.a, fx.b, fx.leaky, path.join(fx.root, 'more'), fx.wt].sort());

  const infos = await inspectAll(repos, cfg);
  const exposure = await exposureFor(infos, sensitive);
  const findings = repoFindings(infos, cfg, { exposure });
  const byKey = Object.fromEntries(findings.map((f) => [f.key, f]));
  const has = (k) => assert.ok(byKey[k], `missing ${k}\n  got: ${Object.keys(byKey).join('\n       ')}`);

  has(`repo:broad:${fx.root}`);
  assert.equal(byKey[`repo:broad:${fx.root}`].severity, 'red');

  has(`repo:secret-tracked:${path.join(fx.leaky, '.env')}`);
  assert.equal(byKey[`repo:secret-tracked:${path.join(fx.leaky, '.env')}`].severity, 'red');

  has(`repo:secret-unignored:${path.join(fx.leaky, 'wp-config.php')}`);
  assert.equal(byKey[`repo:secret-unignored:${path.join(fx.leaky, 'wp-config.php')}`].severity, 'amber');

  has(`repo:tokens:${fx.leaky}`);
  assert.match(byKey[`repo:tokens:${fx.leaky}`].detail, /src\/config\.js:1 \(GitHub token\)/);

  has(`repo:no-remote:${fx.leaky}`);

  has(`repo:worktree-of-broad:${fx.wt}`);
  assert.equal(byKey[`repo:worktree-of-broad:${fx.wt}`].severity, 'red');
  // its branches belong to the root repo, so they aren't double-counted here
  assert.ok(!byKey[`repo:unpushed:${fx.wt}`] && !byKey[`repo:no-remote:${fx.wt}`]);

  // copy-b ignores its .env, so no exposure finding for it
  assert.ok(!byKey[`repo:secret-unignored:${path.join(fx.b, '.env')}`]);

  has(`repo:unpushed:${fx.b}`);
  assert.equal(byKey[`repo:unpushed:${fx.b}`].severity, 'info'); // fresh commit, under the 7-day threshold

  const dupe = findings.find((f) => f.key.startsWith('repo:duplicate:'));
  assert.ok(dupe, 'duplicate clones not detected');
  assert.equal(dupe.severity, 'amber'); // copy-b holds unique work

  // Secrets never leak into what Boma writes out.
  const everything = JSON.stringify(findings);
  assert.ok(!everything.includes(FAKE.github), 'token value leaked into findings');
  assert.ok(!everything.includes('hunter2'), '.env value leaked into findings');
});

test('an old unpushed commit escalates to amber', async () => {
  const fx = buildFixture();
  const cfg = testConfig({ roots: [fx.root], broadNestedRepos: 3 });
  const { repos, sensitive } = walk(cfg);
  const infos = await inspectAll(repos, cfg);
  const exposure = await exposureFor(infos, sensitive);
  const later = Date.now() + 10 * 86_400_000;
  const f = repoFindings(infos, cfg, { exposure, now: later }).find((x) => x.key === `repo:unpushed:${fx.b}`);
  assert.equal(f.severity, 'amber');
});

test('third-party clones are listed but not judged', async () => {
  const fx = buildFixture();
  const cfg = testConfig({ roots: [fx.root], owners: ['someone-else'], broadNestedRepos: 3 });
  sh(fx.a, 'remote', 'set-url', 'origin', 'git@github.com:vendor/thing.git');
  const { repos, sensitive } = walk(cfg);
  const infos = await inspectAll(repos, cfg);
  const a = infos.find((i) => i.path === fx.a);
  assert.equal(a.thirdParty, true);
  const findings = repoFindings(infos, cfg, { exposure: await exposureFor(infos, sensitive) });
  assert.ok(!findings.some((f) => f.key.endsWith(fx.a)));
});

test('a worktree whose repository vanished is called out', async () => {
  const fx = buildFixture();
  fs.renameSync(path.join(fx.root, '.git'), path.join(fx.root, '.git-disabled'));
  const cfg = testConfig({ roots: [fx.root], broadNestedRepos: 3 });
  const { repos, sensitive } = walk(cfg);
  const infos = await inspectAll(repos, cfg);
  const f = repoFindings(infos, cfg, { exposure: await exposureFor(infos, sensitive) });
  const o = f.find((x) => x.key === `repo:orphan:${fx.wt}`);
  assert.ok(o, 'orphaned worktree not reported');
  assert.equal(o.severity, 'amber');
  assert.ok(!f.some((x) => x.key === `repo:broad:${fx.root}`), 'disarmed repo is no longer broad');
});
