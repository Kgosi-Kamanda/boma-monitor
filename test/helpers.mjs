import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULTS, deepMerge } from '../src/config.mjs';

export function tmpdir(prefix = 'boma-test-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

export function sh(cwd, ...args) {
  return execFileSync(
    'git',
    ['-c', 'user.name=Boma Test', '-c', 'user.email=test@example.invalid', '-c', 'init.defaultBranch=main', '-c', 'commit.gpgsign=false', ...args],
    { cwd, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } },
  ).toString();
}

export function write(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}

export function commitAll(repo, msg = 'commit') {
  sh(repo, 'add', '-A');
  sh(repo, 'commit', '-q', '-m', msg);
}

export function testConfig(over = {}) {
  return deepMerge(
    { ...DEFAULTS, broadPaths: [], owners: [], ignorePaths: [], stateDir: tmpdir('boma-state-') },
    over,
  );
}

// Token-shaped strings are assembled at runtime so this repo never contains one
// (GitHub push protection would rightly refuse it).
export const FAKE = {
  github: ['gh', 'p_', 'R8sT2kLmN4pQ7vW1xY3zA5bC6dE9fG0hJ2kL'].join(''),
  aws: ['AK', 'IA', 'Q3TZVKRY7ZT2WM4N'].join(''),
  clickup: ['pk', '_12345678_', 'Q8W7E6R5T4Y3U2I1O0P9A8S7D6F5G4H3'].join(''),
  dbUrl: ['postgres', '://app:', 's3cretPass', '@db.abcd.supabase.co:5432/postgres'].join(''),
  keyHeader: ['-----BEGIN OPENSSH ', 'PRIVATE KEY-----'].join(''),
};
