import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalizeRemote, remoteOwner, shq, HOME, tilde, isWithin } from '../src/util.mjs';
import { classifySensitive } from '../src/walk.mjs';
import { matchToken } from '../src/checks/exposure.mjs';
import { registrableDomain, parseWhoisExpiry } from '../src/checks/sites.mjs';
import { parseStatusV2 } from '../src/checks/repos.mjs';
import { richText } from '../src/report.mjs';
import { FAKE } from './helpers.mjs';

test('remotes normalise to one shape whatever the URL style', () => {
  const want = 'github.com/example-owner/studio.co.ke';
  for (const u of [
    'git@github.com:Example-Owner/studio.co.ke.git',
    'https://github.com/Example-Owner/studio.co.ke',
    'https://github.com/Example-Owner/studio.co.ke.git/',
    'ssh://git@github.com:22/Example-Owner/studio.co.ke.git',
    'https://token@github.com/Example-Owner/studio.co.ke.git',
  ]) assert.equal(normalizeRemote(u), want, u);
  assert.equal(remoteOwner(want), 'example-owner');
  assert.equal(normalizeRemote(null), null);
});

test('paths', () => {
  assert.equal(tilde(HOME + '/a b/c'), '~/a b/c');
  assert.equal(shq(HOME + "/Side projects/it's"), "~/'Side projects/it'\\''s'");
  assert.equal(shq('/usr/bin'), '/usr/bin');
  assert.ok(isWithin('/a/b/c', '/a/b'));
  assert.ok(!isWithin('/a/bc', '/a/b'));
  assert.ok(!isWithin('/a', '/a/b'));
});

test('sensitive files are recognised, safe look-alikes are not', () => {
  const yes = ['.env', '.env.local', '.env.production', 'wp-config.php', 'id_rsa', 'id_ed25519', 'server.pem', 'tls.key',
    'credentials.json', 'service-account.json', 'client_secret_123.apps.json', '.zsh_history'];
  const no = ['.env.example', '.env.sample', '.env.template', 'id_rsa.pub', 'prod-ca-2021.crt', 'config.php', 'env.js', 'keys.md', 'package.json'];
  for (const n of yes) assert.ok(classifySensitive(n, '/nonexistent/' + n, false), n);
  for (const n of no) assert.equal(classifySensitive(n, '/nonexistent/' + n, false), null, n);
  assert.ok(classifySensitive('.ssh', '/x/.ssh', true));
  assert.equal(classifySensitive('src', '/x/src', true), null);
});

test('token matcher: real shapes hit, placeholders and local DBs do not', () => {
  assert.equal(matchToken(`const t = "${FAKE.github}";`)?.type, 'GitHub token');
  assert.equal(matchToken(`aws_key=${FAKE.aws}`)?.type, 'AWS access key');
  assert.equal(matchToken(`CLICKUP=${FAKE.clickup}`)?.type, 'ClickUp API token');
  assert.equal(matchToken(`DATABASE_URL=${FAKE.dbUrl}`)?.type, 'database URL with password');
  assert.equal(matchToken(FAKE.keyHeader)?.type, 'private key');

  assert.equal(matchToken('OPENAI_API_KEY=sk-your-key-here'), null);
  assert.equal(matchToken('token: ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'), null);
  assert.equal(matchToken('DATABASE_URL=postgres://postgres:postgres@localhost:5432/app'), null);
  assert.equal(matchToken('DATABASE_URL=postgres://n8n:${POSTGRES_PASSWORD}@postgres:5432/n8n'), null);
  assert.equal(matchToken('the pk_ prefix is for keys'), null);
  // base64 fonts and images are full of "EAA…" and "AKIA…"-shaped runs
  const blob = 'src:url(data:font/ttf;base64,AAEAA' + 'BCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'.repeat(3) + '+/AAAA==)';
  assert.equal(matchToken(blob), null);
});

test('domains', () => {
  assert.equal(registrableDomain('billing.studio.co.ke'), 'studio.co.ke');
  assert.equal(registrableDomain('www.acmebank.co.ke'), 'acmebank.co.ke');
  assert.equal(registrableDomain('acmecare.org'), 'acmecare.org');
  assert.equal(registrableDomain('a.b.example.com'), 'example.com');
});

test('whois expiry parsing (KENIC and gTLD formats)', () => {
  const ke = 'Registry Domain ID: 1988742-KENIC\nRegistry Expiry Date: 2027-03-19T04:57:05Z\n';
  assert.equal(parseWhoisExpiry(ke).toISOString(), '2027-03-19T04:57:05.000Z');
  assert.equal(parseWhoisExpiry('Expiration Date: 2027-10-06\n').toISOString().slice(0, 10), '2027-10-06');
  assert.equal(parseWhoisExpiry('No match for domain'), null);
});

test('git status v2 parsing', () => {
  const out = ['# branch.oid abc', '# branch.head main', '# branch.upstream origin/main', '# branch.ab +3 -7',
    '1 .M N... 100644 100644 100644 a b file.txt', '2 R. N... 100644 100644 100644 a b R100 new.txt', 'old.txt',
    'u UU N... 1 2 3 4 a b c conflict.txt', '? untracked.txt', '? other.txt', ''].join('\0');
  assert.deepEqual(parseStatusV2(out), { head: 'main', upstream: 'origin/main', ahead: 3, behind: 7, changed: 3, untracked: 2, conflicted: 1 });
});

test('report text is escaped', () => {
  const html = richText('<script>alert(1)</script>\n- `<b>`');
  assert.ok(!html.includes('<script>'));
  assert.ok(html.includes('&lt;script&gt;'));
  assert.ok(html.includes('<code>&lt;b&gt;</code>'));
});
