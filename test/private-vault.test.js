const assert = require('node:assert');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const pv = require('../bin/private-vault');
const { FakeServer } = require('./support/fake-server');

const vectors = JSON.parse(fs.readFileSync(path.join(__dirname, 'private-vault-vectors.json')));
const CLI = path.join(__dirname, '../bin/quantaseal.js');
const KEY = vectors.vault_key;
const LABEL = { name: 'db', type: 'basic_auth', metadata: {} };
const OLD_ID = '00000000-0000-4000-8000-000000000001';

test('opens the shared vectors', () => {
  assert.equal(pv.vaultKeyId(KEY), vectors.key_id);
  assert.equal(pv.writeProof(KEY), vectors.write_proof);
  for (const e of vectors.entries) {
    assert.deepEqual(pv.openLabel(KEY, e.payload), e.label);
    assert.deepEqual(pv.open(KEY, e.payload), e.secret);
  }
  const { payload, ...list } = vectors.manifest;
  assert.deepEqual(pv.openManifest(KEY, payload), list);
  const { code, request } = vectors.access_code;
  assert.equal(pv.accessCodeId(code), request.invite_id);
  assert.equal(pv.openAccessCode(code, request), KEY);
});

test('refuses every change to a payload and another key', () => {
  const sealed = pv.seal(KEY, LABEL, { p: 'x' });
  assert.deepEqual(pv.open(KEY, sealed), { p: 'x' });
  const flipped = { ...sealed.secret, ciphertext: 'AAAA' + sealed.secret.ciphertext.slice(4) };
  for (const change of [
    { item_id: '0'.repeat(32) },
    { revision: 2 },
    { secret: sealed.label },
    { secret: flipped },
  ]) {
    assert.throws(() => pv.open(KEY, { ...sealed, ...change }), /changed/);
  }
  assert.throws(() => pv.open(KEY, { ...sealed, v: 1 }), /another version/);
  assert.throws(() => pv.open(pv.generateVaultKey(), sealed), /different vault key/);
  assert.throws(() => pv.vaultKeyId(KEY.slice(0, -1)), /complete/);
});

test('the command line hides names and secrets and notices a server that cheats', async (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'qs-cli-'));
  const server = new FakeServer();
  const env = {
    PATH: process.env.PATH,
    HOME: home,
    QUANTASEAL_API_KEY: 'qsk_test',
    QUANTASEAL_API_URL: await server.listen(),
  };
  t.after(() => {
    server.close();
    fs.rmSync(home, { recursive: true });
  });
  const run = (args, input = '') =>
    new Promise((resolve) => {
      const child = execFile(process.execPath, [CLI, ...args], { env, cwd: home }, (err, out, errOut) =>
        resolve({ code: err ? err.code : 0, out, errOut })
      );
      child.stdin.end(input);
    });
  const works = async (args, input) => {
    const result = await run(args, input);
    assert.equal(result.code, 0, result.errOut);
    return result;
  };
  const seal = async (name, secret) => {
    const { out } = await works(['vault', 'seal', '--name', name, '--type', 'api_key', '--secret', secret]);
    return /Entry ID:\s+(\S+)/.exec(out)[1];
  };

  const refused = await run(['vault', 'seal', '--name', 'db', '--secret', 'hidden-value']);
  assert.equal(refused.code, 1);
  assert.match(refused.errOut, /Nothing was sent/);

  const { key_id: keyId, write_proof: proof, manifest } = pv.registration(KEY);
  Object.assign(server, { keyId, proof, manifest });
  const wrong = await run(['vault', 'use-key'], `${pv.generateVaultKey()}\n`);
  assert.match(wrong.errOut, /not the vault key of this account/);
  await works(['vault', 'use-key'], `${KEY}\n`);
  assert.equal(fs.statSync(path.join(home, '.quantaseal/config.json')).mode & 0o777, 0o600);
  const secretPart = KEY.split('_')[1];

  server.conflicts = 1;
  const first = await seal('payroll-login', 'hidden-value');
  const second = await seal('second-login', 'other-value');
  assert.deepEqual(JSON.parse((await works(['vault', 'unseal', first])).out), { key: 'hidden-value' });
  const listed = await works(['vault', 'list']);
  assert.match(listed.out, /payroll-login\s+api_key/);
  assert.equal(listed.errOut, '');
  assert.match((await works(['vault', 'rotate', first])).out, /keeps its ID/);
  const sent = server.sent.join('\n');
  for (const word of ['hidden-value', 'payroll-login', 'api_key', secretPart]) {
    assert.equal(sent.includes(word), false, word);
  }

  const removed = server.rows.get(second);
  server.rows.set(first, removed);
  assert.match((await run(['vault', 'unseal', first])).errOut, /different entry/);
  server.rows.delete(first);
  server.rows.delete(second);
  assert.match((await works(['vault', 'list'])).errOut, new RegExp(`2 entry[^]*${first.replaceAll('-', '')}`));
  server.rows.set(second, removed);
  await works(['vault', 'delete', second]);
  server.rows.set(second, removed);
  assert.match((await run(['vault', 'unseal', second])).errOut, /was deleted/);

  server.rows.set(OLD_ID, { name: 'older-login', plaintext: { key: 'old-value' } });
  const converted = await works(['vault', 'make-private', OLD_ID]);
  assert.match(converted.out, /older-login is private now/);
  const newId = /entry ID: (\S+)/.exec(converted.out)[1];
  assert.deepEqual(JSON.parse((await works(['vault', 'unseal', newId])).out), { key: 'old-value' });

  server.manifest = manifest;
  assert.match((await run(['vault', 'list'])).errOut, /older list/);
});
