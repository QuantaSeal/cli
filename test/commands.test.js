const assert = require('node:assert');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const pv = require('../bin/private-vault');
const { FakeServer } = require('./support/fake-server');

const CLI = path.join(__dirname, '../bin/quantaseal.js');
const ID = '00000000-0000-4000-8000-000000000001';

test('an entry gets the account default unless a life is given, and a connection is revoked', async (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'qs-cli-'));
  const server = new FakeServer();
  const key = pv.generateVaultKey();
  const { key_id: keyId, write_proof: proof, manifest } = pv.registration(key);
  Object.assign(server, { keyId, proof, manifest });
  const env = {
    PATH: process.env.PATH,
    HOME: home,
    QUANTASEAL_API_KEY: 'qsk_test',
    QUANTASEAL_VAULT_KEY: key,
    QUANTASEAL_API_URL: await server.listen(),
  };
  t.after(() => {
    server.close();
    fs.rmSync(home, { recursive: true });
  });
  const run = (...args) =>
    new Promise((resolve) => {
      execFile(process.execPath, [CLI, ...args], { env, cwd: home }, (err, out, errOut) =>
        resolve({ code: err ? err.code : 0, out, errOut })
      );
    });
  const sealed = () => server.sent.filter(Boolean).map(JSON.parse).filter((body) => body.private_payload?.secret);
  const seal = ['vault', 'seal', '--name', 'n', '--secret', 's'];

  assert.match((await run(...seal)).out, /account default \(30 days\)/);
  assert.equal('ttl_days' in sealed()[0], false);
  assert.match((await run(...seal, '--ttl-days', '90')).out, /TTL:\s+90 days/);
  assert.equal(sealed()[1].ttl_days, 90);
  for (const wrong of ['abc', '0', '1.5']) {
    const refused = await run(...seal, '--ttl-days', wrong);
    assert.equal(refused.code, 1);
    assert.match(refused.errOut, /whole number of days/);
  }
  assert.equal(sealed().length, 2);

  assert.match((await run('integrations', 'revoke', ID, '--reason', 'leak')).out, /emergency-revoked/);
  assert.deepEqual(JSON.parse(server.sent.at(-1)), { reason: 'leak' });
});
