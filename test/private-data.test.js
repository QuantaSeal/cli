const assert = require('node:assert');
const { execFile } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { digestToSign, openData, sealData } = require('../bin/private-data');
const { generateVaultKey } = require('../bin/private-vault');
const { FakeServer } = require('./support/fake-server');

const vectors = JSON.parse(fs.readFileSync(path.join(__dirname, 'private-data-vectors.json')));
const CLI = path.join(__dirname, '../bin/quantaseal.js');
const KEY = vectors.vault_key;
const SECRET = 'never-in-the-clear';
const b64 = (text) => Buffer.from(text, 'base64');
const hex = (text) => Buffer.from(text, 'hex');

test('makes the same bytes as every other client', () => {
  for (const v of vectors.messages) {
    const label = {
      name: v.name ?? undefined,
      type: v.type ?? undefined,
      context: v.context ?? undefined,
    };
    const sealed = sealData(KEY, b64(v.data), { ...label, purpose: v.purpose, salt: hex(v.salt) });
    assert.equal(sealed.toString('base64'), v.sealed);
    const { data, name, type, context } = openData(KEY, sealed, v.purpose);
    assert.deepEqual({ name, type, context }, label);
    assert.ok(data.equals(b64(v.data)));
  }
  for (const d of vectors.digests) {
    assert.equal(digestToSign(b64(d.data), hex(d.salt)).toString('base64'), d.digest);
  }
});

test('notices missing blocks and any changed byte', () => {
  const { large } = vectors;
  const data = Buffer.from(large.pattern.repeat(large.repeat) + large.tail);
  const sealed = sealData(KEY, data, { salt: hex(large.salt) });
  assert.equal(crypto.createHash('sha512').update(sealed).digest('hex'), large.sealed_sha512);
  assert.ok(openData(KEY, sealed).data.equals(data));
  const start = 57 + sealed.readUInt32BE(53);
  for (const end of [start, start + 1048592, start + 2 * 1048592]) {
    assert.throws(() => openData(KEY, sealed.subarray(0, end)), /changed or is damaged/);
  }
  const small = sealData(KEY, Buffer.from('pay 10'));
  for (let i = 0; i < small.length; i++) {
    const changed = Buffer.from(small);
    changed[i] ^= 1;
    assert.throws(() => openData(KEY, changed));
  }
  assert.throws(() => openData(generateVaultKey(), small), /different vault key/);
});

test('the command line encrypts here and shows the signer a digest', async (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'qs-cli-'));
  const server = new FakeServer();
  const env = { PATH: process.env.PATH, HOME: home, QUANTASEAL_API_URL: await server.listen() };
  t.after(() => {
    server.close();
    fs.rmSync(home, { recursive: true });
  });
  const run = (args, extra = {}) =>
    new Promise((resolve) => {
      const options = { env: { ...env, QUANTASEAL_VAULT_KEY: KEY, ...extra } };
      execFile(process.execPath, [CLI, ...args], options, (error, out, err) =>
        resolve({ code: error?.code ?? 0, out, err })
      );
    });
  const file = (name) => path.join(home, name);

  const { out: envelope } = await run(['encrypt', '--text', SECRET]);
  assert.equal((await run(['decrypt', '--text', envelope])).out.trim(), SECRET);
  const binary = crypto.randomBytes(1000);
  fs.writeFileSync(file('in'), binary);
  await run(['encrypt', '--file', file('in'), '--out', file('sealed')]);
  await run(['decrypt', '--file', file('sealed'), '--out', file('out')]);
  assert.ok(fs.readFileSync(file('out')).equals(binary));
  assert.deepEqual(server.sent, []);

  const without = await run(['decrypt', '--text', envelope], { QUANTASEAL_VAULT_KEY: '' });
  assert.match(without.err, /vault use-key/);
  assert.equal(without.code, 1);

  const login = { QUANTASEAL_API_KEY: 'qsk_test' };
  await run(['sign', '--text', SECRET, '--out', file('signed')], login);
  const verified = await run(['verify', '--signature-file', file('signed')], login);
  assert.match(verified.out, /valid/);
  const bundle = JSON.parse(fs.readFileSync(file('signed')));
  fs.writeFileSync(file('signed'), JSON.stringify({ ...bundle, data: 'other' }));
  assert.equal((await run(['verify', '--signature-file', file('signed')], login)).code, 1);
  assert.ok(!server.sent.join().includes(Buffer.from(SECRET).toString('base64')));

  await run(['sign', '--text', SECRET, '--readable-by-quantaseal'], login);
  assert.ok(server.sent.join().includes(Buffer.from(SECRET).toString('base64')));
});
