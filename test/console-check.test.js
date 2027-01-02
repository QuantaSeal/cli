const assert = require('node:assert');
const { execFile } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { checkConsole, describeConsole } = require('../bin/console-check');

const CLI = path.join(__dirname, '../bin/quantaseal.js');
const PAGES = { '/login': 'sign in', '/register': 'join', '/vault': 'vault' };
const FILE = '/_next/static/chunks/a.js';

async function setUp(t) {
  const site = { pages: { ...PAGES }, file: 'let a;', policy: "default-src 'none'", nonce: null };
  const server = http.createServer((req, res) => {
    if (req.url === FILE) return res.end(site.file);
    const text = site.pages[req.url];
    if (!text) return res.writeHead(404).end();
    if (req.url === '/vault' && !req.headers.cookie) {
      return res.writeHead(307, { location: '/login' }).end();
    }
    const nonce = site.nonce ?? crypto.randomBytes(18).toString('base64');
    res.setHeader('content-security-policy', `${site.policy}; script-src 'nonce-${nonce}'`);
    return res.end(`<script nonce="${nonce}">${text}</script>`);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const origin = `http://127.0.0.1:${server.address().port}`;
  const describe = (name) =>
    describeConsole(origin, name, '2026-12-25', [...Object.keys(PAGES), '/gone'], [FILE]);
  return { site, origin, describe, release: await describe('one') };
}

const run = (...args) =>
  new Promise((resolve) => {
    execFile(process.execPath, [CLI, ...args], (error, stdout, stderr) =>
      resolve({ code: error?.code ?? 0, out: stdout + stderr })
    );
  });

test('the published console passes, page by page and file by file', async (t) => {
  const { origin, release } = await setUp(t);
  assert.deepStrictEqual(Object.keys(release.pages), ['/login', '/register', '/vault']);
  assert.strictEqual(release.pages['/vault'].signedIn, true);
  const result = await checkConsole(origin, [release]);
  assert.deepStrictEqual(result, { release, newest: true, problems: [] });
});

test('a changed page, file or rule is named', async (t) => {
  const { site, origin, release } = await setUp(t);
  site.pages['/vault'] = 'vault, and send the key away';
  site.file = 'let b;';
  const changed = await checkConsole(origin, [release]);
  assert.deepStrictEqual(changed.problems, ['/_next/static/chunks/a.js is different', '/vault is different']);

  Object.assign(site, { pages: { ...PAGES }, file: 'let a;', policy: 'default-src *' });
  const open = await checkConsole(origin, [release]);
  assert.deepStrictEqual(open.problems, Object.keys(PAGES).map((p) => `${p} has different rules`));
});

test('a fixed one-time number and a missing page are noticed', async (t) => {
  const { site, origin, release } = await setUp(t);
  site.nonce = crypto.randomBytes(18).toString('base64');
  assert.match((await checkConsole(origin, [release])).problems.join(), /repeats a one-time number/);
  site.nonce = null;
  delete site.pages['/register'];
  assert.deepStrictEqual((await checkConsole(origin, [release])).problems, ['/register was not sent']);
});

test('an unknown sign-in page is refused and an older release is pointed out', async (t) => {
  const { site, origin, release, describe } = await setUp(t);
  site.pages['/login'] = 'sign in, new';
  assert.strictEqual((await checkConsole(origin, [release])).release, null);
  const next = await describe('two');
  assert.strictEqual((await checkConsole(origin, [next, release])).newest, true);
  site.pages['/login'] = PAGES['/login'];
  const old = await checkConsole(origin, [next, release]);
  assert.deepStrictEqual([old.release.release, old.newest, old.problems], ['one', false, []]);
  await assert.rejects(checkConsole(origin, []), /empty/);
});

test('the command says what it checked and fails on a difference', async (t) => {
  const { site, origin, release } = await setUp(t);
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'qs-console-'));
  t.after(() => fs.rmSync(folder, { recursive: true }));
  const list = path.join(folder, 'list.json');
  fs.writeFileSync(list, JSON.stringify({ releases: [release] }));
  const good = await run('verify-console', '--address', origin, '--list', list);
  assert.strictEqual(good.code, 0, good.out);
  assert.match(good.out, /matches release one of 2026-12-25\n {3}3 pages and 1 files/);
  site.file = 'let b;';
  const bad = await run('verify-console', '--address', origin, '--list', list);
  assert.strictEqual(bad.code, 1);
  assert.match(bad.out, /a\.js is different[\s\S]*Do not sign in/);
});
