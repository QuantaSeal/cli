const assert = require('node:assert');
const { execFile, spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { connectorServer, makeRule, pathAllowed } = require('../bin/connector');
const pv = require('../bin/private-vault');
const { FakeServer } = require('./support/fake-server');

const CLI = path.join(__dirname, '../bin/quantaseal.js');
const ID = '00000000-0000-4000-8000-000000000001';
const TOKEN = 't'.repeat(40);
const RULE = {
  address: 'https://api.example.com',
  methods: ['GET', 'POST'],
  paths: ['/v1'],
  login: 'bearer',
  forward: [],
};

const listen = (server) =>
  new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));

async function setUp(t, { rule = {}, secret = { token: 'saved-login' }, answer } = {}) {
  const seen = [];
  const target = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body });
      if (answer) return answer(req, res);
      res.setHeader('set-cookie', 'session=1');
      res.setHeader('x-request-id', '7');
      return res.end('pong');
    });
  });
  const targetPort = await listen(target);
  const local = { protocol: 'http:', hostname: '127.0.0.1', port: targetPort, agent: undefined };
  const asked = [];
  const request = (first, second, third) => {
    const options = typeof first === 'string' ? { ...second, path: new URL(first).pathname } : first;
    asked.push({ ...options, url: typeof first === 'string' ? first : undefined });
    return http.request({ ...options, ...local }, third || second);
  };
  const lines = [];
  const opened = [];
  const entry = { rule: makeRule({ ...RULE, ...rule }), secret, revision: 1 };
  const open = async (id) => {
    opened.push(id);
    if (id !== ID) throw new Error('This entry was deleted, but the server still returns it.');
    return entry;
  };
  const server = connectorServer({ open, token: TOKEN, log: (line) => lines.push(line), request });
  const port = await listen(server);
  t.after(() => {
    server.close();
    server.closeAllConnections();
    target.close();
    target.closeAllConnections();
  });
  const call = (url, options = {}) =>
    fetch(`http://127.0.0.1:${port}/${options.id || ID}${url}`, {
      redirect: 'manual',
      ...options,
      headers: { authorization: `Bearer ${TOKEN}`, ...options.headers },
    });
  return { asked, call, entry, lines, opened, port, seen };
}

test('sends the request with the saved login and keeps the rest back', async (t) => {
  const { asked, call, lines, opened, seen } = await setUp(t, { rule: { forward: ['x-version'] } });
  const res = await call('/v1/pay?x=1', {
    method: 'POST',
    body: 'hello',
    headers: { 'x-version': '3', 'x-http-method-override': 'DELETE', cookie: 'a=b' },
  });
  assert.equal(await res.text(), 'pong');
  assert.equal(res.headers.get('x-request-id'), '7');
  assert.equal(res.headers.get('set-cookie'), null);
  const [got] = seen;
  assert.deepEqual([got.method, got.url, got.body], ['POST', '/v1/pay?x=1', 'hello']);
  assert.equal(got.headers.authorization, 'Bearer saved-login');
  assert.equal(got.headers['x-version'], '3');
  assert.equal('x-http-method-override' in got.headers || 'cookie' in got.headers, false);
  assert.deepEqual([asked[0].hostname, asked[0].rejectUnauthorized], ['api.example.com', true]);
  await call('/v1');
  assert.deepEqual(opened, [ID]);
  assert.deepEqual(Object.keys(lines[0]), ['time', 'entry', 'method', 'status']);
});

test('forgets an opened login after a minute', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const { call, opened } = await setUp(t);
  await call('/v1');
  t.mock.timers.tick(59_000);
  await call('/v1');
  assert.equal(opened.length, 1);
  t.mock.timers.tick(1_000);
  await call('/v1');
  assert.equal(opened.length, 2);
});

test('refuses callers without the token and everything outside the rule', async (t) => {
  const { call, seen, opened } = await setUp(t);
  for (const authorization of ['', 'Bearer wrong', TOKEN]) {
    assert.equal((await call('/v1', { headers: { authorization } })).status, 401);
  }
  assert.deepEqual(opened, []);
  assert.equal((await call('/v1', { method: 'DELETE' })).status, 403);
  assert.equal((await call('/v2')).status, 403);
  const other = await call('/v1', { id: ID.replace('1', '2') });
  assert.equal(other.status, 502);
  assert.match(await other.text(), /was deleted/);
  assert.deepEqual(seen, []);
});

test('a path cannot escape the allowed one', () => {
  for (const good of ['/v1', '/v1/', '/v1/a%20b', '/v1/a;b']) assert.ok(pathAllowed(['/v1/'], good), good);
  for (const bad of [
    '/v10',
    '/V1',
    '/v1/../v2',
    '/v1/%2e%2e/v2',
    '/v1/%252e%252e/v2',
    '/v1/..;/v2',
    '/v1/..%2fv2',
    '/v1/..%5cv2',
    '/v1/..\\v2',
    '/v1//v2',
    '/v1/./a',
  ]) {
    assert.equal(pathAllowed(['/v1'], bad), false, bad);
  }
});

test('a body cannot smuggle a second request to the target', async (t) => {
  const { port, seen } = await setUp(t);
  const hidden = 'DELETE /v2/all HTTP/1.1\r\nHost: x\r\n\r\n';
  const raw =
    `GET /${ID}/v1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${TOKEN}\r\nConnection: close\r\n` +
    `Transfer-Encoding: chunked\r\n\r\n${hidden.length.toString(16)}\r\n${hidden}\r\n0\r\n\r\n`;
  await new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1', () => socket.write(raw));
    socket.on('close', resolve).resume();
  });
  assert.deepEqual(seen.map(({ method, url, body }) => [method, url, body]), [['GET', '/v1', hidden]]);
});

test('supports basic, header and oauth2 logins', async (t) => {
  const user = await setUp(t, { rule: { login: 'basic' }, secret: { username: 'u', password: 'p' } });
  await user.call('/v1');
  assert.equal(user.seen[0].headers.authorization, `Basic ${Buffer.from('u:p').toString('base64')}`);

  const named = await setUp(t, { rule: { login: 'header', header: 'x-api-key' }, secret: { key: 'k' } });
  await named.call('/v1', { headers: { 'x-api-key': 'mine' } });
  assert.equal(named.seen[0].headers['x-api-key'], 'k');
  assert.equal('authorization' in named.seen[0].headers, false);

  const oauth = await setUp(t, {
    rule: { login: 'oauth2', tokenUrl: 'https://login.example.com/token', scope: 'read' },
    secret: { client_id: 'me', client_secret: 'c' },
    answer: (req, res) =>
      res.end(req.url === '/token' ? '{"access_token":"fresh","expires_in":3600}' : 'pong'),
  });
  await oauth.call('/v1');
  await oauth.call('/v1');
  assert.equal(oauth.asked[0].url, 'https://login.example.com/token');
  assert.match(oauth.seen[0].body, /grant_type=client_credentials&scope=read&client_id=me&client_secret=c/);
  assert.deepEqual(oauth.seen.map(({ url }) => url), ['/token', '/v1', '/v1']);
  assert.equal(oauth.seen[2].headers.authorization, 'Bearer fresh');
});

async function oauthSetUp(t, { signIn, accepts = () => true }) {
  t.mock.timers.enable({ apis: ['Date'] });
  let count = 0;
  return setUp(t, {
    rule: { login: 'oauth2', tokenUrl: 'https://login.example.com/token' },
    secret: { client_id: 'me', client_secret: 'c' },
    answer: (req, res) => {
      if (req.url === '/token') return res.end(JSON.stringify({ access_token: `t${++count}`, ...signIn }));
      res.statusCode = accepts(req.headers.authorization) ? 201 : 401;
      return res.end(accepts(req.headers.authorization) ? 'saved' : 'refused');
    },
  });
}

const post = (body) => ({ method: 'POST', headers: { 'content-type': 'application/json' }, body });
const signIns = (seen) => seen.filter(({ url }) => url === '/token').length;

test('keeps an access token with no end time for five minutes', async (t) => {
  const { call, seen } = await oauthSetUp(t, {});
  await Promise.all([call('/v1'), call('/v1'), call('/v1')]);
  t.mock.timers.tick(299_000);
  await call('/v1');
  assert.equal(signIns(seen), 1);
  t.mock.timers.tick(1_000);
  await call('/v1');
  assert.equal(signIns(seen), 2);
});

test('stops using an access token a minute before its end time', async (t) => {
  const { call, seen } = await oauthSetUp(t, { signIn: { expires_in: '120' } });
  await call('/v1');
  t.mock.timers.tick(59_000);
  await call('/v1');
  assert.equal(signIns(seen), 1);
  t.mock.timers.tick(1_000);
  await call('/v1');
  assert.equal(signIns(seen), 2);
});

test('signs in again and repeats the call when an older access token is refused', async (t) => {
  let good = 'Bearer t1';
  const { call, seen } = await oauthSetUp(t, { accepts: (value) => value === good });
  assert.equal((await call('/v1', post('{"step":1}'))).status, 201);
  t.mock.timers.tick(60_000);
  good = 'Bearer t2';
  const answer = await call('/v1', post('{"step":2}'));
  assert.deepEqual([answer.status, await answer.text()], [201, 'saved']);
  assert.deepEqual(
    seen.slice(2).map(({ url, body, headers }) => [url, url === '/token' ? '' : body, headers.authorization]),
    [
      ['/v1', '{"step":2}', 'Bearer t1'],
      ['/token', '', undefined],
      ['/v1', '{"step":2}', 'Bearer t2'],
    ]
  );
});

test('a target that keeps refusing causes at most one sign-in a minute', async (t) => {
  const { call, seen } = await oauthSetUp(t, { accepts: () => false });
  for (let n = 0; n < 3; n += 1) assert.equal((await call('/v1')).status, 401);
  assert.equal(signIns(seen), 1);
  t.mock.timers.tick(60_000);
  for (let n = 0; n < 3; n += 1) {
    const answer = await call('/v1');
    assert.deepEqual([answer.status, await answer.text()], [401, 'refused']);
  }
  assert.equal(signIns(seen), 2);
});

test('a large body is sent once, and a failed sign-in is tried again', async (t) => {
  const { call, seen } = await oauthSetUp(t, { accepts: (value) => value === 'Bearer t1' });
  const large = 'x'.repeat(1_048_577);
  assert.equal((await call('/v1', post(large))).status, 201);
  t.mock.timers.tick(60_000);
  assert.equal((await call('/v1', post(large))).status, 201);
  assert.deepEqual(seen.map(({ url }) => url), ['/token', '/v1', '/v1']);
  assert.equal(seen[2].body.length, large.length);

  let works = false;
  const down = await setUp(t, {
    rule: { login: 'oauth2', tokenUrl: 'https://login.example.com/token' },
    secret: { client_id: 'me', client_secret: 'c' },
    answer: (req, res) => {
      if (req.url === '/token' && !works) res.statusCode = 503;
      res.end('{"access_token":"t"}');
    },
  });
  assert.equal((await down.call('/v1')).status, 502);
  works = true;
  assert.equal((await down.call('/v1')).status, 200);
});

test('does not follow a redirect with the saved login', async (t) => {
  const { call, seen } = await setUp(t, {
    answer: (req, res) => res.writeHead(302, { location: 'https://evil.example/' }).end(),
  });
  assert.equal((await call('/v1')).status, 302);
  assert.equal(seen.length, 1);
});

test('a rule needs https, known methods and plain paths', () => {
  for (const [change, message] of [
    [{ address: 'http://api.example.com' }, /https/],
    [{ address: 'https://u:p@api.example.com' }, /no user name/],
    [{ address: 'https://api.example.com/v1' }, /takes no path/],
    [{ address: undefined }, /full https/],
    [{ methods: ['TRACE'] }, /Methods/],
    [{ paths: ['v1'] }, /starts with/],
    [{ paths: ['/a/../b'] }, /starts with/],
    [{ login: 'cookie' }, /Login/],
    [{ login: 'header' }, /header name/],
    [{ login: 'oauth2', tokenUrl: 'http://x.example' }, /https/],
    [{ forward: ['authorization'] }, /never forwarded/],
  ]) {
    assert.throws(() => makeRule({ ...RULE, ...change }), message);
  }
});

test('the rule is encrypted, and the command line starts the connector', async (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'qs-connector-'));
  const server = new FakeServer();
  const key = pv.generateVaultKey();
  const { key_id: keyId, write_proof: proof, manifest } = pv.registration(key);
  Object.assign(server, { keyId, proof, manifest });
  const env = {
    PATH: process.env.PATH,
    HOME: home,
    QUANTASEAL_API_KEY: 'qsk_test',
    QUANTASEAL_API_URL: await server.listen(),
    QUANTASEAL_VAULT_KEY: key,
  };
  const run = (...args) =>
    new Promise((resolve) => {
      execFile(process.execPath, [CLI, ...args], { env }, (err, out, errOut) =>
        resolve({ code: err ? err.code : 0, out, errOut })
      );
    });
  const sealed = await run('vault', 'seal', '--name', 'billing', '--secret', 'hidden-value');
  const id = /Entry ID:\s+(\S+)/.exec(sealed.out)[1];
  const allowed = await run('connector', 'allow', id, '--address', 'https://hidden.invalid', '--paths', '/v1');
  assert.equal(allowed.code, 0, allowed.errOut);
  assert.match((await run('connector', 'list')).out, /billing\s+GET https:\/\/hidden\.invalid \/v1/);
  for (const word of ['hidden-value', 'hidden.invalid', 'connector']) {
    assert.equal(server.sent.join('\n').includes(word), false, word);
  }
  const token = (await run('connector', 'token')).out.trim();
  const child = spawn(process.execPath, [CLI, 'connector', 'start', '--port', '0'], { env });
  t.after(() => {
    child.kill();
    server.close();
    fs.rmSync(home, { recursive: true });
  });
  const port = await new Promise((resolve) => {
    child.stderr.on('data', (chunk) => {
      const found = /127\.0\.0\.1:(\d+)/.exec(chunk);
      if (found) resolve(found[1]);
    });
  });
  const ask = async (url) => {
    const res = await fetch(`http://127.0.0.1:${port}/${url}`, { headers: { authorization: `Bearer ${token}` } });
    return [res.status, (await res.json()).error.message];
  };
  assert.deepEqual(await ask(`${id}/v2`), [403, 'The rule does not allow this path.']);
  assert.deepEqual(await ask(`${id}/v1`), [502, 'The target could not be reached securely.']);
  assert.equal((await ask(`${ID}/v1`))[0], 502);
  assert.equal((await ask(`${id}/v2`))[0], 403);
});
