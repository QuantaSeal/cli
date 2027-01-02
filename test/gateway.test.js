const assert = require('node:assert');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const path = require('node:path');
const test = require('node:test');
const tls = require('node:tls');
const { checkAddress, createGateway, isPrivate, readTarget } = require('../bin/gateway');
const { readListen } = require('../bin/gateway-commands');
const { offersHybrid } = require('../bin/gateway-hello');
const { makeCertificate } = require('./support/certificate');

const isAble = (() => {
  try {
    tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768' });
    return true;
  } catch {
    return false;
  }
})();
const needsHybrid = { skip: isAble ? false : 'this Node.js has no X25519MLKEM768' };

const listen = (server) =>
  new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));

async function setUp(t, { answer, isTls = false, ...settings } = {}) {
  const made = makeCertificate(t);
  const seen = [];
  const handler = async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    seen.push({ method: req.method, url: req.url, headers: req.headers, body, port: req.socket.remotePort });
    if (answer) return answer(req, res, body);
    return res.end(`old system says hello ${seen.length}`);
  };
  const old = isTls ? https.createServer(made, handler) : http.createServer(handler);
  const oldPort = await listen(old);
  const to = `${isTls ? 'https' : 'http'}://localhost:${oldPort}`;
  const gateway = createGateway({ cert: made.cert, key: made.key, to, ...settings });
  const port = await listen(gateway.front);
  t.after(() => {
    gateway.close();
    old.close();
    old.closeAllConnections();
  });
  const ask = (target, { body, ...options } = {}) =>
    new Promise((resolve, reject) => {
      const call = https.request(
        { hostname: 'localhost', servername: 'localhost', port, path: target, ca: made.cert, agent: false, ...options },
        async (res) => {
          let text = '';
          const { name } = res.socket.getEphemeralKeyInfo();
          const version = res.socket.getProtocol();
          for await (const chunk of res) text += chunk;
          resolve({ status: res.statusCode, headers: res.headers, text, name, version });
        }
      );
      call.on('error', reject);
      call.end(body);
    });
  return { ask, gateway, made, old, oldPort, port, seen };
}

test('a modern visitor always gets the hybrid key exchange', needsHybrid, async (t) => {
  const { ask, gateway, port, made, seen } = await setUp(t);
  const plain = await ask('/start?x=1');
  assert.deepEqual([plain.status, plain.text, plain.version], [200, 'old system says hello 1', 'TLSv1.3']);
  const only = await ask('/', { ecdhCurve: 'X25519MLKEM768', minVersion: 'TLSv1.3' });
  assert.equal(only.status, 200);
  const late = await ask('/', { ecdhCurve: 'X25519:X25519MLKEM768' });
  assert.equal(late.status, 200);
  assert.deepEqual(seen.map(({ headers }) => headers['x-quantaseal-connection']), Array(3).fill('quantum-safe'));
  assert.deepEqual(gateway.takeCounts(), { quantum_safe: 3, other: 0 });
  assert.deepEqual(gateway.takeCounts(), { quantum_safe: 0, other: 0 });
  const found = await checkAddress(`https://127.0.0.1:${port}`);
  assert.deepEqual([found.isHybrid, found.group, found.version], [true, 'X25519MLKEM768', 'TLSv1.3']);
  assert.ok(made);
});

test('an old visitor still gets in and is counted apart', needsHybrid, async (t) => {
  const { ask, gateway, seen } = await setUp(t);
  const classic = await ask('/', { ecdhCurve: 'X25519' });
  const older = await ask('/', { maxVersion: 'TLSv1.2', ecdhCurve: 'P-256:X25519MLKEM768' });
  assert.deepEqual([classic.name, older.version], ['X25519', 'TLSv1.2']);
  assert.deepEqual(seen.map(({ headers }) => headers['x-quantaseal-connection']), ['other', 'other']);
  assert.deepEqual(gateway.takeCounts(), { quantum_safe: 0, other: 2 });
});

test('a strict gateway turns old visitors away', needsHybrid, async (t) => {
  const { ask, gateway, seen } = await setUp(t, { strict: true });
  await assert.rejects(ask('/', { ecdhCurve: 'X25519' }));
  await assert.rejects(ask('/', { maxVersion: 'TLSv1.2' }));
  assert.equal((await ask('/')).status, 200);
  assert.equal(seen.length, 1);
  assert.deepEqual(gateway.takeCounts(), { quantum_safe: 1, other: 0 });
});

test('a visitor cannot pretend to be another or to be quantum-safe', needsHybrid, async (t) => {
  const { ask, seen } = await setUp(t);
  await ask('/', {
    ecdhCurve: 'X25519',
    headers: {
      host: 'intranet.example',
      'x-forwarded-for': '1.2.3.4',
      x_forwarded_for: '1.2.3.4',
      'x-real-ip': '1.2.3.4',
      forwarded: 'for=1.2.3.4',
      'x-quantaseal-connection': 'quantum-safe',
      'x-secret': 'a',
      connection: 'close, X-Secret',
      'proxy-authorization': 'b',
      cookie: 'session=1',
    },
  });
  const [{ headers }] = seen;
  assert.equal(JSON.stringify(headers).includes('1.2.3.4'), false);
  assert.deepEqual(
    [headers['x-forwarded-for'], headers['x-forwarded-proto'], headers['x-forwarded-host'], headers.host],
    ['127.0.0.1', 'https', 'intranet.example', 'intranet.example']
  );
  assert.equal(headers['x-quantaseal-connection'], 'other');
  assert.deepEqual([headers['x-secret'], headers['proxy-authorization'], headers.cookie], [undefined, undefined, 'session=1']);
});

test('answers stay on https', needsHybrid, async (t) => {
  let location;
  const { ask, oldPort } = await setUp(t, {
    answer: (_req, res) => {
      res.setHeader('set-cookie', ['a=1; Path=/', 'b=2; secure; HttpOnly', 'c=insecure']);
      res.writeHead(302, { location }).end();
    },
  });
  const headers = { host: 'intranet.example' };
  const cases = [
    ['http://intranet.example/login?x=1', 'https://intranet.example/login?x=1'],
    ['http://intranet.example:8080/a', 'https://intranet.example/a'],
    [`http://localhost:${oldPort}/b`, 'https://intranet.example/b'],
    ['/relative', '/relative'],
    ['http://other.example/c', 'http://other.example/c'],
    ['https://login.example/d', 'https://login.example/d'],
  ];
  for (const [from, expected] of cases) {
    location = from;
    const res = await ask('/', { headers });
    assert.equal(res.headers.location, expected);
    assert.deepEqual(res.headers['set-cookie'], ['a=1; Path=/; Secure', 'b=2; secure; HttpOnly', 'c=insecure; Secure']);
  }
});

test('bodies pass in both directions, and a visitor keeps one connection to the old system', needsHybrid, async (t) => {
  const { ask, seen } = await setUp(t, { answer: (_req, res, body) => res.end(body) });
  const agent = new https.Agent({ keepAlive: true, maxSockets: 1 });
  t.after(() => agent.destroy());
  const large = 'quantum '.repeat(200_000);
  const sized = { method: 'POST', body: large, agent, headers: { 'content-length': String(large.length) } };
  assert.equal((await ask('/', sized)).text, large);
  const chunked = { method: 'POST', body: large, agent, headers: { 'transfer-encoding': 'chunked' } };
  assert.equal((await ask('/', chunked)).text, large);
  assert.equal(seen[0].port, seen[1].port);
  await ask('/');
  assert.notEqual(seen[2].port, seen[0].port);
});

test('WebSockets work in both directions', needsHybrid, async (t) => {
  const { made, old, port } = await setUp(t);
  old.on('upgrade', (req, socket) => {
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: ${req.headers.upgrade}\r\nConnection: Upgrade\r\n\r\n`);
    socket.on('data', (chunk) => socket.write(`echo ${chunk}`));
  });
  const socket = tls.connect({ host: '127.0.0.1', port, ca: made.cert, servername: 'localhost' });
  let text = '';
  socket.on('data', (chunk) => (text += chunk));
  const until = async (part) => {
    for (let turn = 0; turn < 200 && !text.includes(part); turn += 1) await new Promise((r) => setTimeout(r, 10));
    assert.ok(text.includes(part), text);
  };
  socket.write('GET /chat HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n');
  await until('101 Switching Protocols');
  socket.write('one');
  await until('echo one');
  socket.destroy();
});

test('an old system that is away or not private gives a clear answer', needsHybrid, async (t) => {
  const { ask, old } = await setUp(t);
  old.close();
  old.closeAllConnections();
  const res = await ask('/');
  assert.deepEqual([res.status, res.text], [502, 'The system cannot be reached.\n']);
  assert.throws(() => readTarget('http://93.184.216.34'), /unencrypted/);
  const wrong = ['ftp://10.0.0.1', 'http://10.0.0.1/app', 'http://a:b@10.0.0.1', '10.0.0.1:80'];
  for (const to of wrong) assert.throws(() => readTarget(to), undefined, to);
  for (const address of ['10.1.2.3', '172.31.0.1', '192.168.1.1', '127.0.0.1', '::1', 'fd00::1']) {
    assert.ok(isPrivate(address), address);
  }
  const outside = ['8.8.8.8', '172.32.0.1', '169.254.169.254', '0.0.0.0', '2001:db8::1', '::ffff:8.8.8.8'];
  for (const address of outside) assert.equal(isPrivate(address), false, address);
});

test('an encrypted last step needs a certificate the gateway trusts', needsHybrid, async (t) => {
  const { ask, made, oldPort } = await setUp(t, { isTls: true });
  assert.equal((await ask('/')).status, 502);
  const trusting = createGateway({ ...made, to: `https://localhost:${oldPort}`, toCa: made.cert });
  const port = await listen(trusting.front);
  t.after(() => trusting.close());
  assert.equal((await ask('/', { port })).status, 200);
});

test('a renewed certificate is used without a restart', needsHybrid, async (t) => {
  const { ask, gateway } = await setUp(t);
  const next = makeCertificate(t);
  await assert.rejects(ask('/', { ca: next.cert }));
  gateway.setCertificate({ cert: next.cert, key: next.key });
  assert.equal((await ask('/', { ca: next.cert })).status, 200);
  assert.equal((await ask('/', { ca: next.cert, ecdhCurve: 'X25519' })).status, 200);
});

async function helloBytes(options) {
  const server = net.createServer();
  const port = await listen(server);
  const arrived = new Promise((resolve) => {
    server.once('connection', (socket) => socket.once('data', (data) => resolve(data) || socket.destroy()));
  });
  tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ...options }).on('error', () => {});
  const data = await arrived;
  server.close();
  return data;
}

test('reads a hello in any pieces and refuses everything else', needsHybrid, async () => {
  const hybrid = await helloBytes({ ecdhCurve: 'X25519MLKEM768:X25519' });
  const classic = await helloBytes({ ecdhCurve: 'X25519' });
  const older = await helloBytes({ ecdhCurve: 'X25519MLKEM768:X25519', maxVersion: 'TLSv1.2' });
  assert.deepEqual([hybrid, classic, older].map(offersHybrid), [true, false, false]);
  for (let size = 0; size < hybrid.length; size += 1) assert.equal(offersHybrid(hybrid.subarray(0, size)), null);
  const content = hybrid.subarray(5);
  const record = (part) => Buffer.concat([Buffer.from([22, 3, 1, part.length >> 8, part.length & 255]), part]);
  assert.equal(offersHybrid(Buffer.concat([record(content.subarray(0, 3)), record(content.subarray(3))])), true);
  for (const text of ['GET / HTTP/1.1\r\n\r\n', '\x16\x03\x01\x00\x04\x02\x00\x00\x00']) {
    assert.throws(() => offersHybrid(Buffer.from(text, 'latin1')), undefined, text);
  }
  for (let at = 5; at < hybrid.length; at += 1) {
    const broken = Buffer.from(hybrid);
    broken[at] ^= 0xff;
    try {
      assert.ok([true, false, null].includes(offersHybrid(broken)));
    } catch (err) {
      assert.notEqual(err.name, 'AssertionError');
    }
  }
});

test('noise and half a request do not hold the gateway', needsHybrid, async (t) => {
  const { ask, made, port } = await setUp(t, { headersMs: 300 });
  const closed = (bytes) =>
    new Promise((resolve) => {
      const socket = net.connect(port, '127.0.0.1', () => socket.write(bytes));
      socket.on('error', () => {});
      socket.on('close', resolve);
    });
  await closed('GET / HTTP/1.1\r\n\r\n');
  await closed(Buffer.alloc(70_000, 22));
  const slow = tls.connect({ host: '127.0.0.1', port, ca: made.cert, servername: 'localhost' });
  slow.on('error', () => {});
  let answer = '';
  slow.on('data', (chunk) => (answer += chunk));
  const ended = new Promise((resolve) => slow.once('close', resolve));
  slow.write('GET / HTTP/1.1\r\nHost: localhost\r\n');
  assert.equal((await ask('/')).status, 200);
  await ended;
  assert.match(answer, /^HTTP\/1.1 408 /);
});

test('the command line starts the gateway, reports two numbers and checks an address', needsHybrid, async (t) => {
  const { files } = makeCertificate(t);
  const reports = [];
  const api = http.createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    reports.push({ url: req.url, key: req.headers['x-api-key'], ...JSON.parse(body) });
    res.end('{"success":true,"data":{}}');
  });
  const old = http.createServer((_req, res) => res.end('old'));
  const [apiPort, oldPort] = [await listen(api), await listen(old)];
  const home = path.dirname(files.cert);
  const env = {
    ...process.env,
    HOME: home,
    QUANTASEAL_API_URL: `http://127.0.0.1:${apiPort}`,
    QUANTASEAL_API_KEY: 'qsk_test',
    NODE_EXTRA_CA_CERTS: files.cert,
  };
  const cli = (...args) => spawn(process.execPath, [path.join(__dirname, '../bin/quantaseal.js'), 'gateway', ...args], { env });
  const gateway = cli('start', '--cert', files.cert, '--key', files.key, '--to', `http://127.0.0.1:${oldPort}`, '--listen', '127.0.0.1:0', '--name', 'intranet');
  t.after(() => [api, old].forEach((each) => each.close()));
  t.after(() => gateway.kill());
  let text = '';
  gateway.stderr.on('data', (chunk) => (text += chunk));
  for (let turn = 0; turn < 500 && !/on port \d+/.test(text); turn += 1) await new Promise((r) => setTimeout(r, 10));
  const [, port] = /on port (\d+)/.exec(text);
  const run = (address) =>
    new Promise((resolve) => {
      const child = cli('check', address);
      let out = '';
      for (const stream of [child.stdout, child.stderr]) stream.on('data', (chunk) => (out += chunk));
      child.on('close', (code) => resolve([code, out]));
    });
  const [code, out] = await run(`https://localhost:${port}`);
  assert.deepEqual([code, out.includes('✅ Quantum-safe key exchange: TLSv1.3 with X25519MLKEM768')], [0, true]);
  assert.equal(out.includes('does not trust'), false);
  assert.equal((await run(`http://localhost:${oldPort}`))[0], 1);
  gateway.kill('SIGTERM');
  await new Promise((resolve) => gateway.once('close', resolve));
  const about = { url: '/api/v2/gateways/report', key: 'qsk_test', name: 'intranet', strict: false };
  const { version } = JSON.parse(fs.readFileSync(path.join(__dirname, '../package.json')));
  assert.deepEqual(reports, [
    { ...about, version, quantum_safe: 0, other: 0 },
    { ...about, version, quantum_safe: 1, other: 0 },
  ]);
  assert.deepEqual(readListen('8443'), { host: undefined, port: 8443 });
  assert.deepEqual(readListen('[::1]:443'), { host: '::1', port: 443 });
  assert.throws(() => readListen('99999'));
});
