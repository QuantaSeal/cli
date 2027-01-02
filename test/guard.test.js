const assert = require('node:assert');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { Readable } = require('node:stream');
const test = require('node:test');
const zlib = require('node:zlib');
const { remover } = require('../bin/guard-answer');
const format = require('../bin/guard-format');
const { PAYMENTS, SECRET, setUp, until } = require('./support/fake-account');

const READ = { decide: 'allow', methods: ['GET'], paths: ['/v1'] };
const REFUND = { decide: 'ask', methods: ['POST'], paths: ['/v1/refunds'] };
const messageOf = async (res) => (await res.json()).error.message;

test('reads freely, asks a person for a refund, and never shows the login', async (t) => {
  const { account, log, pay, seen, use } = await setUp(t);
  const agent = account.addAgent([READ, REFUND]);
  assert.equal((await use(agent, '/v1/customers?limit=1')).status, 200);
  assert.equal(seen[0].headers.authorization, `Bearer ${SECRET}`);

  const asked = pay(agent, '/v1/refunds', { charge: 'ch_1', amount: 9000 }, { 'x-quantaseal-reason': 'Order 7 was lost' });
  await until(() => account.approvals.size === 1);
  assert.equal(seen.length, 1);
  const shown = account.answer('approved');
  assert.deepEqual(
    [shown.method, shown.address + shown.path, shown.body, shown.reason, shown.name],
    ['POST', 'https://payments.example/v1/refunds', '{"charge":"ch_1","amount":9000}', 'Order 7 was lost', 'Payments']
  );
  const res = await asked;
  assert.deepEqual([res.status, await res.json()], [200, { done: 2 }]);
  const [approval] = [...account.approvals.values()];
  assert.equal(res.headers.get('x-quantaseal-approval'), approval.id);
  assert.deepEqual([seen[1].body, seen[1].headers['content-type']], [shown.body, 'application/json']);
  await until(() => approval.outcome);
  assert.deepEqual([approval.outcome, approval.outcome_status], ['sent', 200]);
  assert.equal(JSON.stringify(log).includes(SECRET), false);
  assert.equal(JSON.stringify(log).includes('/v1/'), false);
});

test('a refused request is never sent, and a second answer changes nothing', async (t) => {
  const { account, pay, seen, use } = await setUp(t, { holdMs: 20 });
  const agent = account.addAgent([REFUND]);
  const waiting = await pay(agent, '/v1/refunds', { amount: 1 });
  assert.equal(waiting.status, 202);
  const { check, approval } = await waiting.json();
  assert.equal(check, `/approvals/${approval}`);
  account.answer('refused');
  await until(async () => (await use(agent, check)).status === 403);
  account.answer('approved');
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(seen.length, 0);
});

test('an approved request is sent once, also when the agent asks often or repeats itself', async (t) => {
  const { account, pay, seen, use } = await setUp(t, { holdMs: 20 });
  const agent = account.addAgent([REFUND]);
  const first = await (await pay(agent, '/v1/refunds', { amount: 1 })).json();
  const again = await (await pay(agent, '/v1/refunds', { amount: 1 })).json();
  assert.equal(again.approval, first.approval);
  account.answer('approved');
  await until(() => seen.length === 1);
  const results = await Promise.all([1, 2, 3].map(() => use(agent, first.check)));
  assert.deepEqual(results.map(({ status }) => status), [200, 200, 200]);
  assert.equal(seen.length, 1);
});

test('the server cannot invent, swap or replay an approval', async (t) => {
  const { account, pay, seen, use } = await setUp(t, { holdMs: 20 });
  const agent = account.addAgent([REFUND]);
  const small = await (await pay(agent, '/v1/refunds', { amount: 1 })).json();
  const large = await (await pay(agent, '/v1/refunds', { amount: 999999 })).json();
  const other = await (await pay(agent, '/v1/refunds', { amount: 5 })).json();
  account.answer('approved', small.approval);
  account.approvals.get(large.approval).proof = account.approvals.get(small.approval).proof;
  account.approvals.get(large.approval).state = 'approved';
  account.answer('refused', other.approval);
  account.approvals.get(other.approval).state = 'approved';
  await until(() => seen.length === 1);
  for (const { check } of [large, other]) {
    await until(async () => (await use(agent, check)).status === 502);
  }
  assert.deepEqual(seen.map(({ body }) => body), ['{"amount":1}']);
});

test('stopping an agent ends its access and everything that was approved but not sent', async (t) => {
  const { account, pay, seen, use } = await setUp(t, { holdMs: 20 });
  const agent = account.addAgent([READ, REFUND]);
  const { check } = await (await pay(agent, '/v1/refunds', { amount: 1 })).json();
  account.agents[0].stopped_at = '2027-01-02T00:00:00Z';
  account.answer('approved');
  await until(async () => (await use(agent, check)).status === 403);
  assert.equal(await messageOf(await use(agent, '/v1/customers')), 'This agent is stopped.');
  assert.equal(seen.length, 0);
});

test('an approval does not outlive a change of the rules or of the address', async (t) => {
  const { account, pay, seen, system, use } = await setUp(t, { holdMs: 20 });
  const agent = account.addAgent([REFUND]);
  const first = await (await pay(agent, '/v1/refunds', { amount: 1 })).json();
  const rule = system.rule;
  system.rule = { ...rule, address: 'https://other.example' };
  account.answer('approved');
  await until(async () => (await use(agent, first.check)).status === 403);
  system.rule = rule;
  const second = await (await pay(agent, '/v1/refunds', { amount: 2 })).json();
  const policy = { ...agent.policy, access: [] };
  Object.assign(account.agents[0], { revision: 2, policy: format.sealPolicy(account.vaultKey, agent.id, 2, policy) });
  account.answer('approved');
  await until(async () => (await use(agent, second.check)).status === 403);
  assert.equal(seen.length, 0);
});

test('older rules, a hidden stop and rules of another agent are noticed after a restart', async (t) => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-'));
  const memoryFile = path.join(folder, 'guard.json');
  t.after(() => fs.rmSync(folder, { recursive: true }));
  const start = (before) =>
    setUp(t, { memoryFile }).then((made) => {
      if (before) Object.assign(made.account, { agents: before.agents });
      return made;
    });
  const one = await start();
  const agent = one.account.addAgent([READ]);
  const [row] = one.account.agents;
  const old = { ...row };
  const save = (revision, policy) => format.sealPolicy(one.account.vaultKey, agent.id, revision, policy);
  Object.assign(row, { revision: 2, policy: save(2, { ...agent.policy, per_hour: 5 }) });
  assert.equal((await one.use(agent, '/v1/a')).status, 200);

  const { createAgents, createMemory } = require('../bin/guard-state');
  const check = async (rows) => {
    const agents = createAgents({
      api: async () => rows,
      vaultKey: one.account.vaultKey,
      memory: createMemory(memoryFile),
    });
    return agents.byToken(agent.token).then(
      () => 'usable',
      (err) => err.message
    );
  };
  assert.equal(await check([row]), 'usable');
  const notOffered = 'Send the token of an agent: Authorization: Bearer qsag_...';
  assert.equal(await check([old]), notOffered);
  assert.equal(await check([{ ...row, revision: 3 }]), notOffered);
  assert.equal(await check([{ ...row, id: PAYMENTS }]), notOffered);
  assert.equal(await check([{ ...row, stopped_at: 'now' }]), 'This agent is stopped.');
  assert.equal(await check([row]), 'This agent is stopped.');
  const again = { ...row, revision: 3, policy: save(3, agent.policy) };
  assert.equal(await check([again]), 'usable');
});

test('limits: amount, count a day and requests an hour', async (t) => {
  const { account, pay, seen, use } = await setUp(t, { holdMs: 20 });
  const refunds = { decide: 'allow', methods: ['POST'], paths: ['/v1/refunds'] };
  const limited = account.addAgent([{ ...refunds, up_to: { field: 'amount', value: 50 }, per_day: 2 }]);
  const statuses = [];
  for (const amount of [50, 51, 10, 10]) statuses.push((await pay(limited, '/v1/refunds', { amount })).status);
  assert.deepEqual(statuses, [200, 202, 200, 202]);
  assert.equal(seen.length, 2);

  const slow = account.addAgent([READ], { per_hour: 1 });
  await new Promise((resolve) => setTimeout(resolve, 5_100));
  assert.equal((await use(slow, '/v1/a')).status, 200);
  assert.equal((await use(slow, '/v1/a')).status, 429);
});

test('everything outside the rules is refused and recorded', async (t) => {
  const { account, guard, pay, seen, url, use } = await setUp(t);
  const agent = account.addAgent([READ, { decide: 'refuse', methods: ['GET'], paths: ['/v1/keys'] }]);
  const attempts = [
    () => use(agent, '/v1/keys'),
    () => use(agent, '/v1/%6beys/1'),
    () => use(agent, '/v2/customers'),
    () => pay(agent, '/v1/customers', {}),
    () => use(agent, `/00000000-0000-4000-8000-000000000002/v1/a`),
  ];
  for (const attempt of attempts) assert.equal((await attempt()).status, 403);
  assert.equal((await use({ token: format.newAgentToken() }, '/v1/a')).status, 401);
  assert.equal((await use(agent, '/v1/a', { headers: { origin: 'https://evil.example' } })).status, 403);
  assert.equal((await fetch(url)).status, 404);
  assert.equal(seen.length, 0);
  await guard.close();
  assert.deepEqual(account.activity.map(({ result }) => result), Array(5).fill('refused'));
  assert.deepEqual([account.activity[1].path, account.activity[1].method], ['/v1/%6beys/1', 'GET']);
});

test('without rules from the account or a place to record, nothing is sent', async (t) => {
  const { account, seen, use } = await setUp(t);
  const agent = account.addAgent([READ]);
  account.isDown = true;
  assert.equal((await use(agent, '/v1/a')).status, 503);
  const { createRecorder } = require('../bin/guard-state');
  const recorder = createRecorder({
    api: async () => {
      throw new Error('down');
    },
    vaultKey: account.vaultKey,
    log: () => {},
  });
  recorder.requireRoom();
  recorder.record(agent.id, { time: new Date(Date.now() - 121_000).toISOString() });
  await recorder.flush();
  assert.throws(() => recorder.requireRoom(), { status: 503 });
  assert.equal(seen.length, 0);
});

test('what cannot be shown to a person is refused', async (t) => {
  const { account, seen, use } = await setUp(t);
  const agent = account.addAgent([REFUND]);
  const send = (body, headers) => use(agent, '/v1/refunds', { method: 'POST', body, headers });
  assert.equal((await send('x'.repeat(32_769))).status, 413);
  assert.equal((await send(Buffer.from([0xff, 0xfe]))).status, 413);
  assert.equal((await send(zlib.gzipSync('{}'), { 'content-encoding': 'gzip' })).status, 413);
  assert.deepEqual([account.approvals.size, seen.length], [0, 0]);
});

test('a target that repeats the login does not give it to the agent', async (t) => {
  const echo = (req, res) => {
    res.setHeader('x-echo', req.headers.authorization);
    const text = JSON.stringify({ sent: req.headers.authorization, user: 'finance@example.com' });
    const packed = req.url.endsWith('gzip');
    if (packed) res.setHeader('content-encoding', 'gzip');
    if (req.url.endsWith('odd')) res.setHeader('content-encoding', 'zstd');
    res.end(packed ? zlib.gzipSync(text) : text);
  };
  const { account, use } = await setUp(t, { answer: echo });
  const agent = account.addAgent([READ]);
  for (const target of ['/v1/echo', '/v1/gzip']) {
    const res = await use(agent, target);
    const text = await res.text();
    assert.equal(text, '{"sent":"Bearer [removed by QuantaSeal Agent Guard]","user":"finance@example.com"}');
    assert.equal(res.headers.get('x-echo').includes(SECRET), false);
  }
  assert.equal((await use(agent, '/v1/odd')).status, 502);
  assert.equal((await use(agent, '/v1/echo', { method: 'HEAD' })).status, 200);
});

test('the login is found wherever the answer is cut', async () => {
  const text = `aa${SECRET}bb${SECRET.slice(0, 9)}cc${SECRET}${SECRET}sk_live`;
  for (let size = 1; size <= text.length; size += 1) {
    const pieces = text.match(new RegExp(`.{1,${size}}`, 'g')).map((each) => Buffer.from(each));
    let out = '';
    for await (const chunk of Readable.from(pieces).pipe(remover([SECRET, 'short']))) out += chunk;
    const gone = '[removed by QuantaSeal Agent Guard]';
    assert.equal(out, `aa${gone}bb${SECRET.slice(0, 9)}cc${gone}${gone}sk_live`, `pieces of ${size}`);
  }
});

const rpc = (method, params = {}, id = 1) => ({ jsonrpc: '2.0', id, method, params });

test('AI apps of both MCP generations can list, send and check', async (t) => {
  const { account, seen, use } = await setUp(t, { holdMs: 20 });
  const agent = account.addAgent([READ, REFUND]);
  const post = (body, headers = {}) =>
    use(agent, '/mcp', { method: 'POST', body: JSON.stringify(body), headers });
  const ask = async (...given) => (await post(...given)).json();
  const hello = await ask(rpc('initialize', { protocolVersion: '2025-06-18' }));
  assert.equal(hello.result.protocolVersion, '2025-06-18');
  assert.equal((await post({ jsonrpc: '2.0', method: 'notifications/initialized' })).status, 202);
  const { result: list } = await ask(rpc('tools/list'));
  assert.deepEqual(list.tools.map(({ name }) => name), ['list_access', 'send_request', 'check_approval']);

  const tool = async (name, given) => {
    const { result } = await ask(rpc('tools/call', { name, arguments: given }));
    const [{ text }] = result.content;
    return result.isError ? text : JSON.parse(text);
  };
  const { systems } = await tool('list_access', {});
  assert.deepEqual([systems[0].name, systems[0].address], ['Payments', 'https://payments.example']);
  const read = await tool('send_request', { system: PAYMENTS, method: 'GET', path: '/v1/customers?limit=2' });
  assert.deepEqual([read.status, seen[0].url], [200, '/v1/customers?limit=2']);
  const refund = { system: PAYMENTS, method: 'POST', path: '/v1/refunds', body: '{"amount":1}', reason: 'Lost' };
  const waiting = await tool('send_request', refund);
  assert.equal(waiting.state, 'waiting');
  assert.equal(account.answer('approved').reason, 'Lost');
  await until(() => seen.length === 2);
  assert.equal((await tool('check_approval', { approval: waiting.approval })).status, 200);
  assert.match(await tool('send_request', { ...refund, path: '/v1/keys' }), /do not allow/);
  assert.match(await tool('send_request', { ...refund, path: '//evil.example/v1' }), /does not allow/);

  const version = '2026-07-28';
  const _meta = { 'io.modelcontextprotocol/protocolVersion': version };
  const headers = { 'mcp-protocol-version': version, 'mcp-method': 'tools/call', 'mcp-name': 'list_access' };
  const modern = await ask(rpc('tools/call', { name: 'list_access', _meta }), headers);
  assert.equal(modern.result.resultType, 'complete');
  const mismatch = await post(rpc('tools/call', { name: 'send_request', _meta }), headers);
  assert.deepEqual([mismatch.status, (await mismatch.json()).error.code], [400, -32020]);
  const future = { 'io.modelcontextprotocol/protocolVersion': '2099-01-01' };
  assert.equal((await ask(rpc('server/discover', { _meta: future }))).error.code, -32022);
  const found = await ask(rpc('server/discover', { _meta }), { ...headers, 'mcp-method': 'server/discover' });
  assert.equal(found.result.supportedVersions[0], version);
  assert.equal((await ask(rpc('resources/list'))).error.code, -32601);
  assert.equal((await use(agent, '/mcp')).status, 405);
});

test('another agent cannot see the answer to a request', async (t) => {
  const { account, pay, use } = await setUp(t, { holdMs: 20 });
  const [one, two] = [account.addAgent([REFUND]), account.addAgent([REFUND])];
  const { check } = await (await pay(one, '/v1/refunds', { amount: 1 })).json();
  assert.equal((await use(two, check)).status, 404);
  assert.equal((await use(one, check)).status, 202);
});

test('the bridge passes messages of an AI app to the guard', async (t) => {
  const { account, url } = await setUp(t);
  const agent = account.addAgent([READ]);
  const bridge = (env) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, [path.join(__dirname, '../bin/quantaseal.js'), 'guard', 'mcp'], {
        env: { ...process.env, QUANTASEAL_AGENT_TOKEN: agent.token, ...env },
      });
      let out = '';
      child.stdout.on('data', (chunk) => (out += chunk));
      child.stderr.on('data', (chunk) => (out += chunk));
      child.on('close', () => resolve(out));
      child.stdin.end(
        [rpc('initialize'), { jsonrpc: '2.0', method: 'notifications/initialized' }, rpc('ping', {}, 2)]
          .map((each) => JSON.stringify(each))
          .join('\n')
      );
    });
  const lines = (await bridge({ QUANTASEAL_GUARD_URL: url })).trim().split('\n').map((line) => JSON.parse(line));
  assert.deepEqual(lines.map(({ id }) => id).sort(), [1, 2]);
  const free = http.createServer();
  await new Promise((resolve) => free.listen(0, resolve));
  const nobody = `http://127.0.0.1:${free.address().port}`;
  await new Promise((resolve) => free.close(resolve));
  assert.match(await bridge({ QUANTASEAL_GUARD_URL: nobody }), /quantaseal guard start/);
  assert.match(await bridge({ QUANTASEAL_GUARD_URL: 'http://guard.example' }), /needs an https/);
});
