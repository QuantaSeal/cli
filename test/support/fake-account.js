const crypto = require('node:crypto');
const http = require('node:http');
const { makeRule } = require('../../bin/connector');
const { createGuard, guardServer } = require('../../bin/guard');
const format = require('../../bin/guard-format');
const pv = require('../../bin/private-vault');

const PAYMENTS = '00000000-0000-4000-8000-000000000001';
const SECRET = 'sk_live_very_secret_login';

const listen = (server) =>
  new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));

const refusal = (status, message) => Object.assign(new Error(message), { status });

/** The account as the guard sees it, with a console in which a person can answer. */
class FakeAccount {
  vaultKey = pv.generateVaultKey();
  agents = [];
  approvals = new Map();
  activity = [];
  isDown = false;

  addAgent(rules, changes = {}) {
    const token = format.newAgentToken();
    const access = [{ entry: PAYMENTS, name: 'Payments', rules }];
    const policy = { name: 'Helper', token: format.sha256(token), per_hour: 1000, access, ...changes };
    const id = crypto.randomUUID();
    this.agents.push({ id, revision: 1, policy: format.sealPolicy(this.vaultKey, id, 1, policy), stopped_at: null });
    return { id, token, policy };
  }

  call = async (method, path, body) => {
    if (this.isDown) throw refusal(500, 'down');
    if (body && body.write_proof !== pv.writeProof(this.vaultKey)) throw refusal(403, 'no proof');
    const [, area, id, action] = path.split('?')[0].split('/').slice(3);
    if (area === 'agents') return structuredClone(this.agents);
    if (area === 'activity') {
      this.activity.push(...format.openActivity(this.vaultKey, { ...body }));
      return undefined;
    }
    if (method === 'GET') return { ...this.approvals.get(id) };
    if (action === 'outcome') {
      Object.assign(this.approvals.get(id), { outcome: body.outcome, outcome_status: body.status });
      return undefined;
    }
    this.approvals.set(body.id, { ...body, state: 'waiting' });
    return undefined;
  };

  /** What the console does when a person presses a button. */
  answer(decision, id = [...this.approvals.keys()].at(-1)) {
    const row = this.approvals.get(id);
    const content = format.openRequest(this.vaultKey, row);
    const digest = format.requestDigest(content);
    const proof = format.decisionProof(this.vaultKey, { approvalId: id, agentId: row.agent_id, digest, decision });
    Object.assign(row, { state: decision, proof });
    return content;
  }
}

/** A guard in front of a pretend payment system. */
async function setUp(t, { rule = {}, answer, holdMs = 2_000, memoryFile } = {}) {
  const account = new FakeAccount();
  const seen = [];
  const target = http.createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    seen.push({ method: req.method, url: req.url, headers: req.headers, body });
    if (answer) return answer(req, res);
    res.setHeader('content-type', 'application/json');
    return res.end(JSON.stringify({ done: seen.length }));
  });
  const targetPort = await listen(target);
  const request = (options, done) =>
    http.request({ ...options, protocol: 'http:', hostname: '127.0.0.1', port: targetPort }, done);
  const system = {
    rule: makeRule({
      address: 'https://payments.example',
      methods: ['GET', 'HEAD', 'POST'],
      paths: ['/v1'],
      login: 'bearer',
      forward: [],
      ...rule,
    }),
    secret: { username: 'finance@example.com', token: SECRET },
    revision: 1,
  };
  const log = [];
  const guard = createGuard({
    call: account.call,
    vaultKey: account.vaultKey,
    open: async () => system,
    request,
    memoryFile,
    log: (line) => log.push(line),
    holdMs,
    pollMs: 10,
  });
  const server = guardServer(guard);
  const port = await listen(server);
  t.after(async () => {
    await guard.close();
    for (const each of [server, target]) {
      each.close();
      each.closeAllConnections();
    }
  });
  const url = `http://127.0.0.1:${port}`;
  const use = (agent, path, options = {}) =>
    fetch(path.startsWith('/v') ? `${url}/${PAYMENTS}${path}` : url + path, {
      ...options,
      headers: { authorization: `Bearer ${agent.token}`, ...options.headers },
    });
  const pay = (agent, path, body, headers = {}) =>
    use(agent, path, {
      method: 'POST',
      body: JSON.stringify(body),
      headers: { 'content-type': 'application/json', ...headers },
    });
  return { account, guard, log, pay, seen, system, url, use };
}

async function until(check) {
  for (let turn = 0; turn < 300; turn += 1) {
    if (await check()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error('It did not happen in time.');
}

module.exports = { FakeAccount, PAYMENTS, SECRET, setUp, until };
