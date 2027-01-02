const crypto = require('crypto');
const http = require('http');
const https = require('https');
const { pipeline } = require('stream');
const { setTimeout: pause } = require('timers/promises');
const {
  LOCAL_PATH,
  Refused,
  createSender,
  isPlain,
  pathAllowed,
  sendError,
  untilClosed,
} = require('./connector');
const { collect, readableText, safeAnswer } = require('./guard-answer');
const format = require('./guard-format');
const { answerMcp, waitingNote } = require('./guard-mcp');
const { isWithin, matching } = require('./guard-rules');
const { createAgents, createMemory, createRecorder, createUsage } = require('./guard-state');
const { writeProof } = require('./private-vault');

const KEPT_BYTES = 5_242_880;
const HOLD_MS = 25_000;
const HOUR_MS = 3_600_000;
const APPROVAL_PATH = /^\/approvals\/([0-9a-f-]{36})$/i;

const shownHeaders = (headers, rule) =>
  ['accept', 'accept-language', 'content-type', 'idempotency-key', 'if-match', 'if-none-match', ...rule.forward]
    .filter((name) => name in headers)
    .map((name) => [name, String(headers[name])]);

function createGuard({ call: send, vaultKey, open, request, memoryFile, log = () => {}, holdMs = HOLD_MS, pollMs }) {
  const proof = { write_proof: writeProof(vaultKey) };
  const api = (method, path, body) => send(method, path, body && { ...body, ...proof });
  const memory = createMemory(memoryFile);
  const usage = createUsage(memory);
  const agents = createAgents({ api, vaultKey, memory });
  const recorder = createRecorder({ api, vaultKey, log });
  const sender = createSender({ open, request });
  const asked = new Map();
  const closing = new AbortController();

  async function deliver(call, current) {
    const headers = { ...call.headers, 'accept-encoding': 'identity' };
    const answer = await sender.deliver(call.entry, current, { ...call, path: call.path + call.query, headers });
    return safeAnswer(answer, call.method, sender.hidden(call.entry, current));
  }

  /** The saved login and the rules for this request, or a refusal. */
  async function allowedBy(agent, call) {
    const access = agent.policy.access.find(({ entry }) => entry === call.entry);
    if (!access) throw new Refused(403, 'This agent may not use this system.');
    const current = await sender.system(call.entry);
    const { rule } = current;
    if (!rule) throw new Refused(403, 'This system has no connector rule.');
    if (!rule.methods.includes(call.method)) throw new Refused(403, 'The system does not allow this method.');
    if (!isPlain(call.path) || !pathAllowed(rule.paths, call.path)) {
      throw new Refused(403, 'The system does not allow this path.');
    }
    const rules = matching(access.rules, call.method, call.path);
    if (rules.length === 0 || rules.some(({ decide }) => decide === 'refuse')) {
      throw new Refused(403, 'The rules of this agent do not allow this request.');
    }
    return { current, rules, name: access.name };
  }

  const lineOf = (call) => ({
    entry: call.entry,
    method: call.method,
    path: (call.path + call.query).slice(0, 500),
  });

  async function readAnswer(item) {
    const row = await api('GET', `/api/v2/guard/approvals/${item.id}`);
    if (!['approved', 'refused'].includes(row.state)) return row;
    const { id: approvalId, agentId, digest } = item;
    const proof = format.decisionProof(vaultKey, { approvalId, agentId, digest, decision: row.state });
    const given = Buffer.from(String(row.proof || ''));
    const isReal = given.length === proof.length && crypto.timingSafeEqual(given, Buffer.from(proof));
    return isReal ? row : { state: 'forged' };
  }

  async function sendApproved(item) {
    const { call } = item;
    const agent = await agents.byId(item.agentId);
    const { current } = await allowedBy(agent, call);
    if (current.rule.address !== item.content.address) {
      throw new Refused(403, 'The address of this system was changed after the request.');
    }
    item.isSent = true;
    const answer = await deliver(call, current);
    const body = await collect(answer.body, KEPT_BYTES);
    answer.body.destroy();
    return { ...answer, body: body || Buffer.from('The answer is too large to keep.') };
  }

  async function finish(item, state) {
    const line = { ...lineOf(item.call), approval: item.id };
    if (state !== 'approved') {
      item.state = state;
      recorder.record(item.agentId, { ...line, result: state });
      return;
    }
    let outcome = 'failed';
    try {
      item.answer = await sendApproved(item);
      outcome = 'sent';
    } catch (err) {
      item.error = err instanceof Refused ? err : new Refused(502, 'The request could not be sent.');
      if (item.isSent) outcome = 'sent';
    }
    item.state = 'done';
    const status = item.answer?.status;
    recorder.record(item.agentId, { ...line, result: item.answer ? 'approved' : 'failed', status });
    const report = { outcome, ...(status && { status }) };
    await api('POST', `/api/v2/guard/approvals/${item.id}/outcome`, report).catch((err) =>
      log({ problem: 'The outcome could not be reported.', approval: item.id, reason: err.message })
    );
  }

  const waitTime = (age) => pollMs || (age < 120_000 ? 2_000 : age < 600_000 ? 5_000 : 15_000);

  async function follow(item) {
    const until = item.since + HOUR_MS + 60_000;
    let state = 'waiting';
    while (state === 'waiting') {
      await pause(waitTime(Date.now() - item.since), undefined, { signal: closing.signal, ref: false });
      state = Date.now() > until ? 'expired' : (await readAnswer(item).catch(() => item)).state;
    }
    await finish(item, state);
    setTimeout(() => asked.delete(item.id), HOUR_MS).unref();
  }

  async function ask(agent, call, { current: { rule }, name }, text) {
    const content = {
      entry: call.entry,
      method: call.method,
      address: rule.address,
      path: call.path + call.query,
      headers: shownHeaders(call.headers, rule),
      body: text,
      reason: String(call.reason || '').slice(0, 1_000),
      ...(name && { name }),
    };
    const digest = format.requestDigest(content);
    const isSame = (item) => item.agentId === agent.id && item.digest === digest && item.state === 'waiting';
    const before = [...asked.values()].find(isSame);
    if (before) return before;
    const id = crypto.randomUUID();
    const kept = { ...call, headers: Object.fromEntries(content.headers), body: Buffer.from(text), signal: undefined };
    const item = { id, agentId: agent.id, digest, content, call: kept, state: 'waiting', since: Date.now() };
    asked.set(id, item);
    try {
      const sealed = format.sealRequest(vaultKey, id, agent.id, content);
      await api('POST', '/api/v2/guard/approvals', { id, agent_id: agent.id, request: sealed });
    } catch (err) {
      asked.delete(id);
      const refusal = [409, 429].includes(err.status);
      throw new Refused(refusal ? err.status : 503, refusal ? err.message : 'The guard cannot ask a person now.');
    }
    recorder.record(agent.id, { ...lineOf(call), approval: id, result: 'asked' });
    item.finished = follow(item).catch(() => {});
    return item;
  }

  async function decide(agent, call) {
    const allowed = await allowedBy(agent, call);
    const { current, rules } = allowed;
    const isOver = (rule) => usage.isUsedUp(agent.id, call.entry, rule);
    const mustRead = rules.some((rule) => rule.decide === 'ask' || rule.up_to) || rules.some(isOver);
    const text = mustRead ? await readableText(call) : null;
    const needsPerson = rules.some(
      (rule) => rule.decide === 'ask' || isOver(rule) || (rule.up_to && !isWithin(rule.up_to, { ...call, body: text }))
    );
    if (!needsPerson) {
      usage.countAllowed(agent.id, call.entry, rules);
      return { answer: await deliver(mustRead ? { ...call, body: Buffer.from(text) } : call, current) };
    }
    if (text === null) {
      throw new Refused(413, 'A person must approve this, but it is not text of at most 32 KB that can be shown.');
    }
    return { approval: await ask(agent, call, allowed, text) };
  }

  /** Checks one request of an agent and sends it, asks a person, or refuses. Everything is recorded. */
  async function submit(token, call) {
    const agent = await agents.byToken(token);
    recorder.requireRoom();
    try {
      usage.countRequest(agent);
      const result = await decide(agent, call);
      if (result.answer) {
        recorder.record(agent.id, { ...lineOf(call), result: 'allowed', status: result.answer.status });
      }
      return result;
    } catch (err) {
      const isKnown = err instanceof Refused;
      const result = isKnown && err.status !== 502 ? 'refused' : 'failed';
      recorder.record(agent.id, { ...lineOf(call), result, reason: isKnown ? err.message : 'not sent' });
      throw err;
    }
  }

  /** Waits a little for the person, so that a quick answer needs no second question. */
  async function settled(item) {
    if (item.state === 'waiting') {
      await Promise.race([item.finished, pause(holdMs, undefined, { signal: closing.signal, ref: false }).catch(() => {})]);
    }
    if (item.state === 'waiting') return null;
    if (item.error) throw item.error;
    if (item.answer) return item.answer;
    const messages = {
      refused: [403, 'A person refused this request. Do not try it again in another way.'],
      forged: [502, 'The answer was not made with the vault key of this account. Nothing was sent.'],
      cancelled: [410, 'This request was cancelled because the agent was stopped or removed.'],
      expired: [410, 'Nobody answered within an hour. Nothing was sent.'],
    };
    const [status, message] = messages[item.state];
    throw new Refused(status, message);
  }

  async function approvalOf(token, id) {
    const agent = await agents.byToken(token);
    const item = asked.get(String(id).toLowerCase());
    if (!item || item.agentId !== agent.id) throw new Refused(404, 'This guard knows no such request.');
    return item;
  }

  async function accessOf(token) {
    const agent = await agents.byToken(token);
    const systems = agent.policy.access.map(async ({ entry, name, rules }) => {
      const { rule } = await sender.system(entry).catch(() => ({}));
      return { system: entry, name, address: rule?.address, rules };
    });
    return { agent: agent.policy.name, per_hour: agent.policy.per_hour, systems: await Promise.all(systems) };
  }

  return {
    accessOf,
    agents,
    approvalOf,
    settled,
    submit,
    async close() {
      closing.abort();
      await recorder.flush();
    },
  };
}

function sendJson(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

function sendAnswer(res, { status, headers, body }, approval) {
  res.writeHead(status, { ...headers, ...(approval && { 'x-quantaseal-approval': approval }) });
  if (Buffer.isBuffer(body)) return res.end(body);
  return pipeline(body, res, () => {});
}

/** What agents talk to: plain requests under /<entry-id>/..., and MCP under /mcp. */
function guardHandler(guard) {
  async function handle(req, res) {
    if ('origin' in req.headers) throw new Refused(403, 'Web pages may not use the guard.');
    const token = /^Bearer (qsag_[0-9a-f]{64})$/.exec(req.headers.authorization || '')?.[1] || '';
    const [path] = req.url.split('?');
    if (path === '/mcp') return answerMcp(guard, token, req, res);
    if (path === '/access' && req.method === 'GET') return sendJson(res, 200, await guard.accessOf(token));
    const known = APPROVAL_PATH.exec(path);
    const [, entry, target = '/', query = ''] = LOCAL_PATH.exec(req.url) || [];
    if (!known && !entry) throw new Refused(404, 'Use /<system-id>/<path>, /access, /approvals/<id> or /mcp.');
    const result = known
      ? { approval: await guard.approvalOf(token, known[1]) }
      : await guard.submit(token, {
          entry: entry.toLowerCase(),
          method: req.method,
          path: target,
          query,
          headers: req.headers,
          body: req,
          reason: req.headers['x-quantaseal-reason'],
          signal: untilClosed(res),
        });
    if (result.answer) return sendAnswer(res, result.answer);
    const answer = await guard.settled(result.approval);
    return answer ? sendAnswer(res, answer, result.approval.id) : sendJson(res, 202, waitingNote(result.approval));
  }
  return (req, res) => {
    handle(req, res).catch((err) => sendError(res, err));
  };
}

const guardServer = (guard, tls) =>
  tls ? https.createServer({ ...tls, minVersion: 'TLSv1.3' }, guardHandler(guard)) : http.createServer(guardHandler(guard));

module.exports = { createGuard, guardServer };
