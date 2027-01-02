const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { Refused } = require('./connector');
const format = require('./guard-format');
const { isPolicy } = require('./guard-rules');

const FRESH_MS = 5_000;
const FLUSH_MS = 5_000;
const BATCH = 200;
const UNSAVED_MS = 120_000;
const UNSAVED_LINES = 2_000;

/** What must survive a restart: the newest rules seen, who was stopped, and today's counts. */
function createMemory(file) {
  let data = { agents: {} };
  if (file && fs.existsSync(file)) data = JSON.parse(fs.readFileSync(file, 'utf8'));
  const of = (id) => (data.agents[id] ??= { revision: 0, stopped: 0, hour: ['', 0], day: ['', {}] });
  function save() {
    if (!file) return;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(`${file}.new`, JSON.stringify(data), { mode: 0o600 });
    fs.renameSync(`${file}.new`, file);
  }
  return { of, save };
}

const ruleKey = (entry, rule) => format.sha256(JSON.stringify([entry, rule])).slice(0, 16);

function createUsage(memory, now = () => new Date()) {
  function today(id) {
    const known = memory.of(id);
    const date = now().toISOString().slice(0, 10);
    if (known.day[0] !== date) known.day = [date, {}];
    return known.day[1];
  }
  return {
    countRequest({ id, policy }) {
      const known = memory.of(id);
      const hour = now().toISOString().slice(0, 13);
      if (known.hour[0] !== hour) known.hour = [hour, 0];
      if (known.hour[1] >= policy.per_hour) {
        throw new Refused(429, `This agent may send ${policy.per_hour} requests an hour.`);
      }
      known.hour[1] += 1;
      memory.save();
    },
    isUsedUp: (id, entry, rule) =>
      rule.per_day !== undefined && (today(id)[ruleKey(entry, rule)] || 0) >= rule.per_day,
    countAllowed(id, entry, rules) {
      const counts = today(id);
      for (const rule of rules.filter((each) => each.per_day !== undefined)) {
        const key = ruleKey(entry, rule);
        counts[key] = (counts[key] || 0) + 1;
      }
      memory.save();
    },
  };
}

/** The agents and their rules, never older than five seconds and never older than what this guard saw before. */
function createAgents({ api, vaultKey, memory }) {
  let known = new Map();
  let loaded = 0;
  let loading = null;

  function read(row) {
    const before = known.get(row.id);
    const seen = memory.of(row.id);
    if (row.stopped_at) seen.stopped = Math.max(seen.stopped, row.revision);
    if (row.revision < seen.revision) return { id: row.id, problem: 'The server returned older rules of this agent.' };
    const isStopped = seen.stopped >= row.revision;
    if (before?.policy && before.revision === row.revision) return { ...before, isStopped };
    try {
      const policy = format.openPolicy(vaultKey, row);
      seen.revision = row.revision;
      if (!isPolicy(policy)) throw new Error('This agent has rules that need a newer version of the guard.');
      return { id: row.id, revision: row.revision, policy, isStopped };
    } catch (err) {
      return { id: row.id, problem: err.message };
    }
  }

  async function load() {
    const rows = await api('GET', '/api/v2/guard/agents');
    known = new Map(rows.map((row) => [row.id, read(row)]));
    memory.save();
    loaded = Date.now();
  }

  async function fresh(maxAge = FRESH_MS) {
    if (Date.now() - loaded < maxAge) return;
    loading ??= load().finally(() => (loading = null));
    try {
      await loading;
    } catch {
      throw new Refused(503, 'The guard cannot check the rules now, so it sends nothing. Try again later.');
    }
  }

  function usable(agent) {
    if (!agent) throw new Refused(401, 'Send the token of an agent: Authorization: Bearer qsag_...');
    if (agent.problem) throw new Refused(403, agent.problem);
    if (agent.isStopped) throw new Refused(403, 'This agent is stopped.');
    return agent;
  }

  return {
    async byToken(token) {
      await fresh();
      const digest = Buffer.from(format.sha256(String(token)), 'hex');
      const isThis = ({ policy }) => policy && crypto.timingSafeEqual(Buffer.from(policy.token, 'hex'), digest);
      return usable([...known.values()].filter(isThis)[0]);
    },
    async byId(id) {
      await fresh(0);
      return usable(known.get(id));
    },
    async list() {
      await fresh(0);
      return [...known.values()];
    },
  };
}

/** Encrypts what agents do and hands it to the account. Without a place to record, nothing may happen. */
function createRecorder({ api, vaultKey, log }) {
  const waiting = new Map();
  let batch = null;
  let working = null;
  let timer = null;

  function next() {
    const [agentId, lines] = [...waiting].find(([, each]) => each.length > 0) || [];
    return agentId && { id: crypto.randomUUID(), agentId, lines: lines.slice(0, BATCH) };
  }

  async function send() {
    for (batch ??= next(); batch; batch = next()) {
      const { id, agentId, lines } = batch;
      await api('POST', '/api/v2/guard/activity', {
        id,
        agent_id: agentId,
        lines: lines.length,
        content: format.sealActivity(vaultKey, id, agentId, lines),
      });
      waiting.get(agentId).splice(0, lines.length);
    }
  }

  function flush() {
    working ??= send()
      .catch((err) => log({ problem: 'The activity could not be stored. Trying again.', reason: err.message }))
      .finally(() => (working = null));
    return working;
  }

  function schedule() {
    timer ??= setTimeout(async () => {
      await flush();
      timer = null;
      if ([...waiting.values()].some((lines) => lines.length > 0)) schedule();
    }, FLUSH_MS).unref();
  }

  return {
    record(agentId, line) {
      const full = { time: new Date().toISOString(), ...line };
      const { path: _path, ...shown } = full;
      log({ agent: agentId, ...shown });
      if (!waiting.has(agentId)) waiting.set(agentId, []);
      waiting.get(agentId).push(full);
      schedule();
    },
    requireRoom() {
      const lines = [...waiting.values()].flat();
      const oldest = Math.min(...lines.map(({ time }) => Date.parse(time)));
      if (lines.length > UNSAVED_LINES || Date.now() - oldest > UNSAVED_MS) {
        throw new Refused(503, 'The guard cannot store what agents do, so it sends nothing. Try again later.');
      }
    },
    flush,
  };
}

module.exports = { createAgents, createMemory, createRecorder, createUsage };
