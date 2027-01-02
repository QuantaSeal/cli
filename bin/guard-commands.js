const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { createGuard, guardServer } = require('./guard');
const format = require('./guard-format');
const { vaultKeyId } = require('./private-vault');

const PORT = 8621;
const LOCAL = ['127.0.0.1', '::1', 'localhost'];

/** Text from agents and systems must not be able to draw on the terminal. */
const plain = (text) => String(text).replace(/[\p{C}\u2028\u2029]/gu, '?');

function caller(apiRequest) {
  return async (method, target, body) => {
    const res = await apiRequest(method, target, body);
    if (res.status < 400) return res.data?.data;
    const message = res.data?.error?.message || res.data?.detail || `HTTP ${res.status}`;
    throw Object.assign(new Error(String(message)), { status: res.status });
  };
}

async function requireAccountKey(call, vaultKey) {
  const { key_id: keyId } = await call('GET', '/api/v2/vault/private');
  if (keyId !== vaultKeyId(vaultKey)) throw new Error('The vault key on this computer is not the one of this account.');
}

function tlsFiles(args, { getArg }, host) {
  const [cert, key] = ['--cert', '--key'].map((flag) => getArg(args, flag));
  if (cert && key) return { cert: fs.readFileSync(cert), key: fs.readFileSync(key) };
  if (LOCAL.includes(host)) return null;
  throw new Error('Other computers may reach the guard over TLS only. Add --cert and --key.');
}

async function start(args, tools) {
  const { vaultKey } = tools.getConfig();
  const call = caller(tools.apiRequest);
  const host = tools.getArg(args, '--host') || LOCAL[0];
  const port = parseInt(tools.getArg(args, '--port') || PORT, 10);
  const tls = tlsFiles(args, tools, host);
  await requireAccountKey(call, vaultKey);
  const guard = createGuard({
    call,
    vaultKey,
    open: tools.open,
    memoryFile: path.join(tools.folder, 'guard.json'),
    log: (line) => console.log(JSON.stringify(line)),
  });
  const agents = await guard.agents.list();
  const server = guardServer(guard, tls);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  const address = `${tls ? 'https' : 'http'}://${host.includes(':') ? `[${host}]` : host}:${server.address().port}`;
  console.error(`✅ Agent Guard is working on ${address} for ${agents.length} agent(s)`);
  console.error(`   AI apps connect to ${address}/mcp with the token of their agent.`);
  console.error('   This computer holds your vault key. Run the AI agents as another user or on another computer.');
  const stop = async () => {
    server.close();
    await guard.close();
    process.exit(0);
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
}

async function openAgents(call, vaultKey) {
  const rows = await call('GET', '/api/v2/guard/agents');
  return rows.map((row) => {
    try {
      return { ...row, name: plain(format.openPolicy(vaultKey, row).name) };
    } catch (err) {
      return { ...row, name: `(${err.message})` };
    }
  });
}

async function agents(_args, call, vaultKey) {
  const all = await openAgents(call, vaultKey);
  if (all.length === 0) console.log('No agent yet. Add one in the web console under Agent Guard.');
  for (const { id, name, stopped_at: stopped } of all) console.log(`${id}  ${stopped ? 'stopped' : 'working'}  ${name}`);
}

async function stopAgents(args, call, vaultKey) {
  const all = await openAgents(call, vaultKey);
  const chosen = args.includes('--all') ? all : all.filter(({ id }) => id === args[1]);
  if (chosen.length === 0) throw new Error('Usage: quantaseal guard stop <agent-id|--all>');
  for (const { id, name } of chosen) {
    await call('POST', `/api/v2/guard/agents/${id}/stop`);
    console.log(`✅ ${name} is stopped. A running guard follows within 5 seconds.`);
  }
}

async function approvals(_args, call, vaultKey) {
  const names = Object.fromEntries((await openAgents(call, vaultKey)).map(({ id, name }) => [id, name]));
  const rows = await call('GET', '/api/v2/guard/approvals?waiting=true');
  if (rows.length === 0) console.log('Nothing waits for a person.');
  for (const row of rows) {
    const { method, address, path: target } = format.openRequest(vaultKey, row);
    console.log(`${row.created_at}  ${names[row.agent_id]}  ${method} ${plain(address + target)}`);
  }
  if (rows.length > 0) console.log('Approve or refuse them in the web console under Agent Guard.');
}

async function activity(args, call, vaultKey, { getArg }) {
  const most = parseInt(getArg(args, '--limit') || '20', 10);
  const names = Object.fromEntries((await openAgents(call, vaultKey)).map(({ id, name }) => [id, name]));
  const batches = await call('GET', '/api/v2/guard/activity?limit=50');
  const lines = batches.flatMap((batch) =>
    format.openActivity(vaultKey, batch).map((line) => ({ ...line, agent: names[batch.agent_id] || 'removed agent' }))
  );
  lines.sort((a, b) => b.time.localeCompare(a.time));
  if (lines.length === 0) console.log('No activity yet.');
  for (const { time, agent, method, path: target, result, status, reason } of lines.slice(0, most)) {
    console.log(`${time}  ${agent}  ${result}  ${method} ${plain(target)}  ${status || plain(reason || '')}`);
  }
}

const COMMANDS = { agents, stop: stopAgents, approvals, activity };

async function run(args, tools) {
  if (args[0] === 'start') return start(args, tools);
  if (!Object.hasOwn(COMMANDS, String(args[0]))) {
    throw new Error('Usage: quantaseal guard <start|agents|stop|approvals|activity|mcp>');
  }
  return COMMANDS[args[0]](args, caller(tools.apiRequest), tools.getConfig().vaultKey, tools);
}

/** Passes MCP messages from an AI app to a running guard, so that the app needs no network settings. */
async function bridge() {
  const token = process.env.QUANTASEAL_AGENT_TOKEN;
  if (!token) throw new Error('Set QUANTASEAL_AGENT_TOKEN to the token of the agent.');
  const url = new URL('/mcp', process.env.QUANTASEAL_GUARD_URL || `http://${LOCAL[0]}:${PORT}`);
  if (url.protocol !== 'https:' && !LOCAL.includes(url.hostname.replace(/^\[|\]$/g, ''))) {
    throw new Error('A guard on another computer needs an https:// address.');
  }
  const pass = async (line) => {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      return { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'This is not JSON.' } };
    }
    const asked = message.params?._meta?.['io.modelcontextprotocol/protocolVersion'];
    const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
    if (asked) {
      headers['mcp-protocol-version'] = String(asked);
      headers['mcp-method'] = String(message.method);
      if (message.params?.name) headers['mcp-name'] = String(message.params.name);
    }
    try {
      const res = await fetch(url, { method: 'POST', headers, body: line });
      const text = await res.text();
      const answer = text && JSON.parse(text);
      if (!answer || answer.jsonrpc) return answer;
      return { jsonrpc: '2.0', id: message.id, error: { code: -32000, message: answer.error.message } };
    } catch {
      const error = { code: -32000, message: 'The guard does not answer. Start it with: quantaseal guard start' };
      return { jsonrpc: '2.0', id: message.id, error };
    }
  };
  const waiting = [];
  for await (const line of readline.createInterface({ input: process.stdin })) {
    if (!line.trim()) continue;
    const answered = pass(line).then((answer) => {
      if (answer && answer.id !== undefined) process.stdout.write(`${JSON.stringify(answer)}\n`);
    });
    waiting.push(answered);
  }
  await Promise.all(waiting);
}

module.exports = { bridge, run };
