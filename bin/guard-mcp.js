const { Refused } = require('./connector');
const { collect } = require('./guard-answer');
const { version } = require('../package.json');

const MODERN = '2026-07-28';
const EARLIER = ['2025-11-25', '2025-06-18', '2025-03-26'];
const MESSAGE_BYTES = 1_048_576;
const ANSWER_BYTES = 200_000;
const META = 'io.modelcontextprotocol';
const SERVER = { name: 'quantaseal-agent-guard', version };
const INSTRUCTIONS =
  'You reach business systems through this guard. You never receive a password or key, and you do not need one. ' +
  'Call list_access first. Some requests wait for a person: tell your user, then use check_approval. ' +
  'If something is refused, say so and stop. Do not look for another way around it.';

const text = (description) => ({ type: 'string', description });

const TOOLS = [
  {
    name: 'list_access',
    description: 'List the systems you may use, and for each what is allowed, what a person must approve and what is refused.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'send_request',
    description:
      'Send one HTTPS request to a system from list_access. The saved login is added for you. ' +
      'If a person must approve it, you get an approval id: the request is sent once they approve.',
    inputSchema: {
      type: 'object',
      properties: {
        system: text('The system id from list_access'),
        method: { type: 'string', enum: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'] },
        path: text('Path with an optional query, such as /v1/customers?limit=5'),
        body: text('Request body as text. Leave out for none'),
        content_type: text('Kind of the body. Default: application/json'),
        idempotency_key: text('Passed on as the Idempotency-Key header'),
        reason: text('Why you want this, in one sentence. The person who approves reads it'),
      },
      required: ['system', 'method', 'path'],
      additionalProperties: false,
    },
    annotations: { destructiveHint: true, openWorldHint: true },
  },
  {
    name: 'check_approval',
    description: 'Get the result of a request that waits for a person. Waits up to 25 seconds for the answer.',
    inputSchema: {
      type: 'object',
      properties: { approval: text('The approval id from send_request') },
      required: ['approval'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
];

const waitingNote = ({ id }) => ({
  approval: id,
  state: 'waiting',
  check: `/approvals/${id}`,
  message: 'A person must approve this request. It is sent once they do. Ask for the result with the approval id.',
});

async function readable({ status, headers, body }) {
  const bytes = Buffer.isBuffer(body) ? body : await collect(body, ANSWER_BYTES);
  if (!bytes) body.destroy();
  const isShort = bytes && bytes.length <= ANSWER_BYTES;
  const content = isShort ? bytes.toString('utf8') : 'The answer is too long for a tool result. Ask for less at a time.';
  return { status, content_type: headers['content-type'] || null, body: content };
}

const resultOf = async (guard, { answer, approval }) => {
  const settled = answer || (await guard.settled(approval));
  return settled ? readable(settled) : waitingNote(approval);
};

const CALLS = {
  list_access: (guard, token) => guard.accessOf(token),
  async check_approval(guard, token, { approval }) {
    return resultOf(guard, { approval: await guard.approvalOf(token, approval) });
  },
  async send_request(guard, token, given) {
    const { system, method, path, body, content_type: kind, idempotency_key: once, reason } = given;
    const [, target, query = ''] = /^(\/[^?#\s]*)(\?[^#\s]*)?$/.exec(String(path)) || [];
    if (!target) throw new Refused(400, 'The path starts with / and holds no spaces or #.');
    if (body !== undefined && typeof body !== 'string') throw new Refused(400, 'The body must be text.');
    const headers = { accept: '*/*', 'user-agent': `quantaseal-agent-guard/${version}` };
    if (body !== undefined) headers['content-type'] = String(kind || 'application/json');
    if (once !== undefined) headers['idempotency-key'] = String(once);
    if (Object.values(headers).some((value) => /[^\x20-\x7e]/.test(value))) {
      throw new Refused(400, 'content_type and idempotency_key take plain characters only.');
    }
    const call = {
      entry: String(system).toLowerCase(),
      method: String(method),
      path: target,
      query,
      headers,
      body: Buffer.from(body || ''),
      reason,
    };
    return resultOf(guard, await guard.submit(token, call));
  },
};

async function callTool(guard, token, { name, arguments: given = {} }) {
  const shown = (content, isError) => ({ content: [{ type: 'text', text: content }], isError });
  try {
    return shown(JSON.stringify(await CALLS[name](guard, token, given), null, 2), false);
  } catch (err) {
    if (!(err instanceof Refused)) return shown('The request could not be sent.', true);
    if (err.status === 401) throw err;
    return shown(err.message, true);
  }
}

class RpcError extends Error {
  constructor(status, code, message, data) {
    super(message);
    Object.assign(this, { status, code, data });
  }
}

const METHODS = {
  initialize: (_guard, _token, { protocolVersion: asked }) => ({
    protocolVersion: EARLIER.includes(asked) ? asked : EARLIER[0],
    capabilities: { tools: {} },
    serverInfo: SERVER,
    instructions: INSTRUCTIONS,
  }),
  'server/discover': () => ({
    supportedVersions: [MODERN, ...EARLIER],
    capabilities: { tools: {} },
    instructions: INSTRUCTIONS,
    ttlMs: 3_600_000,
    cacheScope: 'public',
  }),
  ping: () => ({}),
  'tools/list': () => ({ tools: TOOLS, ttlMs: 3_600_000, cacheScope: 'public' }),
  'tools/call'(guard, token, params) {
    if (!Object.hasOwn(CALLS, String(params.name))) throw new RpcError(400, -32602, 'There is no such tool.');
    return callTool(guard, token, params);
  },
};

/** Clients of 2026-07-28 and later state their version in every request and repeat it in the headers. */
function requireSameVersion(headers, { method, params = {} }) {
  const asked = params._meta?.[`${META}/protocolVersion`];
  if (asked === undefined) return false;
  if (asked !== MODERN) {
    const data = { supported: [MODERN, ...EARLIER], requested: String(asked) };
    throw new RpcError(400, -32022, 'Unsupported protocol version', data);
  }
  const isSame =
    headers['mcp-protocol-version'] === asked &&
    headers['mcp-method'] === method &&
    (method !== 'tools/call' || headers['mcp-name'] === params.name);
  if (!isSame) throw new RpcError(400, -32020, 'The MCP headers do not match the request.');
  return true;
}

async function answerRpc(guard, token, headers, message) {
  const isModern = requireSameVersion(headers, message);
  if (!Object.hasOwn(METHODS, String(message.method))) {
    throw new RpcError(isModern ? 404 : 200, -32601, 'Method not found');
  }
  const result = await METHODS[message.method](guard, token, message.params || {});
  return isModern
    ? { resultType: 'complete', ...result, _meta: { [`${META}/serverInfo`]: SERVER } }
    : result;
}

/** MCP over HTTP without sessions: one JSON answer for every request. */
async function answerMcp(guard, token, req, res) {
  if (req.method !== 'POST') {
    res.writeHead(405, { allow: 'POST' }).end();
    return;
  }
  await guard.agents.byToken(token);
  const raw = await collect(req, MESSAGE_BYTES);
  if (!raw) throw new Refused(413, 'The message is too long.');
  const reply = (status, body) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', ...body }));
  };
  let message;
  try {
    message = JSON.parse(raw);
  } catch {
    reply(400, { id: null, error: { code: -32700, message: 'This is not JSON.' } });
    return;
  }
  if (typeof message !== 'object' || message === null || Array.isArray(message)) {
    reply(400, { id: null, error: { code: -32600, message: 'Send one request at a time.' } });
    return;
  }
  if (message.id === undefined) {
    res.writeHead(202).end();
    return;
  }
  const { id } = message;
  try {
    reply(200, { id, result: await answerRpc(guard, token, req.headers, message) });
  } catch (err) {
    if (!(err instanceof RpcError)) throw err;
    const { code, message: text, data } = err;
    reply(err.status, { id, error: { code, message: text, ...(data && { data }) } });
  }
}

module.exports = { TOOLS, answerMcp, waitingNote };
