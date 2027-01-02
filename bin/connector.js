const crypto = require('crypto');
const http = require('http');
const https = require('https');
const { pipeline } = require('stream');

const OPEN_FOR_MS = 60_000;
const UNDATED_TOKEN_MS = 300_000;
const REPLAY_BYTES = 1_048_576;
const TIMEOUT_MS = 30_000;
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];
const LOGINS = ['bearer', 'basic', 'header', 'oauth2'];
const HEADER_NAME = /^[a-z0-9-]+$/;
const BODILESS = ['GET', 'HEAD', 'DELETE'];
const NOT_SECRET = /^(user(_?name)?|email|client_?id|account(_?id)?|tenant(_?id)?|region|scope|name|type|url|.*_(url|uri))$/i;
const LOCAL_PATH = /^\/([0-9a-f-]{36})(\/[^?#]*)?(\?[^#]*)?$/i;
const HIDDEN_STEP = /\\|%(25)*(2e|2f|5c|00)/i;
const SENT = [
  'accept',
  'accept-encoding',
  'accept-language',
  'content-encoding',
  'content-length',
  'content-type',
  'idempotency-key',
  'if-match',
  'if-modified-since',
  'if-none-match',
  'user-agent',
];
const NEVER_FORWARDED = ['authorization', 'connection', 'cookie', 'host', 'transfer-encoding'];
const NOT_RETURNED = [
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'set-cookie',
  'trailer',
  'transfer-encoding',
  'upgrade',
];

class Refused extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function httpsUrl(text, name) {
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new Error(`${name} must be a full https:// address.`);
  }
  if (url.protocol !== 'https:' || url.username || url.password) {
    throw new Error(`${name} must start with https:// and hold no user name or password.`);
  }
  return url;
}

function makeRule({ address, methods, paths, login, header, forward, tokenUrl, scope }) {
  const url = httpsUrl(address, 'The address');
  if (url.pathname !== '/' || url.search || url.hash) {
    throw new Error('The address takes no path. Use --paths for the allowed paths.');
  }
  if (methods.length === 0 || methods.some((method) => !METHODS.includes(method))) {
    throw new Error(`Methods: ${METHODS.join(', ')}`);
  }
  if (paths.length === 0 || paths.some((path) => !path.startsWith('/') || !isPlain(path))) {
    throw new Error('Every path starts with / and holds no "..", "//" or encoded slash.');
  }
  if (!LOGINS.includes(login)) throw new Error(`Login: ${LOGINS.join(', ')}`);
  const names = [...forward, ...(login === 'header' ? [header] : [])];
  if (names.some((name) => !HEADER_NAME.test(name || ''))) {
    throw new Error('A header name holds only letters, digits and "-".');
  }
  if (forward.some((name) => NEVER_FORWARDED.includes(name))) {
    throw new Error(`These headers are never forwarded: ${NEVER_FORWARDED.join(', ')}`);
  }
  const rule = { address: url.origin, methods, paths, login, forward };
  if (login === 'header') rule.header = header;
  if (login === 'oauth2') {
    rule.token_url = httpsUrl(tokenUrl, 'The token address').href;
    if (scope) rule.scope = scope;
  }
  return rule;
}

function isPlain(path) {
  const steps = path.split('/').map((step) => step.split(';')[0]);
  return !HIDDEN_STEP.test(path) && !path.includes('//') && !steps.some((s) => s === '.' || s === '..');
}

function pathAllowed(paths, path) {
  if (paths.includes('/')) return true;
  if (!isPlain(path)) return false;
  return paths.some((allowed) => {
    const base = allowed.replace(/\/$/, '');
    return path === base || path.startsWith(`${base}/`);
  });
}

function field(secret, ...names) {
  const name = names.find((candidate) => secret[candidate]);
  if (!name) throw new Refused(502, `The saved login has no ${names.join(' or ')}.`);
  return String(secret[name]);
}

const basic = (user, password) => `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;

function fetchToken(rule, secret, request) {
  const form = new URLSearchParams({ grant_type: 'client_credentials' });
  if (rule.scope) form.set('scope', rule.scope);
  form.set('client_id', field(secret, 'client_id'));
  form.set('client_secret', field(secret, 'client_secret'));
  const failed = new Refused(502, 'The token address did not return an access token.');
  return new Promise((resolve, reject) => {
    const headers = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
    const options = { method: 'POST', headers, timeout: TIMEOUT_MS, rejectUnauthorized: true };
    const call = request(rule.token_url, options, (res) => {
      let raw = '';
      res.on('error', () => reject(failed));
      res.on('data', (chunk) => (raw += chunk));
      res.on('end', () => {
        try {
          const { access_token: token, expires_in: seconds } = JSON.parse(raw);
          if (res.statusCode !== 200 || !token) throw failed;
          const since = Date.now();
          const life = Number(seconds) > 0 ? seconds * 1000 - OPEN_FOR_MS : UNDATED_TOKEN_MS;
          resolve({ token, since, until: since + life });
        } catch {
          reject(failed);
        }
      });
    });
    call.on('timeout', () => call.destroy());
    call.on('error', () => reject(failed));
    call.end(form.toString());
  });
}

async function smallBody(req) {
  const length = Number(req.headers['content-length'] || 0);
  if ('transfer-encoding' in req.headers || length > REPLAY_BYTES) return null;
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks);
}

function onlyHeaders(headers, names) {
  return Object.fromEntries(names.filter((name) => name in headers).map((name) => [name, headers[name]]));
}

/** Opens saved logins and sends requests with them. The only place where a login meets a request. */
function createSender({ open, request = https.request }) {
  const opened = new Map();
  const tokens = new Map();

  function entry(id) {
    const known = opened.get(id);
    if (known) return known;
    const next = open(id);
    opened.set(id, next);
    next.then(
      () => setTimeout(() => opened.delete(id), OPEN_FOR_MS).unref(),
      () => opened.delete(id)
    );
    return next;
  }

  async function system(id) {
    try {
      return await entry(id);
    } catch (err) {
      throw new Refused(502, err.message);
    }
  }

  function accessToken(id, { rule, secret, revision }, refused) {
    const known = tokens.get(id);
    const usable = known && known.revision === revision && known.until > Date.now();
    if (usable && (!refused || known.token !== refused)) return known.ready;
    const next = { revision, until: Infinity };
    next.ready = fetchToken(rule, secret, request).then(
      (answer) => Object.assign(next, answer),
      (err) => {
        if (tokens.get(id) === next) tokens.delete(id);
        throw err;
      }
    );
    tokens.set(id, next);
    return next.ready;
  }

  function login({ rule, secret }) {
    if (rule.login === 'basic') {
      return ['authorization', basic(field(secret, 'username'), field(secret, 'password'))];
    }
    const value = field(secret, 'token', 'access_token', 'api_key', 'key', 'secret');
    return rule.login === 'header' ? [rule.header, value] : ['authorization', `Bearer ${value}`];
  }

  function send(options, body) {
    return new Promise((resolve, reject) => {
      const call = request(options, resolve);
      call.on('timeout', () => call.destroy(new Error('timeout')));
      call.on('error', () => reject(new Refused(502, 'The target could not be reached securely.')));
      if (Buffer.isBuffer(body)) call.end(body);
      else body.pipe(call);
    });
  }

  async function sendSigned(options, body, id, current) {
    const { token, since } = await accessToken(id, current);
    const signed = (value) => ({ ...options, headers: { ...options.headers, authorization: `Bearer ${value}` } });
    const old = Date.now() - since >= OPEN_FOR_MS;
    const small = Buffer.isBuffer(body) ? body : old && (await smallBody(body));
    if (!small) return send(signed(token), body);
    const answer = await send(signed(token), small);
    if (!old || answer.statusCode !== 401) return answer;
    answer.on('error', () => {}).resume();
    const fresh = await accessToken(id, current, token);
    return send(signed(fresh.token), small);
  }

  /** `path` includes the query. `body` is a Buffer or the incoming request. Resolves to the target's answer. */
  function deliver(id, current, { method, path, headers, body, signal }) {
    const { rule } = current;
    const sent = onlyHeaders(headers, [...SENT, ...rule.forward]);
    if (Buffer.isBuffer(body)) {
      delete sent['content-length'];
      if (body.length > 0 || !BODILESS.includes(method)) sent['content-length'] = String(body.length);
    } else if ('transfer-encoding' in headers) sent['transfer-encoding'] = 'chunked';
    const { hostname, port } = new URL(rule.address);
    const options = {
      hostname: hostname.replace(/^\[|\]$/g, ''),
      port,
      path,
      method,
      headers: sent,
      timeout: TIMEOUT_MS,
      rejectUnauthorized: true,
      signal,
    };
    if (rule.login === 'oauth2') return sendSigned(options, body, id, current);
    const [name, value] = login(current);
    sent[name] = value;
    return send(options, body);
  }

  /** Every value that must not come back in an answer. */
  function hidden(id, { rule, secret }) {
    const values = Object.entries(secret).filter(([name]) => !NOT_SECRET.test(name));
    const list = values.map(([, value]) => String(value));
    if (rule.login === 'basic') list.push(login({ rule, secret })[1].slice('Basic '.length));
    const token = tokens.get(id)?.token;
    if (token) list.push(token);
    return [...new Set(list.flatMap((text) => [text, JSON.stringify(text).slice(1, -1), encodeURIComponent(text)]))];
  }

  return { system, deliver, hidden };
}

function returnedHeaders(answer) {
  return Object.fromEntries(Object.entries(answer.headers).filter(([name]) => !NOT_RETURNED.includes(name)));
}

/** Aborts when the caller goes away before it has its answer. */
function untilClosed(res) {
  const caller = new AbortController();
  res.on('close', () => res.writableFinished || caller.abort());
  return caller.signal;
}

function sendError(res, err) {
  const known = err instanceof Refused;
  if (res.headersSent) return res.destroy();
  res.writeHead(known ? err.status : 502, { 'content-type': 'application/json', connection: 'close' });
  const message = known ? err.message : 'The request could not be sent.';
  return res.end(JSON.stringify({ error: { message } }));
}

function connectorServer({ open, token, log = () => {}, request = https.request }) {
  const digest = (text) => crypto.createHash('sha256').update(text).digest();
  const expected = digest(`Bearer ${token}`);
  const sender = createSender({ open, request });

  async function handle(req, res) {
    if (!crypto.timingSafeEqual(digest(req.headers.authorization || ''), expected)) {
      throw new Refused(401, 'Send the connector token: Authorization: Bearer <token>');
    }
    const [, id, path = '/', query = ''] = LOCAL_PATH.exec(req.url) || [];
    if (!id) throw new Refused(404, 'Use /<entry-id>/<path>');
    const current = await sender.system(id.toLowerCase());
    const { rule } = current;
    if (!rule) throw new Refused(403, 'This entry has no connector rule.');
    if (!rule.methods.includes(req.method)) throw new Refused(403, 'The rule does not allow this method.');
    if (!pathAllowed(rule.paths, path)) throw new Refused(403, 'The rule does not allow this path.');
    const answer = await sender.deliver(id.toLowerCase(), current, {
      method: req.method,
      path: path + query,
      headers: req.headers,
      body: req,
      signal: untilClosed(res),
    });
    res.writeHead(answer.statusCode, returnedHeaders(answer));
    return new Promise((resolve) => pipeline(answer, res, () => resolve(answer.statusCode)));
  }

  return http.createServer((req, res) => {
    const id = (LOCAL_PATH.exec(req.url) || [])[1];
    const note = (status) => log({ time: new Date().toISOString(), entry: id, method: req.method, status });
    handle(req, res).then(note, (err) => {
      note(err instanceof Refused ? err.status : 502);
      sendError(res, err);
    });
  });
}

module.exports = {
  LOCAL_PATH,
  Refused,
  connectorServer,
  createSender,
  field,
  isPlain,
  makeRule,
  pathAllowed,
  returnedHeaders,
  sendError,
  untilClosed,
};
