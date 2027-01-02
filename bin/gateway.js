const dns = require('dns');
const http = require('http');
const https = require('https');
const net = require('net');
const { pipeline } = require('stream');
const tls = require('tls');
const { MAX_HELLO, offersHybrid } = require('./gateway-hello');

const HYBRID = 'X25519MLKEM768';
const CLASSIC = 'X25519:P-256:P-384';
const HELLO_MS = 10_000;
const TARGET_MS = 300_000;
const ONE_HOP = [
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
];
const SET_HERE = /^(forwarded|x-real-ip|x-forwarded-.*|x-quantaseal-.*)$/;

const PRIVATE = new net.BlockList();
for (const [address, bits] of [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['127.0.0.0', 8]]) {
  PRIVATE.addSubnet(address, bits, 'ipv4');
}
PRIVATE.addSubnet('fc00::', 7, 'ipv6');
PRIVATE.addAddress('::1', 'ipv6');

const isPrivate = (address) => PRIVATE.check(address, net.isIPv6(address) ? 'ipv6' : 'ipv4');

const bare = (hostname) => hostname.replace(/^\[|\]$/g, '');

function requireHybrid() {
  try {
    tls.createSecureContext({ ecdhCurve: HYBRID });
  } catch {
    throw new Error(`This needs Node.js 24, or 22.20 and later (found ${process.version}): older ones lack ${HYBRID}.`);
  }
}

/** Resolves names for an unencrypted last step and accepts addresses of the own network only. */
function privateLookup(hostname, options, done) {
  dns.lookup(hostname, { ...options, all: true }, (err, found) => {
    if (err) return done(err);
    if (!found.every(({ address }) => isPrivate(address))) {
      return done(new Error('The old system is not on a private network.'));
    }
    return options.all ? done(null, found) : done(null, found[0].address, found[0].family);
  });
}

function readTarget(text) {
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new Error('--to must be a full address, such as http://10.0.0.5:8080');
  }
  const isBare = url.pathname === '/' && !url.search && !url.hash && !url.username && !url.password;
  if (!['http:', 'https:'].includes(url.protocol) || !isBare) {
    throw new Error('--to takes http:// or https://, a host and a port, and nothing else.');
  }
  const host = bare(url.hostname);
  if (url.protocol === 'http:' && net.isIP(host) && !isPrivate(host)) {
    throw new Error('The last step to this address would cross the internet unencrypted. Use https:// for it.');
  }
  return url;
}

function passedOn(headers) {
  const named = String(headers.connection || '').toLowerCase().split(',').map((name) => name.trim());
  const dropped = new Set([...ONE_HOP, ...named]);
  const isKept = ([name]) => !dropped.has(name) && !SET_HERE.test(name.replaceAll('_', '-'));
  return Object.fromEntries(Object.entries(headers).filter(isKept));
}

const securely = (cookie) => (/;\s*secure\s*(;|$)/i.test(cookie) ? cookie : `${cookie}; Secure`);

/** The old system believes it is reached over http://. Visitors must stay on https://. */
function publicLocation(location, host, target) {
  let url;
  try {
    url = new URL(location);
  } catch {
    return location;
  }
  const isOwn = url.host === target.host || (url.protocol === 'http:' && url.hostname === new URL(`http://${host}`).hostname);
  return isOwn ? `https://${host}${url.pathname}${url.search}${url.hash}` : location;
}

function answerHeaders(answer, host, target) {
  const headers = passedOn(answer.headers);
  if (headers['set-cookie']) headers['set-cookie'] = headers['set-cookie'].map(securely);
  if (headers.location && host) headers.location = publicLocation(headers.location, host, target);
  return headers;
}

function createGateway({ cert, key, to, toCa, strict = false, headersMs = 30_000 }) {
  requireHybrid();
  const target = readTarget(to);
  const counts = { quantum_safe: 0, other: 0 };
  const agents = new WeakMap();
  const { Agent, request } = target.protocol === 'https:' ? https : http;

  /** One connection to the old system for each visitor connection: some logins belong to the connection. */
  function agentOf(socket) {
    if (!agents.has(socket)) {
      const agent = new Agent({ keepAlive: true, maxSockets: 1 });
      agents.set(socket, agent);
      socket.once('close', () => agent.destroy());
    }
    return agents.get(socket);
  }

  function optionsFor(req, isHybrid) {
    const headers = passedOn(req.headers);
    headers['x-forwarded-for'] = req.socket.remoteAddress;
    headers['x-forwarded-proto'] = 'https';
    if (req.headers.host) headers['x-forwarded-host'] = req.headers.host;
    headers['x-quantaseal-connection'] = isHybrid ? 'quantum-safe' : 'other';
    if ('transfer-encoding' in req.headers) headers['transfer-encoding'] = 'chunked';
    return {
      hostname: bare(target.hostname),
      port: target.port,
      path: req.url,
      method: req.method,
      headers,
      timeout: TARGET_MS,
      ...(target.protocol === 'http:' && { lookup: privateLookup }),
      ...(toCa && { ca: toCa }),
    };
  }

  function fail(res, status, message) {
    if (res.headersSent) return res.destroy();
    res.writeHead(status, { 'content-type': 'text/plain', connection: 'close' });
    return res.end(`${message}\n`);
  }

  function forward(req, res, isHybrid, isRepeated = false) {
    const options = { ...optionsFor(req, isHybrid), agent: agentOf(req.socket) };
    const hasBody = 'transfer-encoding' in req.headers || Number(req.headers['content-length'] || 0) > 0;
    const call = request(options, (answer) => {
      res.writeHead(answer.statusCode, answerHeaders(answer, req.headers.host, target));
      pipeline(answer, res, () => {});
    });
    call.on('timeout', () => call.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
    call.on('error', (err) => {
      if (call.reusedSocket && !hasBody && !res.headersSent && !isRepeated) return forward(req, res, isHybrid, true);
      const isLate = err.code === 'ETIMEDOUT';
      return fail(res, isLate ? 504 : 502, isLate ? 'The system did not answer in time.' : 'The system cannot be reached.');
    });
    res.on('close', () => res.writableFinished || call.destroy());
    if (hasBody) req.pipe(call);
    else call.end();
  }

  /** WebSockets: after the handshake both sides talk freely. */
  function upgrade(req, socket, head, isHybrid) {
    const options = optionsFor(req, isHybrid);
    Object.assign(options.headers, { connection: 'Upgrade', upgrade: req.headers.upgrade });
    const call = request(options);
    const write = (answer) => {
      const lines = [`HTTP/1.1 ${answer.statusCode} ${answer.statusMessage}`];
      for (let at = 0; at < answer.rawHeaders.length; at += 2) {
        lines.push(`${answer.rawHeaders[at]}: ${answer.rawHeaders[at + 1]}`);
      }
      socket.write(`${lines.join('\r\n')}\r\n\r\n`, 'latin1');
    };
    socket.on('error', () => call.destroy());
    socket.on('close', () => call.destroy());
    call.on('timeout', () => call.destroy());
    call.on('error', () => socket.destroy());
    call.on('response', (answer) => {
      answer.resume();
      socket.end(`HTTP/1.1 ${answer.statusCode} ${answer.statusMessage}\r\nConnection: close\r\n\r\n`);
    });
    call.on('upgrade', (answer, inner, innerHead) => {
      inner.setTimeout(0);
      write(answer);
      if (innerHead.length > 0) socket.write(innerHead);
      if (head.length > 0) inner.write(head);
      inner.on('error', () => socket.destroy());
      inner.on('close', () => socket.destroy());
      socket.on('close', () => inner.destroy());
      socket.pipe(inner).pipe(socket);
    });
    call.end();
  }

  /** Never listens itself, so the event that starts its limits on slow visitors is sent by hand. */
  function server(isHybrid, settings) {
    const limits = { handshakeTimeout: HELLO_MS, headersTimeout: headersMs, connectionsCheckingInterval: headersMs };
    const made = https.createServer({ cert, key, ...limits, ...settings });
    made.on('request', (req, res) => forward(req, res, isHybrid));
    made.on('upgrade', (req, socket, head) => upgrade(req, socket, head, isHybrid));
    made.on('secureConnection', () => (counts[isHybrid ? 'quantum_safe' : 'other'] += 1));
    made.on('tlsClientError', (_err, socket) => socket.destroy());
    made.emit('listening');
    return made;
  }

  const hybrid = server(true, { ecdhCurve: HYBRID, minVersion: 'TLSv1.3' });
  const classic = server(false, { ecdhCurve: CLASSIC, minVersion: 'TLSv1.2' });

  /** Reads the visitor's first message and picks the key exchange: hybrid whenever the visitor offers it. */
  function route(socket) {
    let data = Buffer.alloc(0);
    const timer = setTimeout(() => socket.destroy(), HELLO_MS);
    const onData = (chunk) => {
      data = Buffer.concat([data, chunk]);
      let isOffered;
      try {
        isOffered = offersHybrid(data);
      } catch {
        socket.destroy();
        return;
      }
      if (isOffered === null) {
        if (data.length > MAX_HELLO) socket.destroy();
        return;
      }
      clearTimeout(timer);
      socket.off('data', onData);
      socket.pause();
      (isOffered || strict ? hybrid : classic).emit('connection', socket);
      socket.unshift(data);
      socket.resume();
    };
    socket.on('error', () => socket.destroy());
    socket.on('close', () => clearTimeout(timer));
    socket.on('data', onData);
  }

  const front = net.createServer(route);
  const sockets = new Set();
  front.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });

  return {
    front,
    setCertificate: (next) => [hybrid, classic].forEach((each) => each.setSecureContext(next)),
    takeCounts() {
      const taken = { ...counts };
      Object.assign(counts, { quantum_safe: 0, other: 0 });
      return taken;
    },
    giveBack({ quantum_safe: safe, other }) {
      counts.quantum_safe += safe;
      counts.other += other;
    },
    close() {
      front.close();
      sockets.forEach((socket) => socket.destroy());
    },
  };
}

function handshake(options) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ ...options, rejectUnauthorized: false, timeout: HELLO_MS });
    socket.once('secureConnect', () => {
      const { name } = socket.getEphemeralKeyInfo();
      const found = { version: socket.getProtocol(), group: name, isTrusted: socket.authorized };
      socket.end();
      resolve(found);
    });
    socket.once('timeout', () => socket.destroy(new Error('no answer')));
    socket.once('error', reject);
  });
}

/**
 * Tries the handshake a modern browser makes, from this computer, so it also works inside a private network.
 * Nothing is sent over the connection. Whether the certificate is trusted is reported, not required.
 */
async function checkAddress(address) {
  requireHybrid();
  const url = new URL(address);
  if (url.protocol !== 'https:') return { isHybrid: false, problem: 'This address uses no encryption at all.' };
  const host = bare(url.hostname);
  const options = { host, port: url.port || 443, ...(!net.isIP(host) && { servername: host }) };
  try {
    const found = await handshake({ ...options, ecdhCurve: HYBRID, minVersion: 'TLSv1.3' });
    return { isHybrid: true, ...found, group: HYBRID };
  } catch {
    try {
      return { isHybrid: false, ...(await handshake({ ...options, ecdhCurve: CLASSIC })) };
    } catch {
      return { isHybrid: false, problem: 'No TLS connection was possible.' };
    }
  }
}

module.exports = { checkAddress, createGateway, isPrivate, readTarget };
