const { pipeline, Transform } = require('stream');
const zlib = require('zlib');
const { Refused, returnedHeaders } = require('./connector');

const SHOWN_BYTES = 32_768;
const UNPACK = { gzip: zlib.createGunzip, deflate: zlib.createInflate, br: zlib.createBrotliDecompress };
const REMOVED = Buffer.from('[removed by QuantaSeal Agent Guard]');
const SHORTEST_SECRET = 8;

/** Takes the saved login out of an answer, also when it is split over two pieces. */
function remover(secrets) {
  const hidden = secrets.filter((text) => text.length >= SHORTEST_SECRET).map((text) => Buffer.from(text));
  let rest = Buffer.alloc(0);
  const beginnings = (data) => {
    let length = 0;
    for (const secret of hidden) {
      for (let size = Math.min(secret.length - 1, data.length); size > length; size -= 1) {
        if (data.subarray(data.length - size).equals(secret.subarray(0, size))) length = size;
      }
    }
    return length;
  };
  const clean = (data) => {
    const parts = [];
    let from = 0;
    for (;;) {
      const found = hidden.map((secret) => [data.indexOf(secret, from), secret.length]).filter(([at]) => at >= 0);
      if (found.length === 0) break;
      const [at, size] = found.sort((a, b) => a[0] - b[0] || b[1] - a[1])[0];
      parts.push(data.subarray(from, at), REMOVED);
      from = at + size;
    }
    return [Buffer.concat(parts), data.subarray(from)];
  };
  return new Transform({
    transform(chunk, _encoding, done) {
      const [cleaned, tail] = clean(Buffer.concat([rest, chunk]));
      const kept = beginnings(tail);
      rest = tail.subarray(tail.length - kept);
      done(null, Buffer.concat([cleaned, tail.subarray(0, tail.length - kept)]));
    },
    flush(done) {
      done(null, rest);
    },
  });
}

function withoutSecrets(text, secrets) {
  return secrets
    .filter((secret) => secret.length >= SHORTEST_SECRET)
    .reduce((left, secret) => left.replaceAll(secret, REMOVED.toString()), text);
}

/** The target's answer as the agent may see it: readable, and without the saved login. */
function safeAnswer(answer, method, secrets) {
  const { statusCode: status } = answer;
  const headers = {};
  for (const [name, value] of Object.entries(returnedHeaders(answer))) {
    headers[name] = Array.isArray(value)
      ? value.map((each) => withoutSecrets(each, secrets))
      : withoutSecrets(value, secrets);
  }
  if (method === 'HEAD' || status === 204 || status === 304) return { status, headers, body: answer };
  const packed = String(headers['content-encoding'] || 'identity').toLowerCase();
  const unpack = Object.hasOwn(UNPACK, packed) && UNPACK[packed];
  if (!unpack && packed !== 'identity') {
    answer.destroy();
    throw new Refused(502, 'The target answered in a packed form that the guard cannot check.');
  }
  delete headers['content-encoding'];
  delete headers['content-length'];
  const steps = unpack ? [unpack(), remover(secrets)] : [remover(secrets)];
  return { status, headers, body: pipeline([answer, ...steps], () => {}) };
}

/** Everything in the stream, or null when it is longer than allowed. */
async function collect(stream, most) {
  const chunks = [];
  let size = 0;
  for await (const chunk of stream.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > most) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/** The body as text a person can read, or null. */
async function readableText({ headers, body }) {
  const bytes = Buffer.isBuffer(body) ? body : await collect(body, SHOWN_BYTES);
  if (!bytes || bytes.length > SHOWN_BYTES || 'content-encoding' in headers) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}

module.exports = { collect, readableText, remover, safeAnswer };
