const crypto = require('crypto');
const { decrypt, encrypt, rawKey, vaultKeyId } = require('./private-vault');

const FORMAT = 'quantaseal-private-data-v1';
const MAGIC = Buffer.from('QSPD1');
const PREFIX = 57;
const BLOCK = 256;
const CHUNK = 1024 * 1024;
const TAG = 16;
const [HEADER, MIDDLE, LAST] = [1, 2, 3];
const DAMAGED = 'The private data was changed or is damaged.';

const messageKey = (keyText, purpose, salt) =>
  Buffer.from(crypto.hkdfSync('sha512', rawKey(keyText), salt, `${FORMAT} ${purpose}`, 32));

const paddedLength = (length) => Math.max(1, Math.ceil(length / BLOCK)) * BLOCK;

function nonce(part, counter) {
  const bytes = Buffer.alloc(12);
  bytes[0] = part;
  bytes.writeBigUInt64BE(BigInt(counter), 4);
  return bytes;
}

function sealData(keyText, data, { purpose = 'data', name, type, context, salt } = {}) {
  salt = salt || crypto.randomBytes(32);
  const inside = Buffer.from(JSON.stringify({ size: data.length, name, type, context }));
  const header = Buffer.alloc(paddedLength(inside.length + 4));
  header.writeUInt32BE(inside.length);
  inside.copy(header, 4);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(header.length + TAG);
  const prefix = Buffer.concat([MAGIC, Buffer.from(vaultKeyId(keyText), 'hex'), salt, length]);

  const key = messageKey(keyText, purpose, salt);
  const content = Buffer.alloc(paddedLength(data.length));
  data.copy(content);
  const parts = [prefix, encrypt(key, nonce(HEADER, 0), prefix, header)];
  const last = Math.floor((content.length - 1) / CHUNK);
  for (let i = 0; i <= last; i++) {
    const block = content.subarray(i * CHUNK, (i + 1) * CHUNK);
    parts.push(encrypt(key, nonce(i === last ? LAST : MIDDLE, i), prefix, block));
  }
  return Buffer.concat(parts);
}

function openData(keyText, message, purpose = 'data') {
  if (message.length < PREFIX || !message.subarray(0, 5).equals(MAGIC)) {
    throw new Error('This is not data that was encrypted with a vault key.');
  }
  if (message.toString('hex', 5, 21) !== vaultKeyId(keyText)) {
    throw new Error('This data was encrypted with a different vault key.');
  }
  const prefix = message.subarray(0, PREFIX);
  const key = messageKey(keyText, purpose, message.subarray(21, 53));
  const block = (part, counter, start, end) =>
    decrypt(key, nonce(part, counter), prefix, message.subarray(start, end), DAMAGED);

  let start = PREFIX + message.readUInt32BE(53);
  const framed = block(HEADER, 0, PREFIX, start);
  const { size, ...label } = JSON.parse(framed.toString('utf8', 4, 4 + framed.readUInt32BE()));
  const parts = [];
  for (let i = 0; ; i++, start += CHUNK + TAG) {
    const end = start + CHUNK + TAG;
    const last = end >= message.length;
    parts.push(block(last ? LAST : MIDDLE, i, start, end));
    if (last) break;
  }
  const content = Buffer.concat(parts);
  if (!Number.isSafeInteger(size) || size > content.length || content.length - size > BLOCK) {
    throw new Error(DAMAGED);
  }
  return { ...label, data: content.subarray(0, size) };
}

const digestToSign = (data, salt) =>
  Buffer.concat([
    Buffer.from('quantaseal-private-digest-v1\0'),
    crypto.createHash('sha512').update(salt).update(data).digest(),
  ]);

module.exports = { FORMAT, digestToSign, openData, sealData };
