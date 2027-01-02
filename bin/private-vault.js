const crypto = require('crypto');

const CONTEXT = 'quantaseal-private-vault-v2';
const FORMAT = { v: 2, alg: 'AES-256-GCM', kdf: 'HKDF-SHA-512' };
const BLOCK = 256;
const SECRET_TEXT = /^(qsvk1|qsvi1)_([0-9a-f]{64})_([0-9a-f]{8})$/;

const hkdf = (key, purpose, length, salt = Buffer.alloc(0)) =>
  Buffer.from(crypto.hkdfSync('sha512', key, salt, `${CONTEXT} ${purpose}`, length));

const binding = (purpose, ...parts) => Buffer.from([`${CONTEXT} ${purpose}`, ...parts].join('\0'));

const checksum = (raw) => crypto.createHash('sha256').update(raw).digest('hex').slice(0, 8);

const toText = (prefix, raw) => `${prefix}_${raw.toString('hex')}_${checksum(raw)}`;

function fromText(prefix, text) {
  const match = SECRET_TEXT.exec(String(text || '').trim());
  if (!match || match[1] !== prefix) {
    throw new Error('This is not a complete QuantaSeal vault key or access code.');
  }
  const raw = Buffer.from(match[2], 'hex');
  if (checksum(raw) !== match[3]) {
    throw new Error('The vault key or access code contains a typing error.');
  }
  return raw;
}

function encrypt(key, nonce, aad, data) {
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  return Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
}

function decrypt(key, nonce, aad, sealed, message) {
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    decipher.setAAD(aad);
    decipher.setAuthTag(sealed.subarray(sealed.length - 16));
    return Buffer.concat([decipher.update(sealed.subarray(0, -16)), decipher.final()]);
  } catch {
    throw new Error(message);
  }
}

const generateVaultKey = () => toText('qsvk1', crypto.randomBytes(32));

const rawKey = (text) => fromText('qsvk1', text);

const vaultKeyId = (text) => hkdf(fromText('qsvk1', text), 'key-id', 16).toString('hex');

const writeProof = (text) => hkdf(fromText('qsvk1', text), 'write-proof', 32).toString('hex');

function sealPart(vaultKeyText, purpose, content, salt, ...bound) {
  const body = Buffer.from(JSON.stringify(content));
  const framed = Buffer.alloc(Math.ceil((body.length + 4) / BLOCK) * BLOCK);
  framed.writeUInt32BE(body.length);
  body.copy(framed, 4);
  const nonce = crypto.randomBytes(12);
  const key = hkdf(fromText('qsvk1', vaultKeyText), purpose, 32, salt);
  const aad = binding(purpose, vaultKeyId(vaultKeyText), ...bound);
  return {
    nonce: nonce.toString('base64'),
    ciphertext: encrypt(key, nonce, aad, framed).toString('base64'),
  };
}

function openPart(vaultKeyText, purpose, outer, part, ...bound) {
  if (Object.entries(FORMAT).some(([field, value]) => outer[field] !== value)) {
    throw new Error('This private entry needs another version of this client.');
  }
  if (outer.key_id !== vaultKeyId(vaultKeyText)) {
    throw new Error('This entry was encrypted with a different vault key.');
  }
  const damaged = 'The private entry was changed or is damaged.';
  if (!part) throw new Error(damaged);
  const framed = decrypt(
    hkdf(fromText('qsvk1', vaultKeyText), purpose, 32, Buffer.from(outer.salt, 'base64')),
    Buffer.from(part.nonce, 'base64'),
    binding(purpose, outer.key_id, ...bound),
    Buffer.from(part.ciphertext, 'base64'),
    damaged
  );
  return JSON.parse(framed.subarray(4, 4 + framed.readUInt32BE()).toString('utf8'));
}

/** Encrypts one object that is no vault entry. `bound` ties it to its place, so it opens nowhere else. */
function sealObject(vaultKeyText, purpose, content, ...bound) {
  const salt = crypto.randomBytes(32);
  return {
    ...FORMAT,
    key_id: vaultKeyId(vaultKeyText),
    salt: salt.toString('base64'),
    content: sealPart(vaultKeyText, purpose, content, salt, ...bound),
  };
}

const openObject = (vaultKeyText, purpose, sealed, ...bound) =>
  openPart(vaultKeyText, purpose, sealed, sealed.content, ...bound);

/** HMAC-SHA-512 that only a holder of the vault key can make. */
function keyedProof(vaultKeyText, purpose, ...bound) {
  const key = hkdf(fromText('qsvk1', vaultKeyText), purpose, 64);
  const message = binding(purpose, vaultKeyId(vaultKeyText), ...bound);
  return crypto.createHmac('sha512', key).update(message).digest('hex');
}

function seal(vaultKeyText, label, secret, replaces = null) {
  const salt = crypto.randomBytes(32);
  const itemId = replaces ? replaces.item_id : crypto.randomBytes(16).toString('hex');
  const revision = replaces ? replaces.revision + 1 : 1;
  const bound = [itemId, String(revision)];
  return {
    ...FORMAT,
    key_id: vaultKeyId(vaultKeyText),
    item_id: itemId,
    revision,
    salt: salt.toString('base64'),
    label: sealPart(vaultKeyText, 'label', label, salt, ...bound),
    secret: sealPart(vaultKeyText, 'secret', secret, salt, ...bound),
  };
}

const openLabel = (vaultKeyText, p) =>
  openPart(vaultKeyText, 'label', p, p.label, p.item_id, String(p.revision));

const open = (vaultKeyText, p) =>
  openPart(vaultKeyText, 'secret', p, p.secret, p.item_id, String(p.revision));

function sealManifest(vaultKeyText, { version, items, deleted }) {
  const salt = crypto.randomBytes(32);
  return {
    ...FORMAT,
    key_id: vaultKeyId(vaultKeyText),
    version,
    salt: salt.toString('base64'),
    content: sealPart(vaultKeyText, 'manifest', { items, deleted }, salt, String(version)),
  };
}

function openManifest(vaultKeyText, m) {
  const { items, deleted } = openPart(vaultKeyText, 'manifest', m, m.content, String(m.version));
  return { version: m.version, items, deleted };
}

function changedManifest(manifest, itemId, revision, isDeleted) {
  const items = { ...manifest.items };
  const deleted = { ...manifest.deleted };
  delete items[itemId];
  delete deleted[itemId];
  (isDeleted ? deleted : items)[itemId] = revision;
  return { version: manifest.version + 1, items, deleted };
}

function entryProblem(manifest, entryId, payload) {
  const { item_id: itemId, revision } = payload;
  if (itemId !== itemIdOf(entryId)) return 'The server returned a different entry than the one asked for.';
  if (!manifest) return 'The server did not return the sealed list of this vault.';
  if (Object.hasOwn(manifest.deleted, itemId)) return 'This entry was deleted, but the server still returns it.';
  if (Object.hasOwn(manifest.items, itemId) && revision < manifest.items[itemId]) {
    return 'The server returned an older copy of this entry.';
  }
  return null;
}

const itemIdOf = (entryId) => String(entryId).replaceAll('-', '').toLowerCase();

const manifestWrite = (vaultKeyText, manifest) => ({
  write_proof: writeProof(vaultKeyText),
  manifest: sealManifest(vaultKeyText, manifest),
});

const registration = (vaultKeyText) => ({
  key_id: vaultKeyId(vaultKeyText),
  recovery_kit_saved: true,
  ...manifestWrite(vaultKeyText, { version: 1, items: {}, deleted: {} }),
});

const accessCodeId = (code) => hkdf(fromText('qsvi1', code), 'invite-id', 16).toString('hex');

function openAccessCode(code, claimed) {
  const raw = decrypt(
    hkdf(fromText('qsvi1', code), 'invite-key', 32),
    Buffer.from(claimed.wrapped_key.nonce, 'base64'),
    binding('invite', claimed.key_id, accessCodeId(code)),
    Buffer.from(claimed.wrapped_key.ciphertext, 'base64'),
    'The access code does not open this vault key.'
  );
  const text = toText('qsvk1', raw);
  if (vaultKeyId(text) !== claimed.key_id) {
    throw new Error('The access code does not open this vault key.');
  }
  return text;
}

module.exports = {
  accessCodeId,
  changedManifest,
  decrypt,
  encrypt,
  entryProblem,
  generateVaultKey,
  itemIdOf,
  keyedProof,
  manifestWrite,
  open,
  openAccessCode,
  openLabel,
  openManifest,
  openObject,
  rawKey,
  registration,
  seal,
  sealObject,
  vaultKeyId,
  writeProof,
};
