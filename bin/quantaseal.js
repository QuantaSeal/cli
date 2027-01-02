#!/usr/bin/env node

const crypto = require('crypto');
const https = require('https');
const http = require('http');
const readline = require('readline');
const os = require('os');
const path = require('path');
const fs = require('fs');
const { URL } = require('url');
const { connectorServer, makeRule } = require('./connector');
const { CONSOLE_URL, checkConsole, publishedReleases } = require('./console-check');
const gatewayCommands = require('./gateway-commands');
const guardCommands = require('./guard-commands');
const privateData = require('./private-data');
const privateVault = require('./private-vault');

const VERSION = '1.6.0';
const DEFAULT_API_URL = 'https://api.quantaseal.io';
const CONFIG_FILE = path.join(os.homedir(), '.quantaseal', 'config.json');

function loadConfigFile() {
  try {
    if (fs.existsSync(CONFIG_FILE)) {
      return JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
    }
  } catch {}
  return {};
}

function saveConfigFile(cfg) {
  const dir = path.dirname(CONFIG_FILE);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(cfg, null, 2), { mode: 0o600 });
}

function getConfig() {
  const fileCfg = loadConfigFile();
  const apiUrl =
    process.env.QUANTASEAL_API_URL ||
    process.env.QUANTASHIELD_API_URL ||
    fileCfg.baseUrl ||
    DEFAULT_API_URL;
  const apiKey =
    process.env.QUANTASEAL_API_KEY ||
    process.env.QUANTASHIELD_API_KEY ||
    fileCfg.apiKey ||
    '';
  const vaultKey = process.env.QUANTASEAL_VAULT_KEY || fileCfg.vaultKey || '';
  return { apiUrl, apiKey, vaultKey };
}

function apiRequest(method, path, body = null) {
  return new Promise((resolve, reject) => {
    const config = getConfig();
    const url = new URL(path, config.apiUrl);
    const mod = url.protocol === 'https:' ? https : http;

    const bodyStr = body ? JSON.stringify(body) : null;
    const options = {
      hostname: url.hostname,
      port: url.port || (url.protocol === 'https:' ? 443 : 80),
      path: url.pathname + url.search,
      method,
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': `quantaseal-cli/${VERSION}`,
      },
    };

    if (config.apiKey) {
      options.headers['X-API-Key'] = config.apiKey;
    }
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(String(method).toUpperCase())) {
      options.headers['X-Nonce'] = crypto.randomUUID();
    }
    if (bodyStr) {
      options.headers['Content-Length'] = Buffer.byteLength(bodyStr);
    }

    const req = mod.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, data: JSON.parse(data) });
        } catch {
          resolve({ status: res.statusCode, data });
        }
      });
    });

    req.on('error', reject);
    req.setTimeout(60_000, () => req.destroy(new Error('QuantaSeal did not answer in time.')));

    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

function requireApiKey() {
  const { apiKey } = getConfig();
  if (!apiKey) {
    console.error('❌ API key not configured.');
    console.error('   Set it with:  quantaseal config set api-key qsk_live_...');
    console.error('   Or export:    QUANTASEAL_API_KEY=qsk_live_...');
    process.exit(1);
  }
}

function fail(message) {
  throw new Error(message);
}

function checkSuccess(res, label) {
  if (res.status >= 400 || (!res.data && res.status !== 204)) {
    fail(`${label} failed: ${res.data?.error?.message || res.data?.detail || `HTTP ${res.status}`}`);
  }
}

async function cmdConfig(args) {
  const sub = args[0];
  if (sub === 'set') {
    const key = args[1];
    const value = args[2];
    if (!key || !value) {
      console.error('Usage: quantaseal config set <api-key|base-url> <value>');
      process.exit(1);
    }
    const cfg = loadConfigFile();
    if (key === 'api-key') {
      cfg.apiKey = value;
      saveConfigFile(cfg);
      console.log(`✅ API key saved to ${CONFIG_FILE}`);
    } else if (key === 'base-url') {
      cfg.baseUrl = value;
      saveConfigFile(cfg);
      console.log(`✅ Base URL saved: ${value}`);
    } else {
      console.error(`Unknown config key: ${key}. Use api-key or base-url.`);
      process.exit(1);
    }
  } else if (sub === 'get' || !sub) {
    const cfg = loadConfigFile();
    const { apiUrl, apiKey } = getConfig();
    console.log(`Base URL: ${apiUrl}`);
    console.log(`API Key:  ${apiKey ? apiKey.slice(0, 12) + '...' : '(not set)'}`);
    console.log(`Vault key: ${getConfig().vaultKey ? '(set)' : '(not set)'}`);
    console.log(`Config file: ${CONFIG_FILE}`);
  } else if (sub === 'clear') {
    saveConfigFile({});
    console.log('✅ Config cleared.');
  } else {
    console.error('Usage: quantaseal config <set|get|clear>');
    process.exit(1);
  }
}

async function cmdHealth() {
  const res = await apiRequest('GET', '/health');
  if (res.data.status === 'healthy') {
    console.log('✅ QuantaSeal API is healthy');
    console.log(`   Version:     ${res.data.version || '-'}`);
    console.log(`   Region:      ${res.data.region || '-'}`);
    console.log(`   Environment: ${res.data.environment || '-'}`);
    console.log(`   Database:    ${res.data.checks?.database || 'unknown'}`);
    console.log(`   Redis:       ${res.data.checks?.redis || 'unknown'}`);
    console.log(`   KMS:         ${res.data.checks?.kms || 'unknown'}`);
  } else {
    console.error('❌ QuantaSeal API is unhealthy');
    console.error(JSON.stringify(res.data, null, 2));
    process.exit(1);
  }
}

async function cmdStatus() {
  const { apiUrl, apiKey } = getConfig();
  console.log(`QuantaSeal CLI v${VERSION}`);
  console.log(`API URL: ${apiUrl}`);
  console.log(`API Key: ${apiKey ? apiKey.slice(0, 12) + '...' : '(not set)'}`);
  console.log(`Config:  ${CONFIG_FILE}`);
}

const READABLE = '--readable-by-quantaseal';

const localKey = (args) => (args.includes(READABLE) ? '' : getConfig().vaultKey);

function requireVaultKey() {
  const { vaultKey } = getConfig();
  return vaultKey || fail('This was encrypted with a vault key. Run: quantaseal vault use-key');
}

async function cmdEncrypt(args) {
  const text = getArg(args, '--text') || getArg(args, '-t');
  const file = getArg(args, '--file');
  if (!text && !file) {
    console.error('Usage: quantaseal encrypt --text "plaintext"');
    console.error('       quantaseal encrypt --file secret.txt --out secret.enc');
    process.exit(1);
  }

  const outFile = getArg(args, '--out');
  const vaultKey = localKey(args);
  let envelope;
  let how;
  if (vaultKey) {
    const sealed = privateData.sealData(vaultKey, text ? Buffer.from(text) : fs.readFileSync(file));
    const key_id = privateVault.vaultKeyId(vaultKey);
    envelope = { format: privateData.FORMAT, key_id, data: sealed.toString('base64') };
    how = 'on this computer with your vault key, AES-256-GCM';
  } else {
    requireApiKey();
    const plaintext = text || fs.readFileSync(file, 'utf8').trim();
    const res = await apiRequest('POST', '/api/v2/encryption/encrypt', {
      plaintext: Buffer.from(plaintext, 'utf8').toString('base64'),
      algorithm: getArg(args, '--algorithm') || 'ML-KEM-768',
    });
    checkSuccess(res, 'Encrypt');
    envelope = res.data.data.envelope;
    how = `algorithm: ${res.data.data.encryption_metadata?.algorithm}`;
  }

  const envelopeJson = JSON.stringify(envelope, null, 2);
  if (outFile) {
    fs.writeFileSync(outFile, envelopeJson);
    console.log(`✅ Encrypted → ${outFile}  (${how})`);
    console.log(`   Decrypt with: quantaseal decrypt --file ${outFile}`);
  } else {
    console.log(envelopeJson);
  }
}

async function cmdDecrypt(args) {
  const text = getArg(args, '--text') || getArg(args, '-t');
  const file = getArg(args, '--file');
  if (!text && !file) {
    console.error('Usage: quantaseal decrypt --file secret.enc.json');
    console.error('       quantaseal decrypt --text \'{"encrypted": {...}, "signature": {...}}\'');
    console.error('(the argument must be the full JSON envelope printed by `quantaseal encrypt`, not a bare ciphertext string)');
    process.exit(1);
  }

  const raw = text || fs.readFileSync(file, 'utf8');
  let envelope;
  try {
    envelope = JSON.parse(raw);
  } catch {
    console.error('❌ Could not parse input as a JSON envelope. Decrypt requires the full envelope object from `quantaseal encrypt`, not a ciphertext string.');
    process.exit(1);
  }

  const outFile = getArg(args, '--out');
  const show = (data) => {
    if (!outFile) return console.log(data.toString('utf8'));
    fs.writeFileSync(outFile, data, { mode: 0o600 });
    return console.log(`✅ Decrypted → ${outFile}`);
  };
  if (envelope?.format === privateData.FORMAT) {
    const sealed = Buffer.from(String(envelope.data), 'base64');
    show(privateData.openData(requireVaultKey(), sealed).data);
    return;
  }

  requireApiKey();
  const res = await apiRequest('POST', '/api/v2/encryption/decrypt', {
    envelope,
    verify_signature: true,
  });
  checkSuccess(res, 'Decrypt');
  const { plaintext, signature_valid } = res.data.data;
  show(Buffer.from(plaintext, 'base64'));
  if (process.stderr.isTTY) {
    console.error(`(signature_valid: ${signature_valid})`);
  }
}

async function cmdSign(args) {
  requireApiKey();
  const text = getArg(args, '--text') || getArg(args, '-t');
  const outFile = getArg(args, '--out');
  if (!text) {
    console.error('Usage: quantaseal sign --text "data to sign" [--out sig.json]');
    process.exit(1);
  }
  const salt = localKey(args) ? crypto.randomBytes(32) : undefined;
  const message = Buffer.from(text, 'utf8');
  const res = await apiRequest('POST', '/api/v2/encryption/sign', {
    data: (salt ? privateData.digestToSign(message, salt) : message).toString('base64'),
  });
  checkSuccess(res, 'Sign');
  const { signature, hmac_signature, public_key, algorithm } = res.data.data;
  const bundle = { data: text, signature, hmac_signature, public_key, algorithm, salt: salt?.toString('base64') };
  if (outFile) {
    fs.writeFileSync(outFile, JSON.stringify(bundle, null, 2));
    console.log(`✅ Signed → ${outFile}  (algorithm: ${algorithm})`);
    console.log(`   Verify with: quantaseal verify --signature-file ${outFile}`);
  } else {
    console.log(JSON.stringify(bundle, null, 2));
  }
}

async function cmdVerify(args) {
  requireApiKey();
  const sigFile = getArg(args, '--signature-file');
  let text, signature, hmac_signature, public_key, salt;
  if (sigFile) {
    const bundle = JSON.parse(fs.readFileSync(sigFile, 'utf8'));
    ({ data: text, signature, hmac_signature, public_key, salt } = bundle);
  } else {
    text = getArg(args, '--text') || getArg(args, '-t');
    signature = getArg(args, '--signature') || getArg(args, '-s');
    hmac_signature = getArg(args, '--hmac-signature');
    public_key = getArg(args, '--public-key');
    salt = getArg(args, '--salt');
  }
  if (!text || !signature || !hmac_signature || !public_key) {
    console.error('Usage: quantaseal verify --signature-file sig.json');
    console.error('       quantaseal verify --text "data" --signature "..." --hmac-signature "..." --public-key "..." [--salt "..."]');
    console.error('(verification requires all the values that `quantaseal sign` returned - it is not enough to pass just the signature)');
    process.exit(1);
  }
  const message = Buffer.from(text, 'utf8');
  const signed = salt ? privateData.digestToSign(message, Buffer.from(salt, 'base64')) : message;
  const res = await apiRequest('POST', '/api/v2/encryption/verify', {
    data: signed.toString('base64'),
    signature,
    hmac_signature,
    public_key,
  });
  checkSuccess(res, 'Verify');
  if (res.data.data.valid) {
    console.log('✅ Signature is valid');
  } else {
    console.error('❌ Signature is INVALID');
    process.exit(1);
  }
}

function askFor(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  return new Promise((resolve) => {
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer.trim());
    });
  });
}

async function vaultStatus() {
  const res = await apiRequest('GET', '/api/v2/vault/private');
  checkSuccess(res, 'Vault status');
  return res.data.data;
}

const MANIFEST_PATH = '/api/v2/vault/private/manifest';

function rememberVersion(keyId, version) {
  const cfg = loadConfigFile();
  if (cfg.vaultVersions?.[keyId] === version) return;
  saveConfigFile({ ...cfg, vaultVersions: { ...cfg.vaultVersions, [keyId]: version } });
}

async function readManifest() {
  const { vaultKey } = getConfig();
  const res = await apiRequest('GET', MANIFEST_PATH);
  checkSuccess(res, 'Vault list check');
  const keyId = privateVault.vaultKeyId(vaultKey);
  const seen = loadConfigFile().vaultVersions?.[keyId] || 0;
  if (!res.data.data) {
    if (seen) fail('The server no longer returns the sealed vault list.');
    return null;
  }
  const manifest = privateVault.openManifest(vaultKey, res.data.data);
  if (manifest.version < seen) fail('The server returned an older list of this vault.');
  rememberVersion(keyId, manifest.version);
  return manifest;
}

async function recordChange(payload, deleted = false) {
  const { vaultKey } = getConfig();
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const current = await readManifest();
    if (!current) fail('The server did not return the sealed list of this vault.');
    const next = privateVault.changedManifest(current, payload.item_id, payload.revision, deleted);
    const res = await apiRequest('PUT', MANIFEST_PATH, privateVault.manifestWrite(vaultKey, next));
    if (res.status === 409) continue;
    checkSuccess(res, 'Vault list update');
    rememberVersion(privateVault.vaultKeyId(vaultKey), next.version);
    return;
  }
  fail('The vault is being changed by others. Try again in a moment.');
}

async function vaultRows() {
  const res = await apiRequest('GET', '/api/v2/vault/entries');
  checkSuccess(res, 'Vault list');
  return res.data.data || [];
}

async function vaultRow(id) {
  const row = (await vaultRows()).find((entry) => entry.id === id);
  if (!row) fail('There is no active vault entry with this ID.');
  return row;
}

function labelled(row, manifest) {
  if (!row.is_private) return row;
  try {
    const { name, type, metadata } = privateVault.openLabel(getConfig().vaultKey, row.private_label);
    const problem = privateVault.entryProblem(manifest, row.id, row.private_label);
    return { ...row, name, credential_type: type, connector: metadata?.connector, problem };
  } catch (err) {
    return { ...row, problem: err.message };
  }
}

async function vaultEntries() {
  if (!getConfig().vaultKey) return { entries: await vaultRows(), missing: [] };
  const before = await readManifest();
  const entries = (await vaultRows()).map((row) => labelled(row, before));
  const returned = new Set(entries.map((entry) => privateVault.itemIdOf(entry.id)));
  const gone = Object.keys(before?.items || {}).filter((id) => !returned.has(id));
  const after = gone.length > 0 ? await readManifest() : null;
  return { entries, missing: gone.filter((id) => Object.hasOwn(after?.items || {}, id)) };
}

async function sealBody(label, plaintext) {
  const { vaultKey } = getConfig();
  if (vaultKey) {
    return {
      private_payload: privateVault.seal(vaultKey, label, plaintext),
      write_proof: privateVault.writeProof(vaultKey),
    };
  }
  if ((await vaultStatus()).mode === 'private') {
    console.error('❌ This account has a private vault and this computer has no vault key. Nothing was sent.');
    console.error('   Run: quantaseal vault use-key | vault join');
    process.exit(1);
  }
  return { name: label.name, credential_type: label.type, plaintext };
}

async function unsealEntry(id) {
  const { vaultKey } = getConfig();
  const manifest = vaultKey ? await readManifest() : null;
  const res = await apiRequest('POST', `/api/v2/vault/unseal/${id}`);
  checkSuccess(res, 'Vault unseal');
  const { private_payload: payload, plaintext, ...data } = res.data.data;
  if (!payload) return { ...data, secret: plaintext, label: null };
  if (!vaultKey) fail('This is a private entry. Your vault key is needed: quantaseal vault use-key');
  const secret = privateVault.open(vaultKey, payload);
  const problem = privateVault.entryProblem(manifest, id, payload);
  if (problem) fail(problem);
  return { ...data, secret, payload, label: privateVault.openLabel(vaultKey, payload) };
}

function rememberVaultKey(vaultKey) {
  saveConfigFile({ ...loadConfigFile(), vaultKey });
  console.log(`✅ Vault key ${privateVault.vaultKeyId(vaultKey)} is ready on this computer (${CONFIG_FILE})`);
}

async function vaultUseKey() {
  const vaultKey = await askFor('Vault key from the recovery kit: ');
  const status = await vaultStatus();
  if (privateVault.vaultKeyId(vaultKey) !== status.key_id) {
    console.error('❌ This is not the vault key of this account.');
    process.exit(1);
  }
  rememberVaultKey(vaultKey);
}

async function vaultJoin() {
  const code = await askFor('Access code: ');
  const res = await apiRequest('POST', '/api/v2/vault/private/invites/claim', {
    invite_id: privateVault.accessCodeId(code),
  });
  checkSuccess(res, 'Access code');
  rememberVaultKey(privateVault.openAccessCode(code, res.data.data));
}

async function vaultMakePrivate(id) {
  if (!id || !getConfig().vaultKey) {
    console.error('Usage: quantaseal vault make-private <entry-id> (needs a vault key on this computer)');
    process.exit(1);
  }
  const row = await vaultRow(id);
  if (row.is_private) fail('This entry is private already.');
  const { secret } = await unsealEntry(id);
  const label = { name: row.name, type: row.credential_type, metadata: row.metadata || {} };
  const body = await sealBody(label, secret);
  const res = await apiRequest('POST', `/api/v2/vault/rotate/${id}`, body);
  checkSuccess(res, 'Vault make-private');
  await recordChange(body.private_payload);
  console.log(`✅ ${row.name} is private now. New entry ID: ${res.data.data.new_entry_id}`);
}

async function cmdVault(args) {
  requireApiKey();
  const subcommand = args[0];

  if (subcommand === 'list' || !subcommand) {
    const { entries, missing } = await vaultEntries();
    if (missing.length > 0) {
      console.error(`⚠️  ${missing.length} entry(ies) on your sealed list were not returned:`);
      for (const id of missing) console.error(`   ${id}`);
      console.error('   They were deleted without your vault key, left out by the server,');
      console.error('   or this API key is limited to other entries.');
    }
    for (const e of entries.filter((entry) => entry.problem)) {
      console.error(`⚠️  Do not use ${e.id}: ${e.problem}`);
    }
    if (entries.length === 0) {
      console.log('No vault entries.');
      return;
    }
    console.log(`${'ID'.padEnd(36)}  ${'NAME'.padEnd(30)}  ${'TYPE'.padEnd(18)}  ALGORITHM`);
    console.log('-'.repeat(100));
    for (const e of entries) {
      console.log(
        `${String(e.id || '').padEnd(36)}  ${String(e.name || '').padEnd(30)}  ${String(e.credential_type || '').padEnd(18)}  ${e.algorithm || ''}`
      );
    }
    console.log(`\n${entries.length} entry(ies)`);
  } else if (subcommand === 'seal') {
    const name = getArg(args, '--name');
    const type = getArg(args, '--type') || 'api_key';
    const secret = getArg(args, '--secret');
    const ttl = getArg(args, '--ttl-days');
    if (!name) {
      console.error('Usage: quantaseal vault seal --name "my-key" --type api_key [--secret "val"] [--ttl-days 30]');
      process.exit(1);
    }
    if (ttl !== null && !(Number.isInteger(Number(ttl)) && Number(ttl) >= 1)) {
      fail('--ttl-days takes a whole number of days, for example 30.');
    }

    let plaintext;
    if (secret) {
      plaintext = { key: secret };
    } else {
      const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
      plaintext = await new Promise((resolve) => {
        rl.question('Secret value: ', (answer) => {
          rl.close();
          resolve({ key: answer });
        });
      });
    }

    const body = await sealBody({ name, type, metadata: {} }, plaintext);
    const res = await apiRequest('POST', '/api/v2/vault/seal', {
      ...body,
      ...(ttl !== null && { ttl_days: Number(ttl) }),
    });
    checkSuccess(res, 'Vault seal');
    if (body.private_payload) await recordChange(body.private_payload);
    const entry = res.data.data;
    console.log(`✅ Sealed`);
    console.log(`   Entry ID:  ${entry.entry_id}`);
    console.log(`   Name:      ${name}`);
    console.log(`   TTL:       ${ttl === null ? 'account default (30 days)' : `${ttl} days`}`);
    if (entry.mpc_enabled) {
      console.log('');
      console.log('⚠️  MPC split custody is enabled for this entry.');
      console.log(`   Custody key (one-time, save now - QuantaSeal cannot recover it if lost):`);
      console.log(`   ${entry.custody_key_hex}`);
    }
  } else if (subcommand === 'unseal') {
    const id = args[1] || getArg(args, '--id');
    if (!id) {
      console.error('Usage: quantaseal vault unseal <entry-id>');
      process.exit(1);
    }
    const { secret, last_accessed_at } = await unsealEntry(id);
    console.log(JSON.stringify(secret, null, 2));
    if (process.stderr.isTTY && last_accessed_at) {
      console.error(`(previously accessed: ${last_accessed_at})`);
    }
  } else if (subcommand === 'delete') {
    const id = args[1] || getArg(args, '--id');
    if (!id) {
      console.error('Usage: quantaseal vault delete <entry-id>');
      process.exit(1);
    }
    const row = getConfig().vaultKey ? await vaultRow(id) : null;
    const res = await apiRequest('DELETE', `/api/v2/vault/entries/${id}`);
    checkSuccess(res, 'Vault delete');
    if (row?.private_label) await recordChange(row.private_label, true);
    console.log(`✅ Vault entry ${id} deleted`);
  } else if (subcommand === 'rotate') {
    const id = args[1] || getArg(args, '--id');
    if (!id) {
      console.error('Usage: quantaseal vault rotate <entry-id>');
      process.exit(1);
    }
    const res = await apiRequest('POST', `/api/v2/vault/rotate/${id}`);
    checkSuccess(res, 'Vault rotate');
    console.log(`✅ Rotated vault entry ${id}`);
    const { new_entry_id: newId, old_entry_id: oldId } = res.data.data;
    if (newId === oldId) {
      console.log('   The entry keeps its ID.');
    } else {
      console.log(`   New entry ID: ${newId}`);
      console.log(`   Old entry ID is now retired: ${oldId}`);
    }
  } else if (subcommand === 'status') {
    const status = await vaultStatus();
    console.log(`Mode:             ${status.mode}`);
    console.log(`Vault key id:     ${status.key_id || '(not set up yet)'}`);
    console.log(`Private entries:  ${status.private_entries}`);
    console.log(`Readable entries: ${status.readable_entries}`);
  } else if (subcommand === 'init') {
    console.error('❌ The vault key is created in the console, under Vault. Then run: quantaseal vault use-key');
    process.exit(1);
  } else if (subcommand === 'use-key') {
    await vaultUseKey();
  } else if (subcommand === 'join') {
    await vaultJoin();
  } else if (subcommand === 'make-private') {
    await vaultMakePrivate(args[1]);
  } else {
    console.error(
      'Usage: quantaseal vault <list|seal|unseal|delete|rotate|status|use-key|join|make-private>'
    );
    process.exit(1);
  }
}

function connectorToken() {
  const given = process.env.QUANTASEAL_CONNECTOR_TOKEN;
  if (given && given.length < 32) fail('QUANTASEAL_CONNECTOR_TOKEN is shorter than 32 characters.');
  if (given) return given;
  const cfg = loadConfigFile();
  if (cfg.connectorToken) return cfg.connectorToken;
  const token = `qsc_${crypto.randomBytes(32).toString('hex')}`;
  saveConfigFile({ ...cfg, connectorToken: token });
  return token;
}

const listArg = (args, flag, fallback = '') =>
  (getArg(args, flag) || fallback).split(',').map((item) => item.trim()).filter(Boolean);

async function connectorAllow(id, args) {
  const { vaultKey } = getConfig();
  const rule = makeRule({
    address: getArg(args, '--address'),
    methods: listArg(args, '--methods', 'GET').map((method) => method.toUpperCase()),
    paths: listArg(args, '--paths', '/'),
    login: getArg(args, '--login') || 'bearer',
    header: getArg(args, '--header')?.toLowerCase(),
    forward: listArg(args, '--forward').map((name) => name.toLowerCase()),
    tokenUrl: getArg(args, '--token-url'),
    scope: getArg(args, '--scope'),
  });
  const { label, secret, payload } = await unsealEntry(id);
  if (!label) fail('The connector works with private entries. Run: quantaseal vault make-private <entry-id>');
  const metadata = { ...label.metadata, connector: rule };
  const changed = privateVault.seal(vaultKey, { ...label, metadata }, secret, payload);
  const res = await apiRequest('POST', `/api/v2/vault/rotate/${id}`, {
    private_payload: changed,
    write_proof: privateVault.writeProof(vaultKey),
  });
  checkSuccess(res, 'Connector rule');
  await recordChange(changed);
  console.log(`✅ ${label.name}: ${rule.methods.join(', ')} to ${rule.address} on ${rule.paths.join(', ')}`);
}

async function connectorList() {
  const { entries } = await vaultEntries();
  const ready = entries.filter((entry) => entry.connector && !entry.problem);
  if (ready.length === 0) console.log('No entry has a connector rule yet.');
  for (const { id, name, connector } of ready) {
    console.log(`${id}  ${name}  ${connector.methods.join(',')} ${connector.address} ${connector.paths.join(',')}`);
  }
}

async function openForConnector(id) {
  const { label, secret, payload } = await unsealEntry(id);
  return { rule: label?.metadata?.connector, secret, revision: payload?.revision };
}

async function connectorStart(port) {
  const log = (line) => console.log(JSON.stringify(line));
  const server = connectorServer({ open: openForConnector, token: connectorToken(), log });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  console.error(`✅ Connector listening on http://127.0.0.1:${server.address().port}`);
  console.error('   Its token: quantaseal connector token');
}

async function cmdConnector(args) {
  const subcommand = args[0];
  if (subcommand === 'token') {
    console.log(connectorToken());
    return;
  }
  requireApiKey();
  if (!getConfig().vaultKey) fail('The connector needs your vault key. Run: quantaseal vault use-key');
  if (subcommand === 'allow' && args[1] && getArg(args, '--address')) {
    await connectorAllow(args[1], args);
  } else if (subcommand === 'list') {
    await connectorList();
  } else if (subcommand === 'start') {
    await connectorStart(parseInt(getArg(args, '--port') || '8620', 10));
  } else {
    fail('Usage: quantaseal connector <allow <entry-id> --address https://...|list|start|token>');
  }
}

async function cmdGuard(args) {
  const tools = { apiRequest, getArg, getConfig, open: openForConnector, folder: path.dirname(CONFIG_FILE) };
  if (args[0] === 'mcp') {
    await guardCommands.bridge();
    return;
  }
  requireApiKey();
  if (!getConfig().vaultKey) fail('The guard needs your vault key. Run: quantaseal vault use-key');
  await guardCommands.run(args, tools);
}

async function cmdIntegrations(args) {
  requireApiKey();
  const subcommand = args[0] || 'list';

  if (subcommand === 'list') {
    const res = await apiRequest('GET', '/api/v2/proxy/integrations');
    checkSuccess(res, 'Integrations list');
    const items = res.data.data?.integrations || [];
    if (items.length === 0) {
      console.log('No integrations configured.');
      return;
    }
    console.log(`${'ID'.padEnd(36)}  ${'NAME'.padEnd(30)}  ${'TYPE'.padEnd(20)}  STATUS`);
    console.log('-'.repeat(100));
    for (const i of items) {
      const status = i.is_active ? '✅ active' : '⏸  inactive';
      console.log(`${String(i.id || '').padEnd(36)}  ${String(i.name || '').padEnd(30)}  ${String(i.system_type || '').padEnd(20)}  ${status}`);
    }
    console.log(`\n${items.length} integration(s)`);
  } else if (subcommand === 'test') {
    const id = args[1] || getArg(args, '--id');
    if (!id) {
      console.error('Usage: quantaseal integrations test <integration-id>');
      process.exit(1);
    }
    process.stdout.write(`Testing integration ${id}...`);
    const res = await apiRequest('POST', `/api/v2/proxy/integrations/${id}/test`);
    checkSuccess(res, 'Integration test');
    const { success, latency_ms, message } = res.data.data;
    if (success) {
      console.log(` ✅ Connected (${latency_ms}ms) - ${message}`);
    } else {
      console.log(` ❌ Failed: ${message}`);
      process.exit(1);
    }
  } else if (subcommand === 'delete') {
    const id = args[1] || getArg(args, '--id');
    if (!id) {
      console.error('Usage: quantaseal integrations delete <integration-id>');
      process.exit(1);
    }
    const res = await apiRequest('DELETE', `/api/v2/proxy/integrations/${id}`);
    checkSuccess(res, 'Integration delete');
    console.log(`✅ Integration ${id} deleted`);
  } else if (subcommand === 'revoke') {
    const id = args[1] || getArg(args, '--id');
    const reason = getArg(args, '--reason') || 'Emergency revocation via CLI';
    if (!id) {
      console.error('Usage: quantaseal integrations revoke <integration-id> [--reason "..."]');
      process.exit(1);
    }
    const res = await apiRequest('POST', `/api/v2/security/emergency-revoke/${id}`, { reason });
    checkSuccess(res, 'Emergency revoke');
    console.log(`✅ Integration ${id} has been emergency-revoked`);
    console.log(`   All proxy requests for this integration are now blocked.`);
  } else {
    console.error('Usage: quantaseal integrations <list|test|delete|revoke>');
    process.exit(1);
  }
}

const FRAMEWORKS = ['soc2', 'iso27001', 'pci_dss', 'hipaa', 'gdpr', 'nist_csf', 'fedramp', 'apra', 'nist_800_53'];

async function cmdCompliance(args) {
  requireApiKey();
  const subcommand = args[0] || 'report';

  if (subcommand === 'report') {
    const framework = getArg(args, '--framework') || getArg(args, '-f') || 'soc2';
    if (!FRAMEWORKS.includes(framework)) {
      console.error(`Unknown framework: ${framework}`);
      console.error(`Supported: ${FRAMEWORKS.join(', ')}`);
      process.exit(1);
    }

    process.stdout.write(`Generating ${framework.toUpperCase()} report...`);
    const res = await apiRequest('POST', `/api/v2/compliance/report/${framework}?format=json`);
    checkSuccess(res, 'Compliance report');
    console.log(' done\n');

    const pkg = res.data;
    console.log(`Framework:    ${pkg.compliance?.framework?.toUpperCase() || framework.toUpperCase()}`);
    console.log(`Score:        ${pkg.compliance?.overall_score}/100`);
    console.log(`Period:       ${pkg.compliance?.period_days} days`);
    console.log(`Generated:    ${pkg.compliance?.generated_at}`);
    console.log(`Sample logs:  ${pkg.sample_audit_logs?.length ?? 0} audit events included as evidence`);
    console.log('');
    console.log('For the full PDF report (executive summary, control-by-control evidence, sample logs),');
    console.log(`use the admin console: app.quantaseal.io/compliance (PDF download is not yet supported in the CLI)`);
  } else if (subcommand === 'all') {
    console.log('Generating reports for all 9 frameworks...\n');
    for (const fw of FRAMEWORKS) {
      const res = await apiRequest('POST', `/api/v2/compliance/report/${fw}?format=json`);
      if (res.status < 400 && res.data?.compliance) {
        const score = res.data.compliance.overall_score;
        const bar = '█'.repeat(Math.round(score / 5)).padEnd(20, '░');
        console.log(`  ${fw.padEnd(15)} ${bar} ${score}/100`);
      } else {
        console.log(`  ${fw.padEnd(15)} ❌ failed`);
      }
    }
  } else {
    console.error('Usage: quantaseal compliance report --framework soc2');
    console.error(`       quantaseal compliance all`);
    console.error(`Frameworks: ${FRAMEWORKS.join(', ')}`);
    process.exit(1);
  }
}

async function cmdAudit(args) {
  requireApiKey();
  const subcommand = args[0] || 'logs';

  if (subcommand === 'logs') {
    const limit = getArg(args, '--limit') || '10';

    const res = await apiRequest('GET', `/api/v2/audit?limit=${limit}`);
    checkSuccess(res, 'Audit logs');
    const logs = res.data.data || [];
    if (logs.length === 0) {
      console.log('No audit events found.');
      return;
    }
    for (const log of logs) {
      const ts = new Date(log.timestamp).toLocaleString();
      const outcome = log.outcome === 'success' ? '✅' : log.outcome === 'failure' ? '❌' : '-';
      console.log(`${outcome}  ${ts}  ${String(log.eventType || '').padEnd(35)}  ${log.actor || 'system'}`);
    }
    console.log(`\n${logs.length} event(s)`);
  } else if (subcommand === 'verify-chain') {
    const fromDate = getArg(args, '--from');
    const toDate = getArg(args, '--to');
    let qs = '';
    if (fromDate) qs += `${qs ? '&' : '?'}from_date=${encodeURIComponent(fromDate)}`;
    if (toDate) qs += `${qs ? '&' : '?'}to_date=${encodeURIComponent(toDate)}`;

    process.stdout.write('Verifying audit chain (hash + ML-DSA-65 signatures)...');
    const res = await apiRequest('GET', `/api/v2/audit/verify-integrity${qs}`);
    if (res.status === 403) {
      console.log('');
      console.error('❌ Audit chain verification requires an active Growth or Enterprise plan.');
      process.exit(1);
    }
    checkSuccess(res, 'Audit chain verification');
    const report = res.data.data;
    if (report.chain_valid && report.signatures_valid) {
      console.log(` ✅ valid (${report.entries_verified} entries verified)`);
    } else {
      console.log('');
      console.error(`❌ chain_valid=${report.chain_valid}  signatures_valid=${report.signatures_valid}`);
      process.exit(1);
    }
    if (report.unsigned_entries) {
      console.log(`   ⚠ ${report.unsigned_entries} unsigned entries in range (pre-dates ML-DSA-65 signing)`);
    }
    console.log(`   Verified at: ${report.verification_timestamp}`);
  } else {
    console.error('Usage: quantaseal audit logs [--limit 10]');
    console.error('       quantaseal audit verify-chain [--from ISO-8601] [--to ISO-8601]');
    process.exit(1);
  }
}

function getArg(args, flag) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return null;
}

async function cmdVerifyConsole(args) {
  const origin = new URL(getArg(args, '--address') ?? CONSOLE_URL).origin;
  const list = getArg(args, '--list');
  const releases = list
    ? JSON.parse(fs.readFileSync(list, 'utf8')).releases
    : await publishedReleases();
  const { release, newest, problems } = await checkConsole(origin, releases);
  if (problems.length) {
    problems.forEach((problem) => console.error(`   ${problem}`));
    throw new Error(
      `${origin} does not match the published console. Do not sign in or type a vault key there. ` +
        'A release may be rolling out: try again in 15 minutes, then write to security@quantaseal.io.'
    );
  }
  const pages = Object.keys(release.pages).length;
  const files = Object.keys(release.files).length;
  console.log(`✅ ${origin} matches release ${release.release} of ${release.published}`);
  console.log(`   ${pages} pages and ${files} files are the same as published.`);
  if (!newest) console.log('   ⚠ This is not the newest published release.');
  console.log('   This covers what was sent to this computer now, not to other people or browsers.');
}

function printUsage() {
  console.log(`
QuantaSeal CLI v${VERSION}
Quantum-safe encryption, vault, and compliance from the command line.

Usage:
  quantaseal <command> [options]

Configuration:
  config set api-key <key>          Save API key to ~/.quantaseal/config.json
  config set base-url <url>         Save API base URL
  config get                        Show current config

Core:
  health                            Check API health
  status                            Show CLI configuration
  encrypt --text <text> --out <f>   Encrypt text, or a file with --file, and save the envelope
  decrypt --file <envelope.json>    Decrypt (needs the full envelope from encrypt) [--out <f>]
  sign --text <data> --out <f>      Sign data (ML-DSA-65), save bundle
  verify --signature-file <f>       Verify a bundle produced by sign

  With a vault key on this computer, encrypt and decrypt work here and send nothing, and sign
  sends a salted digest and not the data. ${READABLE} turns that off for one call.

Vault:
  vault list                        List all sealed credentials
  vault seal --name --type          Seal a new credential (30 days, or --ttl-days up to 90)
  vault unseal <entry-id>           Retrieve a sealed credential
  vault rotate <entry-id>           Re-seal existing value under a fresh key
  vault delete <entry-id>           Delete a vault entry
  vault status                      Show whether the vault is private and which key it uses
  vault use-key                     Use the vault key from a recovery kit on this computer
  vault join                        Get the vault key with a one-time access code
  vault make-private <entry-id>     Encrypt an older entry on this computer

Connector (runs on your side: QuantaSeal sees neither the login nor the traffic):
  connector allow <entry-id> --address https://api.example.com
      [--methods GET,POST] [--paths /v1] [--login bearer|basic|header|oauth2]
      [--header X-API-Key] [--token-url https://...] [--scope ...] [--forward X-Version]
                                    Say where and how this login may be used
  connector list                    Entries the connector may use
  connector start [--port 8620]     Accept requests on this computer only
  connector token                   Show the token your apps send to the connector

Agent Guard (AI agents work with your systems and never see a password or key):
  guard start [--port 8621]         Check and send what your agents ask for
      [--host <address> --cert <file> --key <file>]
                                    Serve other computers too, over TLS
  guard agents                      Agents, and which of them are stopped
  guard stop <agent-id|--all>       Stop an agent now. Waiting requests are cancelled
  guard approvals                   Requests that wait for a person
  guard activity [--limit 20]       What the agents did
  guard mcp                         Connect an AI app to a running guard (MCP over stdio)
                                    Add agents and answer requests in the web console

Gateway (quantum-safe connections for a web system you cannot change; Node.js 24 or 22.20):
  gateway start --cert <file> --key <file> --to http://10.0.0.5:8080
      [--listen 443] [--name intranet] [--strict] [--to-ca <file>]
                                    Take https:// in front of the old system
  gateway check https://<address>   See whether an address takes the hybrid key exchange

Console:
  verify-console                    Compare the web console with the published hashes

Integrations:
  integrations list                 List all integrations
  integrations test <id>            Test integration connectivity
  integrations delete <id>          Delete integration
  integrations revoke <id>          Emergency revoke (key needs connections:write)

Compliance:
  compliance report --framework soc2   Generate compliance report
  compliance all                       Report for all 9 frameworks

Audit:
  audit logs [--limit 10]                    Query immutable audit log (max 100)
  audit verify-chain [--from] [--to]         Server-side hash + ML-DSA-65 signature
                                              verification (Growth/Enterprise only)

Environment:
  QUANTASEAL_API_URL      API base URL (default: ${DEFAULT_API_URL})
  QUANTASEAL_API_KEY      API key for authentication
  QUANTASEAL_VAULT_KEY    Vault key, for a server without a config file
  QUANTASEAL_CONNECTOR_TOKEN  Connector token of at least 32 characters
  QUANTASEAL_AGENT_TOKEN  Token of one agent, for guard mcp
  QUANTASEAL_GUARD_URL    Address of the guard, for guard mcp (default: http://127.0.0.1:8621)

Frameworks: ${FRAMEWORKS.join(', ')}
`);
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command || command === '--help' || command === '-h') {
    printUsage();
    return;
  }

  if (command === '--version' || command === '-v') {
    console.log(VERSION);
    return;
  }

  try {
    switch (command) {
      case 'health':
        await cmdHealth();
        break;
      case 'status':
        await cmdStatus();
        break;
      case 'config':
        await cmdConfig(args.slice(1));
        break;
      case 'encrypt':
        await cmdEncrypt(args.slice(1));
        break;
      case 'decrypt':
        await cmdDecrypt(args.slice(1));
        break;
      case 'sign':
        await cmdSign(args.slice(1));
        break;
      case 'verify':
        await cmdVerify(args.slice(1));
        break;
      case 'vault':
        await cmdVault(args.slice(1));
        break;
      case 'connector':
        await cmdConnector(args.slice(1));
        break;
      case 'gateway':
        await gatewayCommands.run(args.slice(1), { apiRequest, getArg, getConfig });
        break;
      case 'guard':
        await cmdGuard(args.slice(1));
        break;
      case 'verify-console':
        await cmdVerifyConsole(args.slice(1));
        break;
      case 'integrations':
        await cmdIntegrations(args.slice(1));
        break;
      case 'compliance':
        await cmdCompliance(args.slice(1));
        break;
      case 'audit':
        await cmdAudit(args.slice(1));
        break;
      default:
        console.error(`Unknown command: ${command}`);
        printUsage();
        process.exit(1);
    }
  } catch (err) {
    console.error(`❌ ${err.message}`);
    process.exit(1);
  }
}

main();
