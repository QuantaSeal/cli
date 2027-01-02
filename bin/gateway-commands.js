const fs = require('fs');
const os = require('os');
const { checkAddress, createGateway } = require('./gateway');
const { version } = require('../package.json');

const REPORT_MS = 60_000;
const NAME = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$/;

function readListen(text) {
  const match = /^(?:\[?([^\]]*?)\]?:)?(\d{1,5})$/.exec(text);
  if (!match || Number(match[2]) > 65_535) throw new Error('--listen takes a port or <address>:<port>.');
  return { host: match[1] || undefined, port: Number(match[2]) };
}

const load = (files) => ({ cert: fs.readFileSync(files.cert), key: fs.readFileSync(files.key) });

const stamp = (files) => `${fs.statSync(files.cert).mtimeMs} ${fs.statSync(files.key).mtimeMs}`;

/** Takes over a renewed certificate without a restart. */
function watchCertificate(gateway, files) {
  let known = stamp(files);
  return () => {
    try {
      const now = stamp(files);
      if (now === known) return;
      gateway.setCertificate(load(files));
      known = now;
      console.error('✅ The renewed certificate is in use.');
    } catch {
      console.error('⚠ The new certificate could not be read. The earlier one stays in use.');
    }
  };
}

/** Tells the account how many connections were quantum-safe: a name and two numbers, nothing about visitors. */
function reporter(gateway, apiRequest, about) {
  let isBusy = false;
  return async () => {
    if (isBusy) return;
    isBusy = true;
    const counts = gateway.takeCounts();
    try {
      const res = await apiRequest('POST', '/api/v2/gateways/report', { ...about, ...counts });
      if (res.status >= 400) throw new Error(`HTTP ${res.status}`);
    } catch (err) {
      gateway.giveBack(counts);
      console.error(`⚠ The numbers could not be reported (${err.message}). The gateway works on.`);
    } finally {
      isBusy = false;
    }
  };
}

async function start(args, { apiRequest, getArg, getConfig }) {
  const files = { cert: getArg(args, '--cert'), key: getArg(args, '--key') };
  const to = getArg(args, '--to');
  if (!files.cert || !files.key || !to) {
    throw new Error('Usage: quantaseal gateway start --cert <file> --key <file> --to http://10.0.0.5:8080');
  }
  const name = getArg(args, '--name') || os.hostname().replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 63);
  if (!NAME.test(name)) throw new Error('--name takes up to 63 letters, digits, spaces, dots, _ and -.');
  const { host, port } = readListen(getArg(args, '--listen') || '443');
  const strict = args.includes('--strict');
  const caFile = getArg(args, '--to-ca');
  const gateway = createGateway({ ...load(files), to, strict, toCa: caFile && fs.readFileSync(caFile) });
  await new Promise((resolve, reject) => {
    gateway.front.once('error', reject);
    gateway.front.listen({ host, port }, resolve);
  });
  console.error(`✅ Gateway "${name}" takes https:// on port ${gateway.front.address().port} and passes it to ${to}`);
  console.error(
    strict
      ? '   Visitors without the hybrid key exchange X25519MLKEM768 are turned away.'
      : '   Visitors that offer X25519MLKEM768 always get it. Older ones get normal TLS and are counted as other.'
  );
  if (to.startsWith('http://')) console.error('   The step from here to that system is not encrypted. Keep it on your own network.');
  const jobs = [watchCertificate(gateway, files)];
  const isReporting = Boolean(getConfig().apiKey);
  const report = reporter(gateway, apiRequest, { name, strict, version });
  if (isReporting) jobs.push(report);
  else console.error('   No API key is set, so nothing is reported to your account.');
  if (isReporting) await report();
  setInterval(() => jobs.forEach((job) => job()), REPORT_MS);
  const stop = async () => {
    if (isReporting) await report();
    gateway.close();
    process.exit(0);
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
}

async function check(args) {
  const address = args[1];
  if (!address) throw new Error('Usage: quantaseal gateway check https://your-system.example');
  const full = address.includes('://') ? address : `https://${address}`;
  if (!URL.canParse(full)) throw new Error('This is not an address. Example: https://your-system.example');
  const { isHybrid, version: tlsVersion, group, isTrusted, problem } = await checkAddress(full);
  if (problem) throw new Error(problem);
  console.log(`${isHybrid ? '✅ Quantum-safe' : '❌ Not quantum-safe'} key exchange: ${tlsVersion} with ${group || 'RSA'}`);
  if (!isTrusted) console.log('   ⚠ This computer does not trust the certificate.');
  console.log('   This is the connection to this address only, not what happens behind it.');
  if (!isHybrid) process.exitCode = 1;
}

async function run(args, tools) {
  if (args[0] === 'start') return start(args, tools);
  if (args[0] === 'check') return check(args);
  throw new Error('Usage: quantaseal gateway <start|check>');
}

module.exports = { readListen, run };
