const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

/** A certificate for this test run only. The key never leaves the temporary folder. */
function makeCertificate(t, name = 'localhost') {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-'));
  t.after(() => fs.rmSync(folder, { recursive: true }));
  const files = { cert: path.join(folder, 'cert.pem'), key: path.join(folder, 'key.pem') };
  const names = `subjectAltName=DNS:${name},IP:127.0.0.1`;
  const curve = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2'];
  execFileSync(
    'openssl',
    ['req', '-x509', ...curve, '-subj', `/CN=${name}`, '-addext', names, '-keyout', files.key, '-out', files.cert],
    { stdio: 'ignore' }
  );
  return { files, cert: fs.readFileSync(files.cert), key: fs.readFileSync(files.key) };
}

module.exports = { makeCertificate };
