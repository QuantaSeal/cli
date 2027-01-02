/**
 * Compares the console that a server sends to this computer with the hashes QuantaSeal published for its releases.
 *
 * The list is kept on GitHub and not on the servers that send the console, so changing the console alone is noticed.
 * A page is the same for everybody except for its one-time number, so the whole page is compared. The check sees what
 * this computer receives now; it cannot see what a server sends to somebody else or to a signed-in browser.
 */

const crypto = require('node:crypto');

const CONSOLE_URL = 'https://app.quantaseal.io';
const RELEASES_URL = 'https://raw.githubusercontent.com/QuantaSeal/cli/main/console-releases.json';
const POLICY_HEADER = 'content-security-policy';
const NONCE = /'nonce-([A-Za-z0-9+/=]{20,})'/;
const AT_ONCE = 8;

const digest = (data) => crypto.createHash('sha512').update(data).digest('base64');

/** Protected pages are sent only to a browser with a session cookie. This one has no account in it and opens nothing. */
function pageCookie() {
  const claims = Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 600 }));
  return `accessToken=e30.${claims.toString('base64url')}.none`;
}

async function get(url, headers = {}) {
  const res = await fetch(url, {
    headers,
    redirect: 'manual',
    signal: AbortSignal.timeout(30_000),
  });
  return { status: res.status, headers: res.headers, body: Buffer.from(await res.arrayBuffer()) };
}

/** The page and its rules with the one-time number taken out, or null when the server does not send a page. */
async function readPage(origin, path, signedIn) {
  const res = await get(origin + path, signedIn ? { cookie: pageCookie() } : {});
  if (res.status !== 200) return null;
  const policy = res.headers.get(POLICY_HEADER) ?? '';
  const nonce = NONCE.exec(policy)?.[1];
  if (!nonce) return { policy, hash: '', nonce: '' };
  const page = res.body.toString('utf8').replaceAll(nonce, 'NONCE');
  return { policy: policy.replaceAll(nonce, 'NONCE'), hash: digest(page), nonce };
}

async function forEach(items, work) {
  const queue = [...items];
  const worker = async () => {
    while (queue.length) await work(queue.shift());
  };
  await Promise.all(Array.from({ length: AT_ONCE }, worker));
}

/** Describe the console at `origin`, for the published list. `files` are the paths of everything it can load. */
async function describeConsole(origin, name, published, paths, files) {
  const release = { release: name, published, policy: '', pages: {}, files: {} };
  for (const path of [...paths].sort()) {
    const open = await readPage(origin, path, false);
    const page = open ?? (await readPage(origin, path, true));
    if (!page) continue;
    if (!page.nonce) throw new Error(`${path} has no one-time number in its rules.`);
    release.policy ||= page.policy;
    if (page.policy !== release.policy) throw new Error(`${path} has other rules than the rest.`);
    release.pages[path] = { hash: page.hash, signedIn: open === null };
  }
  for (const file of [...files].sort()) {
    const res = await get(origin + file);
    if (res.status !== 200) throw new Error(`${file} answered ${res.status}.`);
    release.files[file] = digest(res.body);
  }
  return release;
}

/** Which release the console at `origin` is, and everything about it that differs from the published hashes. */
async function checkConsole(origin, releases) {
  if (!Array.isArray(releases) || !releases.length) throw new Error('The published list is empty.');
  const first = await readPage(origin, '/login', false);
  if (!first) throw new Error('The console did not send its sign-in page.');
  const release = releases.find((r) => r.pages['/login']?.hash === first.hash);
  if (!release) {
    return { release: null, newest: false, problems: ['/login is not from a published release'] };
  }

  const problems = [];
  const nonces = new Set([first.nonce]);
  await forEach(Object.entries(release.pages), async ([path, known]) => {
    const page = await readPage(origin, path, known.signedIn);
    if (!page) problems.push(`${path} was not sent`);
    else if (page.hash !== known.hash) problems.push(`${path} is different`);
    else if (page.policy !== release.policy) problems.push(`${path} has different rules`);
    else if (nonces.has(page.nonce)) problems.push(`${path} repeats a one-time number`);
    if (page) nonces.add(page.nonce);
  });
  await forEach(Object.entries(release.files), async ([file, known]) => {
    const res = await get(origin + file);
    if (res.status !== 200) problems.push(`${file} was not sent`);
    else if (digest(res.body) !== known) problems.push(`${file} is different`);
  });
  return { release, newest: release === releases[0], problems: problems.sort() };
}

async function publishedReleases(url = RELEASES_URL) {
  const res = await get(url);
  if (res.status !== 200) throw new Error(`The published list answered ${res.status}.`);
  return JSON.parse(res.body.toString('utf8')).releases;
}

module.exports = { CONSOLE_URL, checkConsole, describeConsole, publishedReleases };
