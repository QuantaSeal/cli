const { isPlain } = require('./connector');

const NUMBER = /^\d{1,15}(\.\d{1,6})?$/;
const JSON_STRINGS = /"(?:[^"\\]|\\.)*"(\s*:)?/g;

const words = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replaceAll('\\*', '[^/]+');
const withoutSlash = (path) => path.replace(/\/+$/, '');

/** One `*` in a rule stands for one step of the path. */
const permits = (rule, path) => new RegExp(`^${words(withoutSlash(rule))}(/|$)`).test(path);

/** The path as a forgiving server may read it. */
function plainest(path) {
  let text = path;
  for (let turn = 0; turn < 3; turn += 1) text = decodeURIComponent(text);
  return text
    .normalize('NFKC')
    .toLowerCase()
    .replace(/;[^/]*/g, '');
}

/** A rule that limits also covers other spellings and everything that merely starts like it. */
const limits = (rule, path) => new RegExp(`^${words(withoutSlash(rule).toLowerCase())}`).test(path);

function readPath(path) {
  if (!isPlain(path)) return null;
  try {
    return plainest(path);
  } catch {
    return null;
  }
}

/** The rules that speak about this request. None means: not allowed. */
function matching(rules, method, path) {
  const spelled = readPath(path);
  if (spelled === null || !isPlain(spelled)) return [];
  const asked = method === 'HEAD' ? 'GET' : method;
  return rules.filter(
    (rule) =>
      rule.methods.includes(asked) &&
      rule.paths.some((each) => (rule.decide === 'allow' ? permits(each, path) : limits(each, spelled)))
  );
}

const keysOf = (value) =>
  value && typeof value === 'object'
    ? Object.values(value).reduce((sum, each) => sum + keysOf(each), Array.isArray(value) ? 0 : Object.keys(value).length)
    : 0;

/** Parses JSON in which no name occurs twice: two readers could pick different ones. */
function strictJson(text) {
  const value = JSON.parse(text);
  const names = [...text.matchAll(JSON_STRINGS)].filter(([, colon]) => colon).length;
  return names === keysOf(value) ? value : undefined;
}

function jsonField(text, name) {
  let value = strictJson(text);
  for (const step of name.split('.')) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
    const similar = Object.keys(value).filter((key) => key.toLowerCase() === step.toLowerCase());
    if (similar.length !== 1 || similar[0] !== step) return undefined;
    value = value[step];
  }
  return value;
}

function formField(text, name) {
  if (text.includes(';')) return undefined;
  const similar = [...new URLSearchParams(text)].filter(([key]) =>
    key.toLowerCase().trim().startsWith(name.toLowerCase())
  );
  return similar.length === 1 && similar[0][0] === name ? similar[0][1] : undefined;
}

const KINDS = { 'application/json': jsonField, 'application/x-www-form-urlencoded': formField };

/** True only when the body states the number clearly and it is not above the limit. */
function isWithin({ field, value }, { query, headers, body }) {
  const [kind, ...extra] = String(headers['content-type'] || '').toLowerCase().split(';');
  const read = KINDS[kind.trim()];
  const plain = extra.every((part) => /^\s*(charset="?utf-8"?)?\s*$/.test(part));
  if (!read || !plain || query || typeof body !== 'string') return false;
  let found;
  try {
    found = read(body, field);
  } catch {
    return false;
  }
  const isNumber = typeof found === 'number' || typeof found === 'string';
  return isNumber && NUMBER.test(String(found)) && Number(found) <= value;
}

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
const isCount = (value) => Number.isSafeInteger(value) && value >= 0;
const isText = (value) => typeof value === 'string' && value.length > 0;

function isRule({ decide, methods, paths, up_to: upTo, per_day: perDay }) {
  return (
    ['allow', 'ask', 'refuse'].includes(decide) &&
    Array.isArray(methods) &&
    methods.length > 0 &&
    methods.every((method) => METHODS.includes(method)) &&
    Array.isArray(paths) &&
    paths.length > 0 &&
    paths.every((path) => isText(path) && path.startsWith('/') && isPlain(path)) &&
    (upTo === undefined || (isText(upTo.field) && Number.isFinite(upTo.value) && upTo.value >= 0)) &&
    (perDay === undefined || isCount(perDay))
  );
}

/** A rule this version does not understand stops the agent: it never counts as "no limit". */
function isPolicy({ name, token, per_hour: perHour, access }) {
  const known = ['decide', 'methods', 'paths', 'up_to', 'per_day'];
  return (
    isText(name) &&
    /^[0-9a-f]{64}$/.test(token) &&
    isCount(perHour) &&
    Array.isArray(access) &&
    access.every(
      ({ entry, rules }) =>
        isText(entry) &&
        Array.isArray(rules) &&
        rules.every((rule) => isRule(rule) && Object.keys(rule).every((key) => known.includes(key)))
    )
  );
}

module.exports = { isPolicy, isWithin, matching };
