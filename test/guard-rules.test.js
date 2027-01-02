const assert = require('node:assert');
const test = require('node:test');
const { isPolicy, isWithin, matching } = require('../bin/guard-rules');

const rule = (decide, paths, more = {}) => ({ decide, methods: ['GET', 'POST'], paths, ...more });
const decisions = (rules, method, path) => matching(rules, method, path).map(({ decide }) => decide);

test('an allowed path covers itself and what is below it, nothing else', () => {
  const rules = [rule('allow', ['/v1/customers', '/v1/orders/*/notes'])];
  for (const path of ['/v1/customers', '/v1/customers/', '/v1/customers/7', '/v1/orders/9/notes', '/v1/orders/9/notes/1']) {
    assert.deepEqual(decisions(rules, 'GET', path), ['allow'], path);
  }
  const refused = ['/v1', '/v1/customersX', '/v1/Customers', '/v1/orders/9', '/v1/orders/notes', '/v1/orders/a/b/notes', '/'];
  for (const path of refused) assert.deepEqual(decisions(rules, 'GET', path), [], path);
  assert.deepEqual(decisions(rules, 'DELETE', '/v1/customers'), []);
  assert.deepEqual(decisions(rules, 'HEAD', '/v1/customers'), ['allow']);
});

test('no other spelling of a path gets around a limiting rule', () => {
  const rules = [rule('allow', ['/']), rule('ask', ['/v1/refunds', '/v1/charges/*/refund'])];
  const spellings = [
    '/v1/refunds',
    '/v1/Refunds',
    '/V1/REFUNDS/',
    '/v1/%72efunds',
    '/v1/%2572efunds',
    '/v1/refunds.json',
    '/v1/refunds;x=1',
    '/v1;a=b/refunds',
    '/v1/refunds/77',
    '/v1/charges/ch_1/refund',
    '/v1/charges/ch_1/refunds',
    '/v1/\uff52efunds',
  ];
  for (const path of spellings) assert.ok(decisions(rules, 'POST', path).includes('ask'), path);
  const hidden = ['/v1//refunds', '/v1/./refunds', '/v1/a/../refunds', '/v1/a%2f..%2frefunds', '/v1/%2e%2e/x', '/v1\\refunds', '/v1/%zz'];
  for (const path of hidden) assert.deepEqual(decisions(rules, 'POST', path), [], path);
  assert.deepEqual(decisions(rules, 'POST', '/v1/customers'), ['allow']);
});

const json = (body, query = '', type = 'application/json') => ({ query, headers: { 'content-type': type }, body });
const form = (body) => json(body, '', 'application/x-www-form-urlencoded');
const LIMIT = { field: 'amount', value: 5000 };

test('an amount passes only when the body states it clearly', () => {
  const clear = [
    json('{"amount":5000}'),
    json('{"amount":"49.50","note":"amount: 9"}'),
    json('{"amount":1}', '', 'application/json; charset=UTF-8'),
    form('charge=ch_1&amount=5000'),
  ];
  for (const request of clear) assert.equal(isWithin(LIMIT, request), true, request.body);
  const unclear = [
    json('{"amount":5001}'),
    json('{"amount":-1}'),
    json('{"amount":1e9}'),
    json('{"amount":"1e9"}'),
    json('{"amount":" 5"}'),
    json('{"amount":[1]}'),
    json('{"amount":null}'),
    json('{}'),
    json('{"amount":1,"amount":9999}'),
    json('{"amount":1,"\\u0061mount":9999}'),
    json('{"amount":1,"Amount":9999}'),
    json('{"amount":1,"x":[{"a":1,"a":2}]}'),
    json('{"amount":1}{"amount":9999}'),
    json('[{"amount":1}]'),
    json('{"amount":1}', '?amount=9999'),
    json('{"amount":1}', '', 'text/plain'),
    json('{"amount":1}', '', 'application/json; charset=utf-7'),
    json('{"amount":1}', '', 'application/json, application/x-www-form-urlencoded'),
    json(undefined),
    form('amount=1&amount=9999'),
    form('amount=1&amount[]=9999'),
    form('amount=1&AMOUNT=9999'),
    form('amount=1;amount=9999'),
    form('amount=1&%61mount=9999'),
    form('charge=ch_1'),
  ];
  for (const request of unclear) assert.equal(isWithin(LIMIT, request), false, request.body);
});

test('an amount may sit deeper in the body', () => {
  const limit = { field: 'amount.value', value: 50 };
  assert.equal(isWithin(limit, json('{"amount":{"value":"50.00","currency":"AUD"}}')), true);
  assert.equal(isWithin(limit, json('{"amount":{"value":"50.01"}}')), false);
  assert.equal(isWithin(limit, json('{"amount":{"VALUE":"9","value":"5"}}')), false);
  assert.equal(isWithin(limit, json('{"amount":50}')), false);
});

test('rules this version does not understand stop the agent', () => {
  const policy = (changes, ruleChanges) => ({
    name: 'Helper',
    token: 'a'.repeat(64),
    per_hour: 60,
    access: [{ entry: 'e', rules: [rule('allow', ['/v1'], ruleChanges)] }],
    ...changes,
  });
  assert.equal(isPolicy(policy({}, { up_to: LIMIT, per_day: 3 })), true);
  const wrong = [
    policy({ token: 'x' }),
    policy({ per_hour: -1 }),
    policy({ per_hour: undefined }),
    policy({ access: undefined }),
    policy({}, { only_on_weekdays: true }),
    policy({}, { decide: 'maybe' }),
    policy({}, { methods: [] }),
    policy({}, { paths: ['v1'] }),
    policy({}, { per_day: '3' }),
    policy({}, { up_to: { field: 'amount', value: '9' } }),
  ];
  for (const each of wrong) assert.equal(isPolicy(each), false, JSON.stringify(each));
});
