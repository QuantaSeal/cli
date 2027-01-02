const assert = require('node:assert');
const test = require('node:test');
const format = require('../bin/guard-format');
const vectors = require('./guard-vectors.json');

const { vault_key: key, agent_id: agentId, approval_id: approvalId, batch_id: batchId } = vectors;

test('reads what every other client wrote', () => {
  const agent = { id: agentId, revision: vectors.revision, policy: vectors.sealed_policy };
  assert.deepEqual(format.openPolicy(key, agent), vectors.policy);
  const approval = { id: approvalId, agent_id: agentId, request: vectors.sealed_request };
  const request = format.openRequest(key, approval);
  assert.deepEqual(request, vectors.request);
  assert.equal(format.requestDigest(request), vectors.digest);
  const batch = { id: batchId, agent_id: agentId, content: vectors.sealed_lines };
  assert.deepEqual(format.openActivity(key, batch), vectors.lines);
  for (const [decision, proof] of Object.entries(vectors.proofs)) {
    assert.equal(format.decisionProof(key, { approvalId, agentId, digest: vectors.digest, decision }), proof);
  }
});

test('a sealed object opens only in its own place', () => {
  const agent = { id: agentId, revision: vectors.revision, policy: vectors.sealed_policy };
  const wrong = [{ ...agent, revision: 4 }, { ...agent, id: batchId }, { ...agent, policy: vectors.sealed_request }];
  for (const each of wrong) assert.throws(() => format.openPolicy(key, each));
  const approval = { id: approvalId, agent_id: batchId, request: vectors.sealed_request };
  assert.throws(() => format.openRequest(key, approval));
});
