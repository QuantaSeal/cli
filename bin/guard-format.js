const crypto = require('crypto');
const { keyedProof, openObject, sealObject } = require('./private-vault');

const sha256 = (text) => crypto.createHash('sha256').update(text).digest('hex');

const newAgentToken = () => `qsag_${crypto.randomBytes(32).toString('hex')}`;

const sealPolicy = (vaultKey, agentId, revision, policy) =>
  sealObject(vaultKey, 'guard-agent', policy, agentId, String(revision));

const openPolicy = (vaultKey, { id, revision, policy }) =>
  openObject(vaultKey, 'guard-agent', policy, id, String(revision));

const sealRequest = (vaultKey, approvalId, agentId, content) =>
  sealObject(vaultKey, 'guard-approval', content, approvalId, agentId);

const openRequest = (vaultKey, { id, agent_id: agentId, request }) =>
  openObject(vaultKey, 'guard-approval', request, id, agentId);

const sealActivity = (vaultKey, batchId, agentId, lines) =>
  sealObject(vaultKey, 'guard-activity', { lines }, batchId, agentId);

const openActivity = (vaultKey, { id, agent_id: agentId, content }) =>
  openObject(vaultKey, 'guard-activity', content, id, agentId).lines;

/** The digest of everything the approver sees. Both sides make it from the same JSON text. */
const requestDigest = (content) => sha256(JSON.stringify(content));

const decisionProof = (vaultKey, { approvalId, agentId, digest, decision }) =>
  keyedProof(vaultKey, 'guard-decision', approvalId, agentId, digest, decision);

module.exports = {
  decisionProof,
  newAgentToken,
  openActivity,
  openPolicy,
  openRequest,
  requestDigest,
  sealActivity,
  sealPolicy,
  sealRequest,
  sha256,
};
