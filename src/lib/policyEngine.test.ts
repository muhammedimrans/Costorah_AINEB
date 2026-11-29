import test from 'node:test';
import assert from 'node:assert/strict';
import {
  calculatePolicyClassScale,
  evaluateFailOpenAudit,
  POLICY_DIMENSIONS,
} from './policyEngine';

test('POLICY_DIMENSIONS separates 6 network-enforceable and 8 L7 dimensions', () => {
  assert.equal(POLICY_DIMENSIONS.length, 14);
  const netDims = POLICY_DIMENSIONS.filter((d) => d.networkEnforceable);
  const l7Dims = POLICY_DIMENSIONS.filter((d) => !d.networkEnforceable);
  assert.equal(netDims.length, 6);
  assert.equal(l7Dims.length, 8);
});

test('calculatePolicyClassScale matches Phase 6B theoretical bounds and O(P) compression at 1M agents', () => {
  const result = calculatePolicyClassScale({
    agentCount: 1_000_000,
    templateCount: 40,
    networkExceptionRate: 0,
    requestsPerAgentPerSec: 0.1,
    destinationsPerClass: 12,
    upstreamProtocol: 'h2',
    highRiskIsolatedPct: 0,
  });

  assert.equal(result.theoreticalMaxPPolicy, 2239488000);
  assert.equal(result.theoreticalMaxPNetwork, 86400);
  assert.equal(result.activePNetwork, 40);
  assert.equal(result.perPrincipalRoutes, 1000001);
  assert.ok(result.policyClassRoutes <= 45);
  assert.equal(result.totalRps, 100000);
  assert.equal(result.ed25519VerifyCoresNative, 11); // 100,000 / 9,189 = 10.88 -> 11 cores
});

test('calculatePolicyClassScale reflects protocol attribution frontier (H1 vs H2 vs H3 QUIC)', () => {
  const h1 = calculatePolicyClassScale({
    agentCount: 100_000,
    templateCount: 40,
    networkExceptionRate: 0.05,
    requestsPerAgentPerSec: 0.1,
    destinationsPerClass: 12,
    upstreamProtocol: 'h1',
    highRiskIsolatedPct: 0,
  });
  const h2 = calculatePolicyClassScale({
    agentCount: 100_000,
    templateCount: 40,
    networkExceptionRate: 0.05,
    requestsPerAgentPerSec: 0.1,
    destinationsPerClass: 12,
    upstreamProtocol: 'h2',
    highRiskIsolatedPct: 0,
  });
  const h3 = calculatePolicyClassScale({
    agentCount: 100_000,
    templateCount: 40,
    networkExceptionRate: 0.05,
    requestsPerAgentPerSec: 0.1,
    destinationsPerClass: 12,
    upstreamProtocol: 'h3_quic',
    highRiskIsolatedPct: 0,
  });

  assert.equal(h1.networkAttributionExactRate, 1.0);
  assert.equal(h2.networkAttributionExactRate, 0.1084);
  assert.equal(h3.networkAttributionExactRate, 0.0107);
});

test('evaluateFailOpenAudit detects all 6 silent fail-opens and verifies remediated state', () => {
  const vulnerable = evaluateFailOpenAudit({
    clearRouteCache: false,
    rdsAtomicRename: false,
    identityServiceSignedTokens: false,
    maxStalenessDeadlineSec: 0,
    ebpfCompositeKey: false,
    policyClassClusterRouting: false,
  });

  assert.equal(vulnerable.overallSafe, false);
  assert.equal(vulnerable.vulnerableCount, 6);
  assert.equal(vulnerable.verifiedCount, 0);

  const hardened = evaluateFailOpenAudit({
    clearRouteCache: true,
    rdsAtomicRename: true,
    identityServiceSignedTokens: true,
    maxStalenessDeadlineSec: 5,
    ebpfCompositeKey: true,
    policyClassClusterRouting: true,
  });

  assert.equal(hardened.overallSafe, true);
  assert.equal(hardened.vulnerableCount, 0);
  assert.equal(hardened.verifiedCount, 6);
});
