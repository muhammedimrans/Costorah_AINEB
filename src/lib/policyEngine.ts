export interface PolicyDimension {
  id: string;
  label: string;
  cardinality: number;
  networkEnforceable: boolean;
  layer: 'L3/L4 Kernel & Pool (P_network)' | 'L7 Request Verifier (P_policy)';
  exampleValues: string[];
}

export const POLICY_DIMENSIONS: PolicyDimension[] = [
  {
    id: 'destination_set',
    label: 'Destination Set',
    cardinality: 12,
    networkEnforceable: true,
    layer: 'L3/L4 Kernel & Pool (P_network)',
    exampleValues: ['github-api', 'internal-git', 'snowflake-dw', 'public-web-read'],
  },
  {
    id: 'ports',
    label: 'Allowed Ports',
    cardinality: 4,
    networkEnforceable: true,
    layer: 'L3/L4 Kernel & Pool (P_network)',
    exampleValues: ['443', '8443', '5432', '22'],
  },
  {
    id: 'protocol',
    label: 'Transport Protocol',
    cardinality: 3,
    networkEnforceable: true,
    layer: 'L3/L4 Kernel & Pool (P_network)',
    exampleValues: ['TCP/TLS-H2', 'TCP/TLS-H1', 'UDP/QUIC-H3'],
  },
  {
    id: 'network_zone',
    label: 'Network Zone',
    cardinality: 5,
    networkEnforceable: true,
    layer: 'L3/L4 Kernel & Pool (P_network)',
    exampleValues: ['corp-prod', 'corp-dev', 'dmz-sandbox', 'restricted-pci', 'airgap-research'],
  },
  {
    id: 'tenant',
    label: 'Enterprise Tenant / BU',
    cardinality: 20,
    networkEnforceable: true,
    layer: 'L3/L4 Kernel & Pool (P_network)',
    exampleValues: ['bu-finance', 'bu-engineering', 'bu-legal', 'bu-clinical'],
  },
  {
    id: 'geography',
    label: 'Sovereign Geography',
    cardinality: 6,
    networkEnforceable: true,
    layer: 'L3/L4 Kernel & Pool (P_network)',
    exampleValues: ['us-east', 'eu-central-gdpr', 'ap-northeast', 'uk-sovereign'],
  },
  {
    id: 'data_class',
    label: 'Data Classification',
    cardinality: 4,
    networkEnforceable: false,
    layer: 'L7 Request Verifier (P_policy)',
    exampleValues: ['public', 'internal', 'confidential', 'restricted-pii'],
  },
  {
    id: 'risk',
    label: 'Dynamic Risk Tier',
    cardinality: 3,
    networkEnforceable: false,
    layer: 'L7 Request Verifier (P_policy)',
    exampleValues: ['normal-pooled', 'elevated-monitored', 'high-isolated'],
  },
  {
    id: 'time_window',
    label: 'Temporal Access Window',
    cardinality: 3,
    networkEnforceable: false,
    layer: 'L7 Request Verifier (P_policy)',
    exampleValues: ['business-hours', '24x7-automated', 'maintenance-window'],
  },
  {
    id: 'user_privilege',
    label: 'Delegating Human Privilege',
    cardinality: 4,
    networkEnforceable: false,
    layer: 'L7 Request Verifier (P_policy)',
    exampleValues: ['reader', 'contributor', 'admin', 'breakglass-sre'],
  },
  {
    id: 'agent_privilege',
    label: 'Agent Capability Scope',
    cardinality: 4,
    networkEnforceable: false,
    layer: 'L7 Request Verifier (P_policy)',
    exampleValues: ['read-only', 'tool-exec-sandboxed', 'code-write', 'payment-initiate'],
  },
  {
    id: 'runtime_posture',
    label: 'Runtime Attestation Posture',
    cardinality: 3,
    networkEnforceable: false,
    layer: 'L7 Request Verifier (P_policy)',
    exampleValues: ['attested-cgroup', 'container-verified', 'unverified-quarantine'],
  },
  {
    id: 'device_posture',
    label: 'Origin Device Posture',
    cardinality: 3,
    networkEnforceable: false,
    layer: 'L7 Request Verifier (P_policy)',
    exampleValues: ['managed-edr', 'cloud-workload', 'byod-restricted'],
  },
  {
    id: 'rate_limit',
    label: 'L7 Token/Request Quota',
    cardinality: 5,
    networkEnforceable: false,
    layer: 'L7 Request Verifier (P_policy)',
    exampleValues: ['10-rpm', '60-rpm', '300-rpm', '1200-rpm', 'burst-unlimited'],
  },
];

export interface ScaleSimulationInput {
  agentCount: number; // e.g., 1000 to 1000000
  templateCount: number; // default 40 organizational templates
  networkExceptionRate: number; // 0.0 to 1.0 (e.g. 0.05 = 5%)
  requestsPerAgentPerSec: number; // e.g. 0.01, 0.1, 1.0
  destinationsPerClass: number; // e.g. 12
  upstreamProtocol: 'h1' | 'h2' | 'h3_quic';
  highRiskIsolatedPct: number; // e.g. 0.001 (0.1% high risk isolated)
}

export interface ScaleSimulationResult {
  agentCount: number;
  theoreticalMaxPPolicy: number;
  theoreticalMaxPNetwork: number;
  activePPolicy: number;
  activePNetwork: number;
  pNetworkOverN: number;
  perPrincipalRoutes: number;
  policyClassRoutes: number;
  perPrincipalConfigMB: number;
  policyClassConfigKB: number;
  perPrincipalStartupSec: number;
  policyClassStartupSec: number;
  perPrincipalRssMB: number;
  policyClassRssMB: number;
  perPrincipalLatencyP50Ms: number;
  policyClassLatencyP50Ms: number;
  upstreamConnections: number;
  networkAttributionExactRate: number;
  l7AuditCompletenessRate: number;
  ebpfActiveEntries: number;
  ebpfPreallocRamMB: number;
  ebpfLookupP50Us: number;
  totalRps: number;
  ed25519VerifyCoresNative: number;
  ed25519VerifyCoresPythonFloor: number;
  ed25519SignCoresControlPlane: number;
}

export function calculatePolicyClassScale(input: ScaleSimulationInput): ScaleSimulationResult {
  const N = Math.max(10, Math.min(10_000_000, Math.round(input.agentCount)));
  const templates = Math.max(1, Math.min(500, Math.round(input.templateCount)));
  const exc = Math.max(0, Math.min(1, input.networkExceptionRate));
  const rpsPerAgent = Math.max(0.001, input.requestsPerAgentPerSec);
  const dests = Math.max(1, Math.round(input.destinationsPerClass));

  const theoreticalMaxPPolicy = POLICY_DIMENSIONS.reduce((acc, d) => acc * d.cardinality, 1); // 2,239,488,000
  const theoreticalMaxPNetwork = POLICY_DIMENSIONS.filter((d) => d.networkEnforceable).reduce(
    (acc, d) => acc * d.cardinality,
    1
  ); // 86,400

  // Empirical curve calibrated directly to Phase 6B results_phase6b.json
  // At exc=0: P_network = templates (40).
  // With network exceptions, single-dimension perturbations off 40 templates saturate near ~1,788
  const maxReachableFromTemplates = Math.min(
    theoreticalMaxPNetwork,
    templates + templates * 44
  );
  const exceptionSpread =
    exc === 0
      ? 0
      : Math.round(
          (maxReachableFromTemplates - templates) *
            (1 - Math.exp(-exc * 11.5)) *
            (1 - Math.exp(-N / 35000))
        );

  const activePNetwork = Math.min(
    N,
    Math.min(theoreticalMaxPNetwork, templates + exceptionSpread)
  );

  const nonNetSpread = Math.round(
    templates * 21 * (1 - Math.exp(-(exc + 0.05) * 8)) * (1 - Math.exp(-N / 25000))
  );
  const activePPolicy = Math.min(N, activePNetwork + nonNetSpread);

  const pNetworkOverN = Number((activePNetwork / N).toFixed(6));

  // Route & Envoy memory/startup baselines from Phase 6 real Envoy 1.31.0 measurements
  const perPrincipalRoutes = N + 1;
  const policyClassRoutes = activePNetwork + 1;

  const perPrincipalConfigMB = Number(((N / 100_000) * 16.3).toFixed(2));
  const policyClassConfigKB = Number(((policyClassRoutes / 3) * 1.635).toFixed(2));

  const perPrincipalStartupSec = Number(((N / 100_000) * 21.59).toFixed(2));
  const policyClassStartupSec = Number((0.25 + (policyClassRoutes / 10_000) * 0.18).toFixed(2));

  const perPrincipalRssMB = Math.round(50 + (N / 100_000) * 342);
  const policyClassRssMB = Math.round(51 + (policyClassRoutes / 10_000) * 3.4);

  const perPrincipalLatencyP50Ms = Number((0.48 + (N / 100_000) * 3.62).toFixed(2));
  const policyClassLatencyP50Ms = Number((0.48 + (policyClassRoutes / 100_000) * 0.35).toFixed(2));

  // Upstream connections & attribution depend on transport protocol (Phase 4 & 4B & 5)
  const totalRps = Math.round(N * rpsPerAgent);
  const highRiskIsolatedConnections = Math.round(N * Math.max(0, Math.min(0.05, input.highRiskIsolatedPct)));

  let upstreamConnections = activePNetwork + highRiskIsolatedConnections;
  let networkAttributionExactRate = 0.1084; // HTTP/2 multiplexed baseline

  if (input.upstreamProtocol === 'h1') {
    // HTTP/1.1 is O(concurrency) not O(P), preserves 100% attribution
    const estimatedConcurrency = Math.max(activePNetwork, Math.min(N, Math.ceil(totalRps * 0.035)));
    upstreamConnections = estimatedConcurrency + highRiskIsolatedConnections;
    networkAttributionExactRate = 1.0;
  } else if (input.upstreamProtocol === 'h2') {
    upstreamConnections = activePNetwork + highRiskIsolatedConnections;
    networkAttributionExactRate = highRiskIsolatedConnections > 0
      ? Number(Math.min(1, 0.1084 + (highRiskIsolatedConnections / Math.max(1, upstreamConnections)) * 0.89).toFixed(4))
      : 0.1084;
  } else {
    // HTTP/3 over QUIC: 98.93% short-header encrypted DCIDs -> 1.07% wire observability
    upstreamConnections = activePNetwork + highRiskIsolatedConnections;
    networkAttributionExactRate = 0.0107;
  }

  // eBPF verdict map: keyed by (enforcement_id, daddr, dport) -> activePNetwork * dests
  const ebpfActiveEntries = activePNetwork * dests;
  // ~94 bytes/entry preallocated in BPF_MAP_TYPE_HASH (87 MB per 1M entries)
  const ebpfPreallocRamMB = Number((Math.max(ebpfActiveEntries, 65536) * 0.000087).toFixed(2));
  const ebpfLookupP50Us = ebpfActiveEntries <= 100_000 ? 1.51 : ebpfActiveEntries <= 1_000_000 ? 1.65 : 1.73;

  // Crypto capacity from Phase 6B OpenSSL 3.0.13 C benchmark (9,189 verify+sha256/s/core, 21,790 sign/s/core)
  const ed25519VerifyCoresNative = Math.max(1, Math.ceil(totalRps / 9189));
  const ed25519VerifyCoresPythonFloor = Math.max(1, Math.ceil(totalRps / 6376));
  // 60s token TTL -> N / 60 mints per second
  const mintsPerSec = N / 60;
  const ed25519SignCoresControlPlane = Math.max(1, Math.ceil(mintsPerSec / 21790));

  return {
    agentCount: N,
    theoreticalMaxPPolicy,
    theoreticalMaxPNetwork,
    activePPolicy,
    activePNetwork,
    pNetworkOverN,
    perPrincipalRoutes,
    policyClassRoutes,
    perPrincipalConfigMB,
    policyClassConfigKB,
    perPrincipalStartupSec,
    policyClassStartupSec,
    perPrincipalRssMB,
    policyClassRssMB,
    perPrincipalLatencyP50Ms,
    policyClassLatencyP50Ms,
    upstreamConnections,
    networkAttributionExactRate,
    l7AuditCompletenessRate: 1.0,
    ebpfActiveEntries,
    ebpfPreallocRamMB,
    ebpfLookupP50Us,
    totalRps,
    ed25519VerifyCoresNative,
    ed25519VerifyCoresPythonFloor,
    ed25519SignCoresControlPlane,
  };
}

export interface FailOpenConfigState {
  clearRouteCache: boolean; // Phase 5: ext_authz clear_route_cache: true
  rdsAtomicRename: boolean; // Phase 4B: atomic rename vs in-place write
  identityServiceSignedTokens: boolean; // Phase 6B/7: service-signed vs agent-held key
  maxStalenessDeadlineSec: number; // Phase 7: <= 5s fail-closed on partition (0 = disabled)
  ebpfCompositeKey: boolean; // Phase 6B: (enforcement_id, daddr, dport) vs (daddr, dport)
  policyClassClusterRouting: boolean; // Phase 4: cluster/class routing vs broken envoy.string filter state
}

export interface FailOpenFinding {
  id: string;
  phaseDiscovered: string;
  title: string;
  status: 'FAIL_OPEN_VULNERABLE' | 'FAIL_CLOSED_VERIFIED';
  severity: 'CRITICAL' | 'HIGH';
  silentSymptom: string;
  rootCause: string;
  remediationConfig: string;
}

export function evaluateFailOpenAudit(cfg: FailOpenConfigState): {
  overallSafe: boolean;
  vulnerableCount: number;
  verifiedCount: number;
  findings: FailOpenFinding[];
} {
  const findings: FailOpenFinding[] = [
    {
      id: 'FO-01',
      phaseDiscovered: 'Phase 5 (§6)',
      title: 'Envoy ext_authz Route-Cache Bypass',
      status: cfg.clearRouteCache ? 'FAIL_CLOSED_VERIFIED' : 'FAIL_OPEN_VULNERABLE',
      severity: 'CRITICAL',
      silentSymptom:
        'High-risk isolated agents receive HTTP 200 OK routed over the default shared c_allow pool (0/2 routed correctly).',
      rootCause:
        'Envoy selects the route BEFORE ext_authz runs. Injected x-verified-policy-class headers are ignored unless route cache is cleared.',
      remediationConfig: 'clear_route_cache: true in envoy.filters.http.ext_authz',
    },
    {
      id: 'FO-02',
      phaseDiscovered: 'Phase 4B (§6)',
      title: 'File-Based RDS In-Place Write Revocation Silence',
      status: cfg.rdsAtomicRename ? 'FAIL_CLOSED_VERIFIED' : 'FAIL_OPEN_VULNERABLE',
      severity: 'CRITICAL',
      silentSymptom:
        'Revoked agent continues receiving HTTP 200 OK indefinitely (>10s observed, 0 errors emitted in Envoy log).',
      rootCause:
        'Envoy filesystem watcher monitors directory rename events (MOVED_TO); writing RDS YAML in-place never fires a reload.',
      remediationConfig: 'Write temp file + atomic rename(tmp, rds.yaml) -> 3ms propagation',
    },
    {
      id: 'FO-03',
      phaseDiscovered: 'Phase 6B (§5 Attack #11)',
      title: 'Agent-Held Signing Key Delegation Swap (act.human Forgery)',
      status: cfg.identityServiceSignedTokens ? 'FAIL_CLOSED_VERIFIED' : 'FAIL_OPEN_VULNERABLE',
      severity: 'CRITICAL',
      silentSymptom:
        'Compromised agent mints a cryptographically valid Ed25519 WPT claiming act.human = "ceo@corp.example" and passes gateway verification.',
      rootCause:
        'When the agent holds the token-signing key, signature verification proves agent workload possession but cannot authenticate human delegation.',
      remediationConfig: 'Identity-Service-Signed WPT tokens; agent holds PoP key only, never claim-minting key',
    },
    {
      id: 'FO-04',
      phaseDiscovered: 'Phase 7 (RQ-P7-03 / RQ-P7-07)',
      title: 'Control-Plane Partition Unbounded Stale-Allow Window',
      status:
        cfg.maxStalenessDeadlineSec > 0 && cfg.maxStalenessDeadlineSec <= 5
          ? 'FAIL_CLOSED_VERIFIED'
          : 'FAIL_OPEN_VULNERABLE',
      severity: 'CRITICAL',
      silentSymptom:
        'Gateway isolated from control-plane revocation stream continues authorizing revoked agents until token TTL or indefinitely.',
      rootCause:
        'Last-known-good policy caching without a hard heartbeat staleness deadline prioritizes availability over revocation enforcement.',
      remediationConfig: 'Enforce max_staleness_ms: 5000 heartbeat deadline; fail closed for sensitive routes on expiry',
    },
    {
      id: 'FO-05',
      phaseDiscovered: 'Phase 6B (RQ9)',
      title: 'Destination-Only eBPF Verdict Map Collision',
      status: cfg.ebpfCompositeKey ? 'FAIL_CLOSED_VERIFIED' : 'FAIL_OPEN_VULNERABLE',
      severity: 'HIGH',
      silentSymptom:
        'Restricted Agent B connects to shared destination 10.20.1.5:443 because Allowed Agent A wrote ALLOW to (daddr, dport).',
      rootCause:
        'At cgroup/connect4, a (daddr, dport) map key holds only one verdict across all co-resident agent policy classes.',
      remediationConfig: 'Key BPF_MAP_TYPE_HASH by struct policy_key { __u64 enforcement_id; __u32 daddr; __u16 dport; }',
    },
    {
      id: 'FO-06',
      phaseDiscovered: 'Phase 4 (§3)',
      title: 'Non-Hashable envoy.string Filter-State Pool Collapse',
      status: cfg.policyClassClusterRouting ? 'FAIL_CLOSED_VERIFIED' : 'FAIL_OPEN_VULNERABLE',
      severity: 'HIGH',
      silentSymptom:
        'set_filter_state with envoy.string and shared_with_upstream: ONCE collapses all policy classes onto 1 shared upstream socket.',
      rootCause:
        'Envoy StringAccessorImpl does not inherit from Envoy::Hashable; dynamic_cast<const Hashable*> returns nullptr in pool key builder.',
      remediationConfig: 'Route via policy-class clusters + SO_MARK / cgroup_id carrier (or custom Hashable C++ FilterState object)',
    },
  ];

  const vulnerableCount = findings.filter((f) => f.status === 'FAIL_OPEN_VULNERABLE').length;
  const verifiedCount = findings.length - vulnerableCount;

  return {
    overallSafe: vulnerableCount === 0,
    vulnerableCount,
    verifiedCount,
    findings,
  };
}
