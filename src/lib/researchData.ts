export interface CompetitorAnalysis {
  vendor: string;
  product: string;
  enforcementPlane: string;
  identityGranularity: string;
  dataPlaneScaling: string;
  delegationIntegrity: string;
  silentFailOpenProtection: string;
  evidenceClass: 'DEMONSTRATED' | 'SUPPORTED' | 'INFERRED';
  whereTheyWin: string;
  ourWedgeAgainstThem: string;
}

export const COMPETITOR_MATRIX: CompetitorAnalysis[] = [
  {
    vendor: 'Riptides Labs',
    product: 'Riptides Kernel Agent Identity (kTLS / SPIFFE)',
    enforcementPlane: 'L4 Kernel Module + kTLS Credential Injection',
    identityGranularity: 'Per-Process (syscall level); fails on in-process multi-session pooling',
    dataPlaneScaling: 'O(Processes) — 1 kernel identity per OS process',
    delegationIntegrity: 'Claimed composite process + human identity at kernel connect',
    silentFailOpenProtection: 'Unverified for Envoy/xDS multiplexed proxy chains',
    evidenceClass: 'SUPPORTED',
    whereTheyWin:
      'Already productized kernel-level SPIFFE X.509 issuance and connect-time policy for 1-process-per-agent workloads.',
    ourWedgeAgainstThem:
      'Riptides breaks when a single Python/Node agent runtime multiplexes 4+ human sessions over 1 pooled HTTP/2 socket (Phase 2 F1/F2). AegisClass operates at the L7->L4 boundary with Identity-Service-Signed WPTs + O(P_network) policy-class pooling.',
  },
  {
    vendor: 'Microsoft',
    product: 'Entra Agent ID + Conditional Access',
    enforcementPlane: 'L7 Cloud Identity Control Plane',
    identityGranularity: 'Agent Blueprint & Instance ID in Entra Directory',
    dataPlaneScaling: 'Cloud IDP elastic (~900M identities), no local kernel data-plane',
    delegationIntegrity: 'Strong OAuth2/OIDC human sponsor & owner governance',
    silentFailOpenProtection: 'N/A — relies on downstream gateways to enforce network policy',
    evidenceClass: 'INFERRED',
    whereTheyWin:
      'Owns the enterprise human + agent directory, sponsor lifecycle, and OAuth/OIDC governance plane.',
    ourWedgeAgainstThem:
      'Entra is an Identity Plane, not a Data-Plane Enforcer. We consume Entra Agent IDs upstream and compile them into O(P_network) signed policy classes enforced at the customer gateway and eBPF connect4 hook.',
  },
  {
    vendor: 'Palo Alto Networks',
    product: 'Prisma AIRS & Cortex AgentiX',
    enforcementPlane: 'L7 SaaS / API Agent Gateway & Prompt Inspection',
    identityGranularity: 'SaaS RBAC mapping agents to human creators',
    dataPlaneScaling: 'Heavy L7 inspection proxy; no published O(P) pool compression',
    delegationIntegrity: 'Human creator mapping; lacks per-request WPT proof-of-possession',
    silentFailOpenProtection: 'Vulnerable to confused-deputy & shadow data paths under prompt poisoning',
    evidenceClass: 'INFERRED',
    whereTheyWin:
      'Deep L7 prompt inspection, DLP, MCP tool payload scanning, and enterprise CISO distribution.',
    ourWedgeAgainstThem:
      'Position AegisClass as the deterministic, open-standards (Envoy/APISIX + eBPF + WIMSE WPT) customer-hosted data plane with provable <=5s revocation and zero per-agent routing state.',
  },
  {
    vendor: 'Cisco',
    product: 'Duo Agent Directory + AI Defense / MCP Gateway',
    enforcementPlane: 'L7 MCP Gateway + Short-Lived JIT Tokens',
    identityGranularity: 'Duo-mapped agent-to-human owner + JIT session tokens',
    dataPlaneScaling: 'Stateless token validation at MCP gateway',
    delegationIntegrity: 'Short-lived JIT tokens; proprietary MCP broker coupling',
    silentFailOpenProtection: 'No public formal verification of Envoy/xDS fail-open modes',
    evidenceClass: 'INFERRED',
    whereTheyWin:
      'Strong MCP tool brokerage combined with Duo human MFA and zero-trust access graph.',
    ourWedgeAgainstThem:
      'Vendor-neutral enforcement across non-MCP APIs, raw HTTP/2, HTTP/3 QUIC, and kernel L4 connect4 hooks without locking into Cisco SASE.',
  },
  {
    vendor: 'Isovalent / Cilium',
    product: 'Cilium Enterprise eBPF Service Mesh',
    enforcementPlane: 'L3/L4 Kernel eBPF + Optional Envoy L7 Sidecar',
    identityGranularity: '32-bit label-derived Pod/Endpoint security ID (~16k–64k default cap)',
    dataPlaneScaling: 'O(Endpoints) — ~10 KiB memory per pod at 50k pods',
    delegationIntegrity: 'Workload SPIFFE mTLS; no human-to-agent session delegation claim',
    silentFailOpenProtection: 'Pod-level only; cannot separate multiplexed sessions on 1 TCP socket',
    evidenceClass: 'SUPPORTED',
    whereTheyWin:
      'Gold standard for Kubernetes L3/L4 container network policy and eBPF datapath speed.',
    ourWedgeAgainstThem:
      'Cilium identities are pod/endpoint-scoped, not request/delegation-scoped. AegisClass feeds verified L7 policy classes into eBPF (enforcement_id, daddr, dport) maps so Cilium/eBPF can enforce human-delegated agent classes.',
  },
  {
    vendor: 'Envoy / Istio (CNCF)',
    product: 'Stock Envoy 1.31 + ext_authz + RDS',
    enforcementPlane: 'L7 Proxy + Connection Pool Partitioning',
    identityGranularity: 'Per-request JWT/ext_authz + Cluster routing',
    dataPlaneScaling: 'O(N) if routed per-principal (3.9 GB RSS @ 1M); O(P) only with our Policy-Class architecture',
    delegationIntegrity: 'Requires custom Identity-Service-Signed WPT verifier',
    silentFailOpenProtection: 'Fails open silently on 4 stock pitfalls discovered in Phases 4–5',
    evidenceClass: 'DEMONSTRATED',
    whereTheyWin:
      'Ubiquitous cloud-native L7 proxy foundation deployed across almost every modern enterprise.',
    ourWedgeAgainstThem:
      'Stock Envoy fails open silently without clear_route_cache: true, fails to hash envoy.string in connection pools, drops in-place RDS revocations, and lacks %UPSTREAM_STREAM_ID%. Our product hardened control plane makes Envoy/APISIX safe and O(P) scalable.',
  },
];

export interface PhaseAnalysisSummary {
  phaseId: string;
  title: string;
  date: string;
  coreQuestion: string;
  headlineVerdict: string;
  keyMetrics: string[];
  whatWasFalsified: string;
  productImplication: string;
  files: string[];
}

export const PHASE_SUMMARIES: PhaseAnalysisSummary[] = [
  {
    phaseId: 'Phase 1',
    title: 'Co-Resident Agent Individuation & Selector Empty-Intersection',
    date: '2026-08-26',
    coreQuestion:
      'Can stock SPIRE or Linux process attributes individuate 4 identical co-resident AI agents sharing a binary, UID, cgroup, and IP?',
    headlineVerdict:
      'PROVEN IMPOSSIBLE FOR STOCK ATTESTORS: Out of 17 Linux process facts, the intersection of (a) varies per instance, (b) kernel-authoritative/unforgeable, and (c) predictable before spawn for registration entries is strictly EMPTY.',
    keyMetrics: [
      '4 co-resident agents -> 1 identical SPIFFE ID issued',
      '17 kernel/process attributes tested -> 0 satisfy all 3 attestation axioms',
      'PID space (32,768) wraps around in 11.9 seconds at 2,721 spawns/sec (TOCTOU hazard)',
    ],
    whatWasFalsified:
      'Falsified the assumption that stock workload identity (SPIFFE/SPIRE unix attestor) can distinguish co-resident agent instances or multi-threaded sessions inside one agent runtime process.',
    productImplication:
      'Do not sell "per-process workload identity" as AI agent security. Real agent frameworks (LangGraph, CrewAI, AutoGen, vLLM tool workers) multiplex multiple human sessions inside one OS process.',
    files: [
      '/phase1 test/PHASE1_REPORT.md',
      '/phase1 test/attestor.py',
      '/phase1 test/run_experiment.py',
      '/phase1 test/results.json',
    ],
  },
  {
    phaseId: 'Phase 2',
    title: 'Socket-Anchor Falsification & Commercial Prior-Art (Riptides)',
    date: '2026-08-26',
    coreQuestion:
      'Is the kernel socket cookie (bpf_get_socket_cookie) a valid security anchor for binding an agent session to a network flow?',
    headlineVerdict:
      'FALSIFIED: Real Python/Node HTTP clients pool and multiplex connections. 4 concurrent human-delegated sessions share 1 socket cookie. Furthermore, SCM_RIGHTS file-descriptor passing transfers socket identity intact to any process.',
    keyMetrics: [
      'F1 Connection Pooling: 4 principals -> 1 socket (1:4 ratio)',
      'F2 HTTP/2 Multiplexing: 4 concurrent streams interleaved on 1 socket cookie',
      'F4 SCM_RIGHTS: Socket cookie (5) unchanged after FD transfer to unrelated process',
    ],
    whatWasFalsified:
      'Destroyed Phase 1’s own recommendation to use the kernel socket as the security anchor, and discovered Riptides Labs already commercialized kernel-level per-process SPIFFE + kTLS.',
    productImplication:
      'Abandon custom L3/L4 agent identity protocols (AIBP). Session attribution MUST be established at L7 via per-request cryptographic proof (WIMSE WPT), then translated into an L4 enforcement policy class.',
    files: [
      '/phase2_report/PHASE2_REPORT.md',
      '/phase2_report/falsify_socket_anchor.py',
      '/phase2_report/results_falsification.json',
      '/Claude_Phase2_AI_Agent_Binding_Research_Query.md',
    ],
  },
  {
    phaseId: 'Phase 3',
    title: 'L7-to-L4 Demultiplexing Cost & The O(P) Equivalence Theorem',
    date: '2026-08-26',
    coreQuestion:
      'How can an L4 5-tuple firewall enforce Alice=ALLOW, Bob=DENY, Carol=RESTRICT without L7 awareness, and what does it cost at 1M agents?',
    headlineVerdict:
      'SEPARATION THEOREM PROVEN: Enforcement correctness is O(distinct policy classes), whereas network-layer attribution is O(principals). Keying upstream pools by Policy Class collapses 800 principals to 4 connections (200x reduction) while keeping L4 enforcement 100% accurate.',
    keyMetrics: [
      'Shared pool L4 enforcement accuracy: 0/3 (INSUFFICIENT)',
      'Per-principal demux: 3/3 accurate, but 1.0x linear FD blowup (500 agents = 1,000 FDs)',
      'Per-Policy-Class pooling: 800 agents across 4 classes -> 4 upstream connections (200x reduction)',
    ],
    whatWasFalsified:
      'Falsified the need for a new L7-to-L4 network wire protocol. Connection pool partitioning at the L7 gateway translates L7 identity into L4-enforceable 5-tuples.',
    productImplication:
      'This is our core architectural patent/moat: compile complex enterprise agent policies into O(P_network) equivalence classes at the gateway.',
    files: [
      '/phase3_report/PHASE3_REPORT.md',
      '/phase3_report/demux_experiment.py',
      '/phase3_report/eqclass_experiment.py',
      '/phase3_report/results_eqclass.json',
      '/Claude_Phase3_L7_to_Network_Enforcement_Research_Query.md',
    ],
  },
  {
    phaseId: 'Phase 4 & 4B',
    title: 'Real Envoy 1.31.0 Validation, TLS HTTP/2 Blinding & 3 Upstream Defects',
    date: '2026-08-26',
    coreQuestion:
      'Does stock Envoy 1.31.0 support principal pool partitioning via configuration, and how do TLS + HTTP/2 affect network-layer attribution and revocation?',
    headlineVerdict:
      '3 SILENT DEFECTS DISCOVERED: (1) Stock envoy.string filter state does NOT implement Hashable::hash(), silently failing to partition pools; (2) %UPSTREAM_STREAM_ID% does not exist in Envoy 1.31; (3) File-based RDS revocation silently fails on in-place writes (0 errors), requiring atomic rename (3ms).',
    keyMetrics: [
      'HTTP/1.1 policy-class pooling: 100% network attribution, but scales O(concurrency) = 148 conns @ c=64',
      'TLS HTTP/2 policy-class pooling: O(P) = 2 conns @ c=64 (74x fewer), 10.8% time-window attribution, 0% wire frame parseability',
      'RDS revocation propagation: Never (>10s silent fail-open) on in-place write vs 3ms on atomic rename',
    ],
    whatWasFalsified:
      'Falsified Phase 3’s claim that stock Envoy set_filter_state partitions connection pools out-of-the-box, and proved TLS HTTP/2 stream IDs cannot be joined or observed on the wire.',
    productImplication:
      'Our control plane must never rely on stock envoy.string filter state or in-place RDS file writes, and must treat L7 gateway audit logs—not L4 packet capture—as the authoritative principal attribution record.',
    files: [
      '/phase4_report/PHASE4_REPORT.md',
      '/phase4_report/attribution_experiment.py',
      '/phase4_report/envoy_partition.yaml',
      '/phase4_report/phase4_results.json',
      '/Phase4B_report/PHASE4B_REPORT.md',
      '/Phase4B_report/fs_tls.yaml',
      '/Phase4B_report/h2_observer.py',
      '/Phase4B_report/phase4b_results.json',
      '/Phase_4_Real_World_Validation_and_Testing.md',
      '/Phase_4B_Validation_Tests_and_Verification.md',
    ],
  },
  {
    phaseId: 'Phase 5',
    title: 'Real Kernel eBPF (cgroup/connect4), Ed25519 WPT & HTTP/3 QUIC',
    date: '2026-08-26',
    coreQuestion:
      'Does real kernel eBPF enforcement work at cgroup/connect4, how does HTTP/3 QUIC behave, and does ext_authz route hybrid high-risk agents safely?',
    headlineVerdict:
      'CRITICAL FAIL-OPEN DISCOVERED: Envoy ext_authz without clear_route_cache: true routes 100% of high-risk isolated agents to the default c_allow pool with HTTP 200 OK. Real eBPF connect4 enforces pre-connection with <1us overhead. QUIC encrypts 98.93% of short-header DCIDs.',
    keyMetrics: [
      'Envoy ext_authz without clear_route_cache: 0/2 high-risk agents isolated (silent HTTP 200 fail-open)',
      'Envoy ext_authz with clear_route_cache: true: 2/2 high-risk agents isolated + 6 pooled across 4 clusters',
      'HTTP/3 QUIC wire observability: 1.07% long-header handshake packets parseable; 98.93% opaque short-headers',
      'Ed25519 WPT authz: 7/7 attacks blocked, 147 legitimate requests allowed',
    ],
    whatWasFalsified:
      'Proved that QUIC makes L4 network attribution strictly worse than TCP (1.07% vs TCP connection boundaries) and that connect4 eBPF hooks cannot see L7 headers or SNI.',
    productImplication:
      'Hybrid risk-tiered pooling (dedicated upstream pool for high-risk agents, shared O(P) pools for normal agents) + eBPF connect4 enforcement is the ideal enterprise data-plane architecture.',
    files: [
      '/phase5_report/PHASE5_REPORT.md',
      '/phase5_report/authz.py',
      '/phase5_report/enforce.bpf.c',
      '/phase5_report/quic_observer.py',
      '/phase5_report/phase5_results.json',
      '/Phase_5_Final_Technical_Validation_AI_Agent_Corporate_Network.md',
    ],
  },
  {
    phaseId: 'Phase 6 & 6B',
    title: '1M-Agent Scale, 10M eBPF Verdict Map, OpenSSL C Benchmark & Delegation Swap Attack',
    date: '2026-08-26',
    coreQuestion:
      'Can the architecture scale to 1,000,000 agents and 10,000,000 eBPF rules, does P_network explode under 14 enterprise policy dimensions, and is agent-signed WPT secure?',
    headlineVerdict:
      '1M SCALE PROVEN + DELEGATION SWAP VULNERABILITY FOUND: Routing on signed policy_class keeps Envoy at 3–40 routes (52 MB RSS, 0.25s startup, 0.49ms p50) vs 3.9 GB RSS and 216s startup for per-agent routing. However, agent-held signing keys allowed Attack #11 (delegation_swapped: forged act.human).',
    keyMetrics: [
      'Envoy @ 1M agents (Policy-Class vs Per-Principal): 1.6 KB vs 163 MB config | 0.25s vs 216s startup | 52 MB vs 3.9 GB RSS',
      '14 Policy Dimensions: P_policy max = 2.24 Billion, but P_network max = 86,400 (realistic templates = 40; with 5% exceptions @ 1M = 1,761)',
      'Native C OpenSSL Ed25519 verify+SHA256: 9,189 ops/s/core (1.44x Python, 98% time in elliptic curve math -> 11 cores for 100k RPS)',
      'eBPF (enforcement_id, daddr, dport) map @ 10M entries: 1.73us p50 lookup, 331,715 updates/s, 87 MB prealloc per 1M entries',
    ],
    whatWasFalsified:
      'Falsified Phase 6’s assumption that destination-only eBPF keys (daddr, dport) suffice, falsified the 3–5x native Ed25519 speedup myth (measured 1.44x), and broke the agent-held signing key model via delegation swap.',
    productImplication:
      'Tokens MUST be signed by the Identity Service (never self-minted by the agent), and eBPF maps must be keyed by (enforcement_identity, daddr, dport) with max_entries sized to P_network * destinations.',
    files: [
      '/phase6_report/PHASE6_REPORT.md',
      '/phase6_report/capacity.py',
      '/phase6_report/route_scale.py',
      '/phase6_report/results_phase6.json',
      '/phase6b_report/PHASE6B_REPORT.md',
      '/phase6b_report/ed25519_bench.c',
      '/phase6b_report/policy_class.py',
      '/phase6b_report/policy_enforce.bpf.c',
      '/phase6b_report/results_phase6b.json',
      '/Phase_6_Corporate_AI_Agent_Security_Tool_Prototype_Validation.md',
      '/Phase_6B_Full_Scale_Validation_and_Research_Gap_Check.md',
    ],
  },
  {
    phaseId: 'Phase 7 & ADR Roadmap',
    title: 'Research Closure, 24-Attack Regression, <=5s Max-Staleness Revocation & Product ADR',
    date: '2026-10-24',
    coreQuestion:
      'Can the corrected Identity-Service-Signed architecture pass all 24 adversarial token tests, bound multi-gateway revocation staleness to <=5s under partition, and merge with the commercial API Security Gateway roadmap?',
    headlineVerdict:
      'PROTOCOL RESEARCH CLOSED (DECISION A/C) -> PRODUCT READY: Replacing agent-signed claims with Identity-Service-Signed WPTs blocks all 24/24 spoofing/delegation vectors. Adding a 5-second max-staleness heartbeat deadline prevents partitioned gateways from allowing revoked agents indefinitely.',
    keyMetrics: [
      '24/24 adversarial token regression tests blocked (0 unexpected ALLOW, including act.human delegation swap)',
      'Multi-gateway revocation window bounded to <= 5.0 seconds via fail-closed staleness deadline',
      '6 reproducible silent fail-opens codified into automated continuous verification checks',
    ],
    whatWasFalsified:
      'Falsified the belief that short JWT TTLs (60s) alone guarantee sub-5-second revocation or safe behavior during a control-plane partition.',
    productImplication:
      'Combine the general-purpose customer-hosted API Gateway (security_gateway_product_roadmap_adr.md) with the Phase 1–7 AI Agent Policy-Class & eBPF engine into one flagship commercial product: AegisClass.',
    files: [
      '/Phase_7_Final_Validation_Remediation_and_Research_Closure.md',
      '/deep-research-report.md',
      '/security_gateway_product_roadmap_adr.md',
      '/AI_Agent_Network_Security_Research_2026.md',
      '/AI_Agent_Network_Security_Research_Improved_v2.md',
    ],
  },
];

export interface ProductPillar {
  id: string;
  number: string;
  title: string;
  subtitle: string;
  researchProof: string;
  customerPainSolved: string;
  capabilities: string[];
}

export const UNIFIED_PRODUCT_PILLARS: ProductPillar[] = [
  {
    id: 'pillar-1',
    number: '01',
    title: 'Identity-Service-Signed WPT & Policy-Class Control Plane',
    subtitle: 'Eliminates delegation forgery (Attack #11) and compresses 1M agents into O(P_network) routes',
    researchProof:
      'Validated in Phase 6B & Phase 7: reduces Envoy route state at 1,000,000 agents from 163 MB / 3.9 GB RSS / 216s startup down to 1.6 KB / 52 MB RSS / 0.25s startup.',
    customerPainSolved:
      'Enterprises deploying hundreds of thousands of ephemeral AI agents hit firewall rule exhaustion, 200-second proxy reload outages, and confused-deputy attacks where compromised agents forge human delegator identities.',
    capabilities: [
      'Consumes upstream human & agent identities from Microsoft Entra Agent ID, Okta, or SPIFFE/SPIRE',
      'Mints short-lived Ed25519 tokens signed by the Identity Service baking in act.human, policy_class, and network_class',
      'Separates 14 enterprise policy dimensions into 8 L7-enforced attributes and 6 network-enforceable dimensions (P_network <= 40–1,761)',
      'Enforces <=5s max-staleness revocation heartbeat so partitioned gateways fail closed rather than allowing revoked agents',
    ],
  },
  {
    id: 'pillar-2',
    number: '02',
    title: 'Customer-Hosted Hybrid L7 + Kernel eBPF Data Plane',
    subtitle: 'Combines Envoy/APISIX + OWASP Coraza WAF + cgroup/connect4 eBPF enforcement in the customer VPC',
    researchProof:
      'Validated in Phase 5 & Phase 6B + ADR-002/003/004: 1.65us p50 eBPF lookup at 10M rules, 331K map updates/sec, and zero sensitive payload leakage outside the customer cloud.',
    customerPainSolved:
      'CISOs refuse to route sensitive internal database queries, code repositories, or regulated PII through a vendor’s multi-tenant SaaS cloud proxy, and pure L7 proxies cannot block raw TCP/SSH exfiltration if an agent container is compromised.',
    capabilities: [
      'Risk-Tiered Hybrid Pooling: normal agents share O(P_network) upstream HTTP/2 pools; high-risk agents auto-route to isolated 1:1 pools',
      'Kernel cgroup/connect4 eBPF Verdict Map keyed by (enforcement_id, daddr, dport) blocks unauthorized L4 TCP connections before a single byte leaves the host',
      'Integrated OWASP Coraza WAF + route-specific rate limiting (/api/login, /api/payment/create, /v1/mcp/tools) with Monitor -> Enforce staged rollout',
      '100% L7 cryptographic audit correlation (human -> agent -> session -> credential -> policy_class -> upstream connection)',
    ],
  },
  {
    id: 'pillar-3',
    number: '03',
    title: 'Continuous Fail-Open Verification & Config Hardening Engine',
    subtitle: 'Turns the 6 silent fail-opens discovered in Phases 4–7 into an automated compliance & posture wedge',
    researchProof:
      'Empirical discovery across Envoy 1.31.0 and Linux 6.18.44: 6 standard configurations silently return HTTP 200 OK on unauthorized or revoked agent traffic with zero error logs.',
    customerPainSolved:
      'Platform engineering teams deploying Envoy, Istio, APISIX, or Cilium for AI agents unknowingly ship fatal fail-opens (missing clear_route_cache, in-place RDS writes, non-hashable filter state, agent-held signing keys).',
    capabilities: [
      'Automated pre-deployment static & dynamic verification for Envoy, APISIX, Istio, and eBPF configurations',
      'Live synthetic canary attacker that continuously runs the 24 Phase 7 token & routing attacks against staging gateways',
      'Atomic symlink RDS bundle deployer with Ed25519 signature verification and 1-click last-known-good rollback',
      'Instant frictionless PLG (Product-Led Growth) entry wedge: "Scan your Envoy / AI Gateway for the 6 Silent Fail-Opens in 60 seconds"',
    ],
  },
];
