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
      'PROTOCOL RESEARCH CLOSED (DECISION A/C), BUILD STARTED: Replacing agent-signed claims with Identity-Service-Signed WPTs blocks all 24 spoofing/delegation attacks in the regression suite. A max-staleness heartbeat deadline makes a partitioned gateway fence itself (fail closed) instead of allowing revoked agents indefinitely. Measured on one host over loopback; not production-ready (see Phases 8-12 and /evidence/README.md).',
    keyMetrics: [
      '24/24 adversarial token attacks blocked: 61 of 61 sub-checks, 0 unexpected ALLOW, including act.human delegation swap (Rust suite, phase7_security_matrix.json)',
      'Replay hardening: 22 of 22 checks (phase7_replay_results.json)',
      'Revocation: 6,000 of 6,000 open victim connections closed, p50 3.9 ms revoke-to-close, 200 of 200 bystanders untouched; partitioned gateway fenced 302 ms after the partition began with a 300 ms stale limit (loopback, one host)',
      'The 6 silent fail-opens are documented with reproducible lab configs; the automated checker was built in Phase 13 (aineb-scan)',
    ],
    whatWasFalsified:
      'Falsified the belief that short JWT TTLs (60s) alone guarantee sub-5-second revocation or safe behavior during a control-plane partition.',
    productImplication:
      'Combine the general-purpose customer-hosted API Gateway (security_gateway_product_roadmap_adr.md) with the Phase 1–7 AI Agent Policy-Class & eBPF engine into one flagship commercial product: AegisClass.',
    files: [
      '/Phase_7_Final_Validation_Remediation_and_Research_Closure.md',
      '/phase 7/rq_p7_02.rs',
      '/phase7 b/phase7_replay_results.json',
      '/phase8/phase7_revocation_results.json',
      '/deep-research-report.md',
      '/security_gateway_product_roadmap_adr.md',
      '/AI_Agent_Network_Security_Research_2026.md',
      '/AI_Agent_Network_Security_Research_Improved_v2.md',
    ],
  },
  {
    phaseId: 'Phase 8',
    title: 'Taint Tracking, Action-Bound Approvals, Canaries & Signed Audit Log',
    date: '2026-12-04',
    coreQuestion:
      'Can the gateway stop a prompt-injected agent from moving secret data out, require a human approval that cannot be reused for a different action, catch exfiltration with canary values, and keep a tamper-evident record of every decision?',
    headlineVerdict:
      'BUILT AND TESTED (in-process logic): 69 of 69 checks pass across taint, approvals, canaries, honeypot sink, audit log and end-to-end stories. Four known limits are recorded as checks rather than hidden.',
    keyMetrics: [
      'Taint / information-flow rules: 12 of 12 checks',
      'Step-up approvals bound to the exact action hash, session and taint epoch: 12 of 12 checks',
      'Canaries 17 of 17 and honeypot sink 7 of 7 checks',
      'Hash-chained audit log with signed checkpoints: 11 of 11 checks; end-to-end stories 10 of 10',
      'Documented limits: canaries miss split, reversed, spaced or encrypted exfiltration (CA11-CA13); records after the newest checkpoint are unprotected until the next one (AU9)',
    ],
    whatWasFalsified:
      'Falsified the idea that per-request token checks alone are enough: a valid, unrevoked agent can still be steered into leaking data, so the gateway needs data-flow state across requests.',
    productImplication:
      'Taint-aware risk modes (Open, Narrow, Quarantine, Closed) and action-bound approvals become gateway features, not a separate product.',
    files: ['/phase8/README.md', '/phase8/phase8_extras_results.json', '/evidence/README.md'],
  },
  {
    phaseId: 'Phase 9',
    title: 'Kernel Network-Bypass Closure & BPF Map Memory Claim Check',
    date: '2026-12-06',
    coreQuestion:
      'If an agent process is compromised, can it reach the network without going through the gateway (UDP, QUIC, raw sockets, pre-created sockets, detaching the eBPF policy)? And do the planned BPF map memory savings hold up when measured?',
    headlineVerdict:
      'TESTED ON ONE LAB VM (root, cgroup v2): five eBPF designs compared. The final task-aware design blocks 13 of 15 bypass attempts; the 2 that remain (AF_PACKET, AF_NETLINK) need CAP_NET_RAW / CAP_NET_ADMIN and are blocked when the agent runs unprivileged (tested). IPv6 checked by running the decision logic in-kernel only (IPv6 was off on the VM).',
    keyMetrics: [
      'Bypasses that still worked: original design 9, final design 2 (both need capabilities the agent should not have)',
      'Unprivileged agent: raw ICMP, AF_PACKET, detaching the policy, opening its bpf_link and escaping the cgroup all blocked',
      'IPv6 decision logic: 16 of 16 in-kernel cases, 4 of 4 logic mutants caught',
      'Map memory: 83% reduction for an empty 1M-entry map confirmed; the plan\'s 1.73 us p50 figure was a baseline from the old map, not a result of the fix (measured 72-445 ns per lookup)',
    ],
    whatWasFalsified:
      'Falsified the assumption that a connect4 hook alone confines an agent: unconnected UDP, QUIC-style UDP and raw sockets went around it.',
    productImplication:
      'Kernel confinement is a supporting layer. It is not a unique differentiator (Pipelock and others confine processes too), so the product leads with signed delegation and live revocation.',
    files: ['/phase9/agent_policy.bpf.c', '/phase9/bypass_rig.py', '/phase9/phase9_bypass_results.json', '/phase9/phase9_map_memory_results.json'],
  },
  {
    phaseId: 'Phase 10',
    title: 'Real Gateway Binaries: aineb-gateway, aineb-ra & aineb-tool',
    date: '2026-12-06',
    coreQuestion:
      'Do the tested building blocks work as real programs: a strict HTTP gateway, a revocation authority process and an operator tool, run together over real sockets?',
    headlineVerdict:
      'BUILT AND TESTED: 101 of 101 end-to-end gateway checks (auth 16, HTTP parsing 30, revocation 17, stories 24, limits 14) and 16 of 16 real-binary smoke checks, including an authority restart. One host, loopback, mock upstream.',
    keyMetrics: [
      'Strict HTTP/1.1 parser rejects request-smuggling shapes: 30 of 30 checks',
      'Real processes (authority + gateway + tool + upstream): 16 of 16 checks',
      'Mutation testing at this point: 99 deliberate breakages, 98 caught, 1 harmless duplicate',
    ],
    whatWasFalsified:
      'Falsified the assumption that a valid token makes a request safe to forward: smuggling shapes (Content-Length plus Transfer-Encoding, duplicate headers, path tricks like /web/%2e%2e/admin) must be refused by a strict parser before routing; all 30 such cases now return 400/404/408/413/431 without touching the upstream.',
    productImplication:
      'There is now a runnable reference gateway. Its remaining gaps (TLS, shared replay store, single authority) drove Phases 11 and 12.',
    files: ['/phase10/README.md', '/phase10/server.rs', '/phase10/gateway.example.json', '/phase10/phase10_gateway_results.json', '/phase10/phase10_binaries_smoke.json'],
  },
  {
    phaseId: 'Phase 11',
    title: 'TLS 1.3 Termination & Shared Redis Nonce Store',
    date: '2026-12-07',
    coreQuestion:
      'Can the gateway terminate TLS 1.3 itself (optionally with client certificates), and can several gateway replicas share one replay-protection store so a request cannot be replayed against a different replica?',
    headlineVerdict:
      'BUILT AND TESTED: TLS 1.3 only, mutual TLS optional, revocation still kills TLS connections. Replicas share a real Redis (SET NX EX); any Redis error answers 503, and a Redis restart triggers a blackout instead of allowing replays. Redis suite 19 of 19.',
    keyMetrics: [
      'Redis-shared replay protection across replicas: 19 of 19 checks (two replicas in one process, one Redis, loopback)',
      'TLS 1.3 suite at this phase: 17 of 17 checks (now 27 of 27 with the Phase 12 post-quantum checks)',
      'Mutation testing at this point: 112 deliberate breakages, 111 caught',
    ],
    whatWasFalsified:
      'Falsified the assumption that an in-memory nonce set is safe with more than one gateway process: a replica could be replayed against its twin.',
    productImplication:
      'Multi-replica gateways must share a nonce store; a missing or restarted store must fail closed.',
    files: ['/phase11/README.md', '/phase11/UPDATE_tls_and_shared_nonce_store.md', '/phase11/nonce_redis.rs', '/phase11/phase11_redis_results.json', '/phase11/phase11_tls_results.json'],
  },
  {
    phaseId: 'Phase 12',
    title: 'Post-Quantum Hybrid TLS & Highly Available Revocation Authority',
    date: '2026-12-09',
    coreQuestion:
      'Can gateway TLS use a hybrid post-quantum key exchange, and can the revocation authority survive losing its leader without ever allowing a revoked agent?',
    headlineVerdict:
      'BUILT AND TESTED: hybrid X25519MLKEM768 key exchange (rustls + aws-lc-rs) with a policy switch, 27 of 27 TLS checks. A 3-node Raft revocation authority commits by majority and fails closed without one: 39 of 39 cluster checks and 13 of 13 real-process checks, failover p50 339 ms (in-process) and about 1.3 s (real processes, SIGKILL).',
    keyMetrics: [
      'Post-quantum hybrid TLS: 27 of 27 checks; tested rustls to rustls only (the lab OpenSSL 3.0 has no ML-KEM); certificates are still classical',
      'HA authority: 39 of 39 checks; failover 323-453 ms over 5 trials (p50 339 ms)',
      'Real processes (3 x aineb-ra + gateway): 13 of 13 checks, about 1.3 s from SIGKILL of the leader to an acknowledged revocation',
      'Mutation testing: 131 deliberate breakages, 130 caught, 1 equivalent mutant explained',
    ],
    whatWasFalsified:
      'Falsified the assumption that a newly elected leader can talk to gateways at once: it must first commit a no-op entry in its own term, so it never reports an epoch below what gateways already applied (a mutant that skipped this was caught by the tests).',
    productImplication:
      'Revocation no longer has a single point of failure on one host. Still missing for production: multi-host lab, TLS between authority nodes (HMAC today), keys in an HSM, threshold signing.',
    files: ['/phase12/UPDATE_pq_tls_and_ha_authority.md', '/phase12/ra_cluster.rs', '/phase12/phase12_ra_cluster_results.json', '/phase12/phase12_ha_binaries_smoke.json', '/phase12/mutation_testing.json', '/evidence/README.md'],
  },
  {
    phaseId: 'Phase 13',
    title: 'The Six Planned Items: Identity Intake, Coraza WAF, Fail-Open Scanner, Signed Releases, Live Attacker',
    date: '2026-12-09',
    coreQuestion:
      'Can the six capabilities the product listed as planned be built and tested against real software: real SPIRE, a real Envoy, the real OWASP Coraza WAF with the Core Rule Set?',
    headlineVerdict:
      'BUILT AND TESTED on one host: 197 of 197 checks across five new suites. Identity intake runs against a real SPIRE 1.11; four Envoy fail-opens were reproduced live and matched by the scanner; Coraza + CRS v4 blocks five attack kinds and passes ordinary agent traffic. No real Entra or Okta tenant yet (final lab step).',
    keyMetrics: [
      'Identity service: 103 of 103 checks, incl. 6 with a real SPIRE server and agent (JWT-SVIDs, key rotation, revoked authority)',
      'WAF: 30 of 30; enforce blocks SQLi, XSS, command injection, path traversal, Log4Shell; fails closed in 300 ms when the WAF is down or slow',
      'Scanner: 31 of 31; FO-01, FO-02, FO-04, FO-06 confirmed live with Envoy 1.31; quick scan of 10,001 files in 0.07 s',
      'Release tool: 23 of 23 (tampering, symlinks, replayed old versions, crash mid-deploy, live Envoy rollback); attacker: 10 of 10',
      'Mutation testing: 223 deliberate breakages, 222 caught; 5 first survived and each led to a stronger test',
    ],
    whatWasFalsified:
      'Falsified the assumption that a WAF can go straight to blocking: in monitor mode the CRS flagged a legitimate "run SQL" agent tool, which an exclusion scoped to that route fixed before the route was switched to enforce.',
    productImplication:
      'All six planned capabilities now exist as tested code. What remains is the lab step: real identity tenants, live APISIX and Istio, the kernel suites with IPv6, and several hosts.',
    files: ['/phase13/README.md', '/phase13/UPDATE_phase13_planned_items.md', '/phase13/phase13_identity_results.json', '/phase13/phase13_waf_results.json', '/phase13/phase13_scan_results.json', '/evidence/LAB_STEP.md'],
  },
  {
    phaseId: 'Phase 14',
    title: 'Recommended Features from the Open-Source Review: MCP Enforcement, Threshold Revocation, Delegation, Transparency',
    date: '2026-12-10',
    coreQuestion:
      'Can the ten features recommended by the review of open-source agent security projects be built into the gateway without breaking anything that phase 13 deployments rely on?',
    headlineVerdict:
      'BUILT AND TESTED on one host: 227 checks across six new suites, and every phase 1-13 suite still passes unchanged. A phase 13 gateway follows the new threshold-signed authority, phase 13 and 14 nodes form one Raft cluster, and one config gives the same answers from both versions. Outside witnesses, Rekor, Tetragon and real policy engines are the final lab step.',
    keyMetrics: [
      'MCP: tool and argument rules, tools/list filtering, SHA-256 pinning (rug pulls refused until approved), session binding; 54 of 54 gateway checks',
      'Threshold revocation (FROST 2-of-3): 20 of 20; p50 2.6 ms, p99 4.0 ms per signature; a single stolen share cannot sign or hide a revocation',
      'Injection scanning on the AgentDojo corpus: 48 of 60 payloads flagged, 0 of 127 benign texts (rules written knowing the templates)',
      'aineb-run without root: 14 escape attempts fail inside, 9 succeed outside',
      'Audit anchoring: a rewritten and re-signed audit log is caught; witnesses refuse a log that rewrites history',
      'Mutation testing: 102 new mutants, 102 caught after five first-pass survivors led to stronger tests; all 219 phase 13 mutants re-run on the new code: 218 caught (M7, the known harmless one)',
    ],
    whatWasFalsified:
      'Falsified the assumption that a killed agent always takes its helper process with it: under Landlock ABI 6 signal scoping, the parent-death signal was blocked and the forwarder outlived the agent. The forwarder is now started inside the same sandbox, and a test checks that nothing is left over.',
    productImplication:
      'The gateway now understands agent protocols (MCP), not only HTTP, and no single host or key can forge revocation or rewrite history unnoticed. Remaining for production: Rekor v2 and outside witnesses, Tetragon on real hosts, the threshold authority across hosts, real Entra/Okta ID-JAG and AuthZEN engines, held-out injection data.',
    files: ['/phase14/README.md', '/phase14/UPDATE_phase14_recommended_features.md', '/phase14/phase14_gateway_results.json', '/phase14/phase14_threshold_results.json', '/phase14/phase14_compat_results.json', '/evidence/LAB_STEP.md'],
  },
  {
    phaseId: 'Phase 15',
    title: 'Identity Lifecycle Sync and Agent Discovery',
    date: '2026-12-10',
    coreQuestion:
      'Can AINEB react when the identity provider disables a person or ends their sessions, and can it find agents that do not go through it at all?',
    headlineVerdict:
      'BUILT AND TESTED with our own Shared Signals transmitter and stand-in tenants: identity-provider events revoke live credentials within milliseconds and survive outages, and discovery finds agents talking straight to LLM APIs in network logs, on hosts across network namespaces, and in MCP client configs. Not yet run against a live Entra, Okta or Google transmitter.',
    keyMetrics: [
      'OpenID Shared Signals (CAEP / RISC, push RFC 8935 and poll RFC 8936): 26 of 26 checks',
      'Session revoked: open connection closed; account disabled: AINEB token, Biscuit and a delegated sub-agent all refused; purge revokes the human',
      '233 token exchanges raced an account-disabled event: every token issued ends up refused',
      'Revocations queue on disk: an authority outage plus an identity-service restart lose nothing',
      'Discovery: 23 of 23; a live /proc sensor named the bypassing process inside another network namespace; look-alike domains not matched',
    ],
    whatWasFalsified:
      'Falsified the assumption that refusing new exchanges is enough when an account is disabled: tokens issued seconds earlier stay valid for their whole lifetime unless the identity service also records and revokes them. Every issued credential is now recorded, and recording shares a lock with suspension.',
    productImplication:
      'AINEB now follows the identity provider instead of waiting for tokens to expire, and it can show which agents are outside its control. It still does not replace a discovery platform: it sees only the logs, hosts and configs it is given.',
    files: ['/phase15/README.md', '/phase15/UPDATE_phase15_lifecycle_and_discovery.md', '/phase15/phase15_lifecycle_results.json', '/phase15/phase15_discovery_results.json', '/evidence/LAB_STEP.md'],
  },
  {
    phaseId: 'Phase 16',
    title: 'Held-Out Injection Evaluation, a Trained Classifier, and SaaS Platform Agents',
    date: '2026-12-10',
    coreQuestion:
      'How well does injection detection do on data it was not written against, and can agents that live inside Copilot Studio, Agentforce or Foundry be governed without an AINEB client?',
    headlineVerdict:
      'BUILT AND TESTED. On held-out InjecAgent and BIPIA a small trained classifier adds real coverage on code tasks (68% against 4% for the rules) at 1 false positive in 1,241 benign texts, but plain instructions hidden in data are still caught under 1% to 8% of the time. Platform agents are admitted in DPoP or bearer trust tiers with an accountable human and tighter defaults.',
    keyMetrics: [
      'Held-out test set: 2,308 injections and 1,241 benign texts from InjecAgent and BIPIA, none in training',
      'Classifier: SHA-256-pinned, retrained byte for byte from the corpus; a sidecar that is down, slow or wrong marks responses unchecked and taints the session',
      'Platform agents: 19 of 19; every DPoP forgery (other URL, method, token, key, stale or replayed proof) refused',
      'Platform sessions start tainted, so money and irreversible actions need a human approval',
    ],
    whatWasFalsified:
      'Falsified the 48-of-60 detection figure as a measure of real coverage: on held-out data the rules caught 0% of plain injected instructions, and the "100%" on InjecAgent\'s enhanced variant only reflects a phrase that was in the templates the rules were written against.',
    productImplication:
      'Detection helps but is not the control. Taint plus human approval on consequential actions is what holds when detection misses. SaaS agents can now use AINEB as their policy and evidence layer without changing the platform.',
    files: ['/phase16/README.md', '/phase16/UPDATE_phase16_inspection_and_platform_agents.md', '/phase16/phase16_inspection_results.json', '/phase16/phase16_platform_results.json', '/evidence/LAB_STEP.md'],
  },
  {
    phaseId: 'Phase 17',
    title: 'Emulated Multi-Host Lab, Rolling Upgrade, Soak and Fuzzing',
    date: '2026-12-10',
    coreQuestion:
      'Does AINEB still hold when its parts run as separate hosts with real network delay, partitions, a rolling upgrade under attack and a sustained soak, and do its parsers survive hostile input?',
    headlineVerdict:
      'BUILT AND TESTED in emulation: seven hosts in network namespaces on one VM, real binaries, 10 and 50 ms link delay and real packet-drop partitions. All 14 scenarios pass, fuzzing found no crash and no forged credential, and the soak found one real bug (audit export after a restart), now fixed. Separate machines, a WAN, a days-long soak and an outside penetration test remain lab-only.',
    keyMetrics: [
      'Revocation to both gateways\' open connections closed: p50 103 ms at 10 ms links, 399 ms at 50 ms links',
      'Leader cut off: new leader in 1.4 s; the old leader steps down and cannot commit',
      'Rolling upgrade from phase 14 binaries under load with the live attacker: 0 failed requests, 0 alerts',
      '300 s soak: 25,182 requests, 0 failed, 30 of 30 revocations enforced, 0 attacker alerts',
      'Fuzzing: 12 parsers and verifiers, 200,000 inputs each, no panic and no forged token accepted',
      'Mutation testing: 57 phase 15-17 mutants, 56 caught (the survivor is an equivalent duplicate check); first-pass survivors led to two new checks and a fix to the classifier sidecar deadline',
    ],
    whatWasFalsified:
      'Falsified the assumption that the audit export was correct after restarts: each gateway process starts a new chain, and the export mixed in checkpoints signed over an earlier chain, so an intact log failed verification. The single-process tests could not show it; the soak did.',
    productImplication:
      'The single-process and loopback shortcuts are gone from the evidence. What the numbers now show is protocol cost under delay, not machine capacity: real machines, real tenants and an outside penetration test are the remaining step to production.',
    files: ['/phase17/README.md', '/phase17/UPDATE_phase17_multihost_lab_and_fuzzing.md', '/phase17/phase17_multihost_results.json', '/phase17/phase17_fuzz_results.json', '/evidence/LAB_STEP.md'],
  },
];

/**
 * How far each capability really is. Kept deliberately strict:
 * - BUILT_AND_TESTED: code and tests are in phase17/aineb-token.zip and `evidence/reproduce.sh` re-runs them.
 * - LAB_ONLY: measured once in a research script or on one lab VM; not part of the product code, or needs root.
 * - PLANNED: not built yet. Nothing has been measured.
 */
export type BuildStatus = 'BUILT_AND_TESTED' | 'LAB_ONLY' | 'PLANNED';

export const BUILD_STATUS_LABEL: Record<BuildStatus, string> = {
  BUILT_AND_TESTED: 'Built and tested',
  LAB_ONLY: 'Lab only',
  PLANNED: 'Planned',
};

export interface Capability {
  text: string;
  status: BuildStatus;
  /** Result file under /evidence/results that backs a BUILT_AND_TESTED or LAB_ONLY claim. */
  evidence?: string;
}

export interface ProductPillar {
  id: string;
  number: string;
  title: string;
  subtitle: string;
  researchProof: string;
  customerPainSolved: string;
  capabilities: Capability[];
}

export const UNIFIED_PRODUCT_PILLARS: ProductPillar[] = [
  {
    id: 'pillar-1',
    number: '01',
    title: 'Identity-Service-Signed WPT & Policy-Class Control Plane',
    subtitle: 'Eliminates delegation forgery (Attack #11) and compresses 1M agents into O(P_network) routes',
    researchProof:
      'Token and revocation results come from the Rust suites (see /evidence/README.md). The route-state reduction at 1,000,000 agents (163 MB / 3.9 GB RSS / 216 s startup down to 1.6 KB / 52 MB RSS / 0.25 s) was measured with the Phase 6B lab scripts, not with the product gateway.',
    customerPainSolved:
      'Enterprises deploying hundreds of thousands of ephemeral AI agents hit firewall rule exhaustion, 200-second proxy reload outages, and confused-deputy attacks where compromised agents forge human delegator identities.',
    capabilities: [
      {
        text: 'Short-lived Ed25519 tokens signed by the identity service, carrying the human delegator, policy_class and net_class; 24 forgery and delegation attacks blocked (61 of 61 checks)',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase7_security_matrix.json',
      },
      {
        text: 'Per-request proof of possession bound to method, path, gateway, body hash, nonce and time; replay refused across gateway replicas through a shared Redis nonce store',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase11_redis_results.json',
      },
      {
        text: 'Live revocation that also closes already-open connections; a gateway that stops hearing the authority fences itself (fail closed)',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase7_revocation_results.json',
      },
      {
        text: 'Highly available revocation authority (3-node Raft, majority commit, fails closed without a majority)',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase12_ra_cluster_results.json',
      },
      {
        text: 'Separates 14 enterprise policy dimensions into 8 L7-enforced attributes and 6 network-enforceable dimensions (P_network <= 40-1,761)',
        status: 'LAB_ONLY',
        evidence: 'Phase 6B lab scripts (/phase6b_report)',
      },
      {
        text: 'Identity service (aineb-idsvc): a human\'s delegated OIDC token (Entra ID / Okta shaped) + the agent\'s SPIFFE JWT-SVID + proof of key, exchanged for an AINEB token only under an explicit grant; tested with a real SPIRE 1.11 server and agent',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase13_identity_results.json',
      },
      {
        text: 'The same exchange against a real Microsoft Entra ID (including Entra Agent ID) or Okta tenant',
        status: 'LAB_ONLY',
        evidence: 'not run yet: needs a test tenant (final lab step)',
      },
      {
        text: 'Threshold-signed revocation: FROST(Ed25519) 2-of-3 across the authority nodes, so no single node holds the key; followers refuse to cosign an "all clear" that would hide a revocation; gateways verify plain Ed25519 and need no change',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_threshold_results.json',
      },
      {
        text: 'Sub-agent delegation with Biscuit: an orchestrator narrows rights offline in a block signed by its own key; the sub-agent proves possession of its key; revoking any hop cuts the chain',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_gateway_results.json',
      },
      {
        text: 'Transaction tokens to upstream tools: a 30-second Ed25519 token naming the human, the agent, the taint and the exact request forwarded',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_gateway_results.json',
      },
      {
        text: 'Interop: WIMSE workload tokens (WIT + WPT) accepted; ID-JAG identity assertion grants issued (ES256); RFC 8707 resource indicators',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_identity_results.json',
      },
      {
        text: 'Identity lifecycle sync: identity-provider events (OpenID Shared Signals: CAEP and RISC, push and poll) revoke live credentials, suspend and purge humans; durable retry queue; late events cannot undo newer ones',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase15_lifecycle_results.json',
      },
      {
        text: 'SaaS platform agents (Copilot Studio, Agentforce, Foundry-shaped OAuth tokens): DPoP and bearer trust tiers, an accountable human, sessions that start tainted, forced DLP, per-agent tools and rate',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase16_platform_results.json',
      },
      {
        text: 'Threshold authority, gateways, Redis and identity service as seven emulated hosts with 10 and 50 ms link delay and real partitions; rolling upgrade from phase 14 under attack; 300 s soak',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase17_multihost_results.json',
      },
      {
        text: 'Separate machines over a real network; ID-JAG, Shared Signals and platform agents with real Entra, Okta, Copilot Studio and Agentforce tenants',
        status: 'LAB_ONLY',
        evidence: 'not run yet (final lab step)',
      },
    ],
  },
  {
    id: 'pillar-2',
    number: '02',
    title: 'Customer-Hosted Hybrid L7 + Kernel eBPF Data Plane',
    subtitle: 'A Rust gateway in the customer VPC, with cgroup eBPF confinement so the agent cannot go around it',
    researchProof:
      'Gateway results come from the Rust suites (101 end-to-end checks, 16 + 13 real-process checks). Kernel results come from one 1-vCPU lab VM with root. The 1.65 us p50 eBPF lookup and 331K map updates/sec figures are Phase 5 and 6B lab measurements; Phase 9 re-measured lookups at 72-445 ns.',
    customerPainSolved:
      'CISOs refuse to route sensitive internal database queries, code repositories, or regulated PII through a vendor’s multi-tenant SaaS cloud proxy, and pure L7 proxies cannot block raw TCP/SSH exfiltration if an agent container is compromised.',
    capabilities: [
      {
        text: 'Strict HTTP/1.1 gateway: default-deny routes, smuggling shapes refused, per-agent rate limits, header and body limits',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase10_gateway_results.json',
      },
      {
        text: 'TLS 1.3 termination with optional client certificates and hybrid post-quantum key exchange (X25519MLKEM768)',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase11_tls_results.json',
      },
      {
        text: 'Taint tracking with risk modes, approvals bound to the exact action, canary values and a honeypot sink',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase8_extras_results.json',
      },
      {
        text: 'Hash-chained audit log with signed checkpoints; every gateway decision is recorded and tampering is detected up to the newest checkpoint',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase8_extras_results.json',
      },
      {
        text: 'Kernel cgroup eBPF policy: only the gateway is reachable; UDP, QUIC-style, raw and pre-created sockets blocked (Phase 9); a revoked agent\'s open connections cut off with SOCK_DESTROY (Phase 7 kernel rig)',
        status: 'LAB_ONLY',
        evidence: 'phase9_bypass_results.json',
      },
      {
        text: 'Risk-tiered pooling on Envoy/APISIX (shared O(P_network) pools, isolated pools for high-risk agents)',
        status: 'LAB_ONLY',
        evidence: 'Phase 5 Envoy 1.31 lab (/phase5_report)',
      },
      {
        text: 'OWASP Coraza WAF + CRS v4 sidecar, per route off / monitor / enforce, fails closed when the WAF is down; staged rollout tested (monitor finds a false positive, exclusion, enforce)',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase13_waf_results.json',
      },
      {
        text: 'MCP enforcement: per-tool and per-argument rules, tools/list filtering, SHA-256 pinning of tool definitions (rug pulls refused until an operator approves), poisoned descriptions hidden, MCP sessions bound to the agent',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_gateway_results.json',
      },
      {
        text: 'Data-loss prevention on requests (secrets, cards, IBAN, Aadhaar, also inside base64 and percent encoding) and injection detection on responses that raises taint',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_components_results.json',
      },
      {
        text: 'Policy engines: embedded Cedar (schema-checked at start) or any AuthZEN 1.0 PDP; fails closed',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_gateway_results.json',
      },
      {
        text: 'Audit checkpoints anchored in an RFC 9162 transparency log with two witnesses and an ML-DSA-65 co-signature; signed receipts on every response',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_gateway_results.json',
      },
      {
        text: 'aineb-run: confines an agent without root (user + network namespace, Landlock ABI 6, seccomp) so only the gateway is reachable',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_confine_results.json',
      },
      {
        text: 'Trained injection classifier (in-process or sidecar), pinned by SHA-256, failing to taint; evaluated on held-out InjecAgent and BIPIA: 1 false positive in 1,241 benign, BIPIA code 68%, plain hidden instructions under 1% to 8%',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase16_inspection_results.json',
      },
      {
        text: 'Rekor v2 and outside witnesses; AuthZEN against OPA, Cerbos or Topaz; PromptGuard 2 or a vendor classifier behind the sidecar',
        status: 'LAB_ONLY',
        evidence: 'not run yet (final lab step)',
      },
    ],
  },
  {
    id: 'pillar-3',
    number: '03',
    title: 'Continuous Fail-Open Verification & Config Hardening Engine',
    subtitle: 'Turns the 6 silent fail-opens discovered in Phases 4–7 into an automated compliance & posture wedge',
    researchProof:
      'The 6 silent fail-opens were reproduced in the lab on Envoy 1.31.0 and Linux 6.18.44: standard configurations return HTTP 200 OK on unauthorized or revoked agent traffic with no error log. Phase 13 built the scanner (aineb-scan) and confirmed four of them live; the Fail-Open Auditor tab in this app is still an in-browser simulation.',
    customerPainSolved:
      'Platform engineering teams deploying Envoy, Istio, APISIX, or Cilium for AI agents unknowingly ship fatal fail-opens (missing clear_route_cache, in-place RDS writes, non-hashable filter state, agent-held signing keys).',
    capabilities: [
      {
        text: '24-attack token regression suite plus 223 deliberate code breakages (222 caught, 1 harmless duplicate check) to prove the tests can fail; phase 14 adds 102 more (102 caught); phases 15-17 add 57 more (56 caught; the survivor is an equivalent duplicate check)',
        status: 'BUILT_AND_TESTED',
        evidence: 'mutation_testing.json',
      },
      {
        text: 'aineb-scan: pre-deployment checks for Envoy, APISIX, Istio, AINEB configs, deploy scripts and eBPF C (six fail-opens + AINEB/Istio rules; text, JSON, SARIF); four Envoy fail-opens confirmed live with Envoy 1.31.0',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase13_scan_results.json',
      },
      {
        text: 'aineb-attack: live synthetic attacker that runs the token, replay, revocation and HTTP attacks against a gateway every round with a canary identity, and alerts on any allow',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase13_attacker_results.json',
      },
      {
        text: 'aineb-deploy: Ed25519-signed config bundles, anti-rollback, one-rename activation, health-checked automatic rollback; tested live with Envoy file-based RDS',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase13_deploy_results.json',
      },
      {
        text: '"Scan for the 6 silent fail-opens in 60 seconds": aineb-scan quick (10,001 files scanned well inside 60 s in the test)',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase13_scan_results.json',
      },
      {
        text: 'aineb-scan MCP rules: unpinned MCP server packages, plain-HTTP and wildcard servers, tool shadowing across files, tokens in MCP configs, gateways without MCP rules',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_components_results.json',
      },
      {
        text: 'aineb-attack agentic round: tool not allowed, smuggled arguments, rug pull, injection, sub-agent escalation, each must be refused',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_gateway_results.json',
      },
      {
        text: 'Tetragon TracingPolicy generator and linter for agent hosts',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase14_components_results.json',
      },
      {
        text: 'aineb-discover: agents that bypass the gateway, found in Zeek and VPC flow logs, by a /proc sensor across network namespaces, and in the MCP configs of 10 clients; inventory joined with Entra or Okta agent registries',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase15_discovery_results.json',
      },
      {
        text: 'Deterministic fuzzing of 12 parsers and verifiers, 200,000 inputs each: no panic, no forged credential accepted',
        status: 'BUILT_AND_TESTED',
        evidence: 'phase17_fuzz_results.json',
      },
      {
        text: 'Tetragon policies enforced on real agent hosts',
        status: 'LAB_ONLY',
        evidence: 'not run yet: needs root on lab hosts (final lab step)',
      },
    ],
  },
];
