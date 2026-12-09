// The protocols and cryptographic mechanisms in the AINEB reference implementation, as built
// (phase13/aineb-token.zip). Parties, messages, algorithms and failure outcomes come from the code and its tests.

export interface Msg {
  from: number; // index into parties
  to: number;
  label: string;
  detail: string;
  wire?: string;
}

export interface Failure {
  name: string;
  /** index of the message where it goes wrong */
  at: number;
  result: string;
  why: string;
}

export interface Protocol {
  id: string;
  name: string;
  layer: 'Transport' | 'Identity' | 'Request' | 'Control plane' | 'Inspection' | 'Integrity' | 'Kernel' | 'Operations';
  oneLine: string;
  why: string;
  parties: string[];
  messages: Msg[];
  algorithms: { name: string; use: string }[];
  failures: Failure[];
  pros: string[];
  cons: string[];
  code: string;
  evidence: string;
}

export const PROTOCOLS: Protocol[] = [
  {
    id: 'tls',
    name: 'TLS 1.3 with hybrid post-quantum key exchange',
    layer: 'Transport',
    oneLine: 'Encrypts every byte between the agent and the gateway, with a key exchange that also resists a future quantum computer.',
    why: 'Tokens and proofs travel in headers. Without TLS anyone on the path could read them and the data. The hybrid group protects recorded traffic against "harvest now, decrypt later".',
    parties: ['Agent', 'Gateway'],
    messages: [
      { from: 0, to: 1, label: 'ClientHello', detail: 'Offers TLS 1.3 only and key shares for X25519MLKEM768 (and x25519 as a fallback).', wire: 'supported_versions: 1.3\nkey_share: X25519MLKEM768 (1216 B), x25519 (32 B)' },
      { from: 1, to: 0, label: 'ServerHello + key share', detail: 'With kx = hybrid_preferred the gateway picks the hybrid group if offered. Both sides combine an X25519 secret and an ML-KEM-768 secret into the handshake secret.', wire: 'key_share: X25519MLKEM768 (1120 B: ML-KEM ciphertext + X25519 share)' },
      { from: 1, to: 0, label: 'Certificate + CertificateVerify', detail: 'The gateway proves it holds its certificate key. Certificates are still classical, so authentication is not quantum-safe yet.' },
      { from: 0, to: 1, label: 'Client certificate (optional)', detail: 'With tls.client_ca_file set, only clients holding a certificate from that CA can connect (admission control; not yet tied to the agent identity in the token).' },
      { from: 0, to: 1, label: 'Finished, then encrypted HTTP', detail: 'Application data flows under AEAD record protection. /metrics counts hybrid vs classical handshakes.' },
    ],
    algorithms: [
      { name: 'X25519MLKEM768', use: 'key exchange (classical + ML-KEM-768, FIPS 203)' },
      { name: 'AES-GCM / ChaCha20-Poly1305', use: 'record encryption (TLS 1.3 suites)' },
      { name: 'Certificate signature', use: 'server (and optional client) authentication' },
    ],
    failures: [
      { name: 'Client speaks TLS 1.2', at: 0, result: 'Handshake refused', why: 'The server config allows TLS 1.3 only.' },
      { name: 'hybrid_required, classical-only client', at: 1, result: 'Handshake refused', why: 'kx = hybrid_required removes every other group.' },
      { name: 'No client certificate when required', at: 3, result: 'Handshake refused', why: 'WebPkiClientVerifier demands a certificate from client_ca_file.' },
      { name: 'Slow handshake (slowloris)', at: 0, result: 'Connection closed', why: 'A read timeout applies during the handshake too.' },
    ],
    pros: ['Standard TLS 1.3; no custom crypto on the wire', 'Hybrid group can be required once every client supports it', 'Revocation still kills TLS connections'],
    cons: ['Certificates and signatures are classical', 'No certificate hot reload (restart to rotate)', 'Hybrid tested rustls-to-rustls only'],
    code: 'src/server.rs  build_tls, tls_provider',
    evidence: 'phase11_tls_results.json (27 of 27)',
  },
  {
    id: 'exchange',
    name: 'Identity exchange: human + agent into one token',
    layer: 'Identity',
    oneLine: 'Turns a human delegation (OIDC) and an agent identity (SPIFFE) into one short-lived AINEB token, under an explicit grant.',
    why: 'Agents must not mint their own identity. Earlier research showed an agent holding a signing key can forge "acting for anyone". Here only the identity service signs, and only after checking both sides.',
    parties: ['Human / IdP', 'Agent', 'SPIRE agent', 'Identity service'],
    messages: [
      { from: 0, to: 1, label: 'Delegated access token', detail: 'Entra ID or Okta issues an RS256 access token for Alice with scope agent.delegate, for the identity service audience.' },
      { from: 2, to: 1, label: 'JWT-SVID', detail: 'The SPIRE agent attests the workload and issues an ES256 JWT-SVID: sub = spiffe://acme.example/agent/report-bot.' },
      { from: 1, to: 3, label: 'POST /token (token exchange)', detail: 'subject_token = human token, actor_token = SVID, plus cnf (a fresh Ed25519 public key) and pop: a signature with that key over both tokens, the service name, ts and a nonce.', wire: 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange\nsubject_token_type=...:access_token\nactor_token_type=...:jwt\ncnf=<32 B> ts=<unix> nonce=<16 B> pop=<64 B>' },
      { from: 3, to: 3, label: 'Verify everything', detail: 'JOSE: alg allow-list (RS256, ES256), no embedded keys, no duplicate members, iss / aud / exp / nbf, scope, tenant. SPIFFE: trust domain, one audience, well-formed ID. PoP: Ed25519 strict, not a weak key, nonce unused.' },
      { from: 3, to: 1, label: 'AINEB token', detail: 'Only if a grant names (issuer, subject, agent). The grant fixes tenant, policy class, net class and risk; exp is the earliest of both inputs and now + 300 s.' },
    ],
    algorithms: [
      { name: 'RS256 / ES256', use: 'verifying the OIDC token and the JWT-SVID' },
      { name: 'Ed25519', use: 'the exchange PoP ("aineb-exchange-v1") and the issued token' },
      { name: 'JWKS', use: 'issuer keys, cached, rate-limited refresh, fail closed when stale' },
    ],
    failures: [
      { name: 'alg: none or HS256 with the public key', at: 3, result: '400 invalid_grant', why: 'Only RS256 / ES256, and a key must match its own alg.' },
      { name: 'No grant for this human and agent', at: 4, result: '403', why: 'A valid human and a valid agent are not enough on their own.' },
      { name: 'Issuer keys unreachable and stale', at: 3, result: '503', why: 'Never an allow on missing keys.' },
      { name: 'Weak cnf key (identity point)', at: 3, result: '400 cnf: weak key', why: 'A small-order key would accept forged proofs.' },
    ],
    pros: ['Human and agent both proven, explicitly granted', 'Token bound to a key the agent holds', 'Works with Entra, Okta and SPIRE standards'],
    cons: ['Not yet tested against a real Entra or Okta tenant', 'Grants are static config', 'Identity service key in a file (no HSM)'],
    code: 'src/idsvc.rs, src/jose.rs',
    evidence: 'phase13_identity_results.json (103 of 103, incl. real SPIRE 1.11)',
  },
  {
    id: 'token',
    name: 'AINEB token and per-request proof of possession',
    layer: 'Request',
    oneLine: 'Every request carries a signed token and a fresh signature over that exact request, made with a key only the agent holds.',
    why: 'A bearer token alone can be stolen and replayed. Binding each request to the agent key, the gateway, the body and a one-time nonce makes copies useless.',
    parties: ['Agent', 'Gateway', 'Nonce store'],
    messages: [
      { from: 0, to: 1, label: 'Request + 4 headers', detail: 'x-agent-token = base64url(postcard claims) . base64url(Ed25519 signature). x-aineb-pop signs method, path, gateway id, SHA-256(body), nonce and ts.', wire: 'x-agent-token: <claims>.<sig>\nx-aineb-pop: <sig over "aineb-pop-v2\\0" || ...>\nx-aineb-nonce: <16 B>\nx-aineb-ts: <unix>' },
      { from: 1, to: 1, label: 'Verify the token', detail: 'Max 1024 bytes, canonical postcard encoding, known kid, Ed25519 signature over "aineb-token-v1\\0" || claims, then iss, aud, tenant, iat/exp and TTL <= 300 s.' },
      { from: 1, to: 1, label: 'Verify the proof', detail: 'Ed25519 with the cnf key from the token; ts within 5 s of the gateway clock.' },
      { from: 1, to: 2, label: 'Record the nonce once', detail: 'Key = cnf || nonce, kept 11 s (2 x skew + 1). Memory for one process, Redis SET NX EX for replicas.' },
      { from: 1, to: 1, label: 'Revocation lookup', detail: 'Credential id (jti), agent and human lists, fed live by the revocation authority.' },
    ],
    algorithms: [
      { name: 'Ed25519', use: 'token signature (identity service) and PoP (agent key)' },
      { name: 'SHA-256', use: 'body hash inside the PoP' },
      { name: 'postcard', use: 'compact, canonical claim encoding (re-encoded and compared)' },
    ],
    failures: [
      { name: 'Token copied, signed with another key', at: 2, result: '401 BadPop', why: 'cnf in the token does not match the signer.' },
      { name: 'Same request sent twice', at: 3, result: '401 Replay', why: 'The nonce is already stored.' },
      { name: 'Request captured for gateway A, sent to B', at: 2, result: '401 BadPop', why: 'The gateway id is inside the signed bytes.' },
      { name: 'Body changed in transit', at: 2, result: '401 BadPop', why: 'The body hash no longer matches.' },
      { name: 'Nonce store down', at: 3, result: '503', why: 'Fails closed; never treated as a fresh nonce.' },
    ],
    pros: ['Stolen tokens are useless without the key', '24 forgery and delegation attacks blocked (61 sub-checks)', 'No per-request call to an identity provider'],
    cons: ['Clock skew window of 5 s', 'Agent key in memory (TPM-backed keys not done)', 'Redis is a single instance in tests'],
    code: 'src/lib.rs  Gateway::verify, pop_input; src/nonce_redis.rs',
    evidence: 'phase7_security_matrix.json (61 of 61), phase7_replay_results.json, phase11_redis_results.json',
  },
  {
    id: 'revocation',
    name: 'Revocation feed, heartbeats and fencing',
    layer: 'Control plane',
    oneLine: 'Revocations reach every gateway in milliseconds, kill open connections, and a gateway that stops hearing the authority stops allowing.',
    why: 'Short token lifetimes alone leave a revoked agent working for minutes, and a partitioned gateway forever. Fencing turns a silent fail-open into a visible 503.',
    parties: ['Admin', 'Authority (Raft leader)', 'Followers', 'Gateway'],
    messages: [
      { from: 0, to: 1, label: 'POST /revoke', detail: 'kind = credential, agent or human; subject. Any node answers; followers say who the leader is.' },
      { from: 1, to: 2, label: 'AppendEntries', detail: 'Raft log replication, authenticated with HMAC-SHA256 under the cluster key. Committed when a majority stored it.' },
      { from: 1, to: 3, label: 'Signed entry, epoch n', detail: 'Ed25519 over "aineb-revocation-v1\\0" || entry. Gateways apply out-of-order entries at once and fill gaps by asking again.' },
      { from: 3, to: 3, label: 'Kill matching connections', detail: 'Every connection registered to that credential, agent or human is shut down.' },
      { from: 1, to: 3, label: 'Heartbeat every 50 ms', detail: 'Ed25519 over "aineb-beat-v1\\0" || (seq, term, latest epoch, wall time). Stale, replayed or lower-term beats are ignored.' },
    ],
    algorithms: [
      { name: 'Ed25519', use: 'revocation entries and heartbeats (one authority key)' },
      { name: 'HMAC-SHA256', use: 'node-to-node Raft messages' },
      { name: 'Raft', use: 'majority commit, leader election 250-500 ms, check-quorum step-down' },
    ],
    failures: [
      { name: 'No heartbeat for stale_ms', at: 4, result: 'Gateway fenced: 503', why: 'It cannot know what was revoked meanwhile.' },
      { name: 'Authority behind the gateway (rollback)', at: 4, result: 'Gateway stays fenced', why: 'A lost or rolled-back log is never trusted.' },
      { name: 'Forged entry', at: 2, result: 'Ignored', why: 'Not signed by the authority key.' },
      { name: 'Leader killed', at: 1, result: 'New leader in ~339 ms (p50)', why: 'It commits a no-op first, then talks to gateways.' },
    ],
    pros: ['p50 3.9 ms revoke-to-connection-closed (loopback)', 'No single authority node', 'Fails closed under partition'],
    cons: ['Every node holds the signing key (threshold signing not done)', 'Wall-clock beats need NTP', 'Measured on one host'],
    code: 'src/revocation.rs, src/ra_cluster.rs',
    evidence: 'phase7_revocation_results.json, phase12_ra_cluster_results.json (39 of 39), phase12_ha_binaries_smoke.json',
  },
  {
    id: 'waf',
    name: 'WAF inspection (Coraza + OWASP CRS)',
    layer: 'Inspection',
    oneLine: 'Authenticated requests are checked against the OWASP Core Rule Set, per route: off, monitor or enforce.',
    why: 'A genuine, signed agent can still be steered by prompt injection into sending attacks. Identity says who; the WAF says what.',
    parties: ['Gateway', 'WAF sidecar'],
    messages: [
      { from: 0, to: 1, label: 'POST /inspect', detail: 'Method, URI, headers and body (base64), loopback only. Token, PoP and approval headers removed first.', wire: '{"method","uri","protocol","remote","headers":[[k,v]],"body_b64"}' },
      { from: 1, to: 1, label: 'CRS phases 1-2', detail: 'Paranoia level 1; each matching rule adds to an anomaly score; 949110 blocks at score 5.' },
      { from: 1, to: 0, label: 'Verdict', detail: '{"block": true, "status": 403, "rule_id": ...}. enforce: block and audit block:<rule>. monitor: forward and audit would_block:<rule>.' },
    ],
    algorithms: [{ name: 'Anomaly scoring', use: 'CRS v4 (coraza-coreruleset 4.24), libinjection for SQLi / XSS' }],
    failures: [
      { name: 'WAF down, slow or nonsense answer', at: 2, result: 'enforce: 503', why: 'A deadline of timeout_ms covers the whole answer.' },
      { name: 'Route wants a WAF, none configured', at: 0, result: 'Gateway refuses to start', why: 'Otherwise it would run uninspected.' },
    ],
    pros: ['Industry-standard rules', 'Staged rollout: monitor, exclusions, enforce', 'Credentials never leave the gateway'],
    cons: ['Small hand-picked samples, not a false-positive study', 'One sidecar per gateway', 'Adds about 1-4 ms per request in the lab'],
    code: 'waf/main.go, src/server.rs  waf_check',
    evidence: 'phase13_waf_results.json (30 of 30)',
  },
  {
    id: 'taint',
    name: 'Taint tracking, step-up approvals, canaries',
    layer: 'Inspection',
    oneLine: 'The gateway remembers what a session has read, and asks a human before risky writes after untrusted or sensitive data.',
    why: 'Prompt-injection exfiltration needs three things: untrusted input, sensitive data, and a way out. The gateway sees all three across requests.',
    parties: ['Agent', 'Gateway', 'Human device', 'Honeypot'],
    messages: [
      { from: 1, to: 1, label: 'Label responses', detail: 'Routes or upstream labels mark responses untrusted or sensitive; the session risk mode rises (Open, Narrow, Quarantine, Closed) and never silently lowers.' },
      { from: 0, to: 1, label: 'Risky write', detail: 'Effect classes: read, write_reversible, write_irreversible, money. Rules turn risky combinations into a step-up.' },
      { from: 1, to: 0, label: '403 approval_required', detail: 'Names the SHA-256 action hash ("aineb-action-v1"), the session and the taint epoch.' },
      { from: 2, to: 0, label: 'Signed approval', detail: 'Ed25519 over "aineb-approval-v1\\0" || (action hash, session, epoch, nonce, expiry). Used once.' },
      { from: 0, to: 3, label: 'Canary in the body', detail: 'Values planted in sensitive responses are HMACs; if one appears in an outbound body the request goes to the honeypot sink, which answers like the real thing.' },
    ],
    algorithms: [
      { name: 'Ed25519', use: 'approvals from a human device' },
      { name: 'SHA-256', use: 'action hash' },
      { name: 'HMAC-SHA256', use: 'canary values' },
    ],
    failures: [
      { name: 'Approval reused for another body', at: 3, result: '403', why: 'Bound to the exact action hash.' },
      { name: 'More taint after approval', at: 3, result: '403', why: 'Bound to the taint epoch.' },
      { name: 'Canary split or encrypted', at: 4, result: 'Not detected', why: 'Known limit, recorded as checks CA11-CA13.' },
    ],
    pros: ['Catches the exfiltration shape, not just bad strings', 'Approvals are precise and single-use'],
    cons: ['Canaries miss transformed data', 'Labels depend on route config'],
    code: 'src/taint.rs, src/engine.rs, src/canary.rs',
    evidence: 'phase8_extras_results.json (69 of 69)',
  },
  {
    id: 'audit',
    name: 'Tamper-evident audit log',
    layer: 'Integrity',
    oneLine: 'Every decision is a record chained by SHA-256, with signed checkpoints, so deleting or editing one is detectable.',
    why: 'An investigation needs to trust the log of what an agent did and for whom.',
    parties: ['Gateway', 'Audit log', 'Auditor'],
    messages: [
      { from: 0, to: 1, label: 'Append record', detail: 'seq, ts, actor, action, decision, detail_mac = HMAC-SHA256(details), prev = SHA-256(previous record).' },
      { from: 0, to: 1, label: 'Checkpoint every 50', detail: 'Ed25519 over "aineb-audit-checkpoint-v1\\0" || (size, head hash); fsync.' },
      { from: 2, to: 0, label: 'GET /audit/export', detail: 'The auditor re-hashes the chain and checks each checkpoint signature with the published key.' },
    ],
    algorithms: [
      { name: 'SHA-256', use: 'hash chain' },
      { name: 'HMAC-SHA256', use: 'request details without storing them in clear' },
      { name: 'Ed25519', use: 'checkpoints' },
    ],
    failures: [{ name: 'Record edited or removed', at: 2, result: 'Verification fails', why: 'The chain or a checkpoint no longer matches.' }],
    pros: ['Cheap to verify', 'Details private but provable'],
    cons: ['Records after the newest checkpoint are unprotected until the next one'],
    code: 'src/audit.rs',
    evidence: 'phase8_extras_results.json',
  },
  {
    id: 'ebpf',
    name: 'Kernel confinement with eBPF',
    layer: 'Kernel',
    oneLine: 'The agent process can only open TCP connections to the gateway; everything else is refused by the kernel.',
    why: 'An L7 gateway is only a control point if the agent cannot simply go around it.',
    parties: ['Agent process', 'Kernel (cgroup hooks)', 'Gateway'],
    messages: [
      { from: 0, to: 1, label: 'socket() / connect() / sendmsg()', detail: 'Programs on sock_create, connect4/6 and sendmsg4/6, task-aware at the cgroup root, check the agent cgroup.' },
      { from: 1, to: 2, label: 'TCP to the gateway', detail: 'Allowed: the only permitted destination.' },
      { from: 1, to: 0, label: 'Anything else: EPERM', detail: 'UDP, QUIC-style UDP 443, raw ICMP, pre-created sockets. On revocation, SOCK_DESTROY can cut existing sockets.' },
    ],
    algorithms: [{ name: 'BPF hash maps', use: 'verdicts keyed by identity + destination (never destination alone: FO-05)' }],
    failures: [{ name: 'Agent has CAP_NET_RAW / CAP_NET_ADMIN', at: 0, result: 'AF_PACKET, AF_NETLINK possible', why: 'Run agents unprivileged (tested).' }],
    pros: ['13 of 15 bypasses blocked; the other 2 need capabilities', 'No packet leaves the host'],
    cons: ['Lab only (root, one VM)', 'IPv6 checked in-kernel only'],
    code: 'kernel-bypass/agent_policy.bpf.c',
    evidence: 'phase9_bypass_results.json (lab only)',
  },
  {
    id: 'release',
    name: 'Signed configuration releases',
    layer: 'Operations',
    oneLine: 'Routes and policies are shipped as signed bundles and switched in with one atomic rename, with automatic rollback.',
    why: 'Writing a revocation into an Envoy route file in place is silently ignored (FO-02). Unsigned config is also an attack path.',
    parties: ['Release key holder', 'aineb-deploy', 'Gateway / Envoy'],
    messages: [
      { from: 0, to: 1, label: 'Signed bundle', detail: 'manifest.json (version, SHA-256 of every file) and manifest.sig (Ed25519 over "aineb-bundle-v1\\0" || manifest).' },
      { from: 1, to: 1, label: 'Verify and stage', detail: 'Signature, every hash, no extra files, no symlinks, valid names, version not below the highest applied.' },
      { from: 1, to: 2, label: 'Activate with rename(2)', detail: 'Swap the current symlink (or rename each file). Run the health check; on failure put the previous release back.' },
    ],
    algorithms: [
      { name: 'Ed25519', use: 'release signature' },
      { name: 'SHA-256', use: 'per-file hashes' },
    ],
    failures: [
      { name: 'Replaying an older signed bundle', at: 1, result: 'Refused', why: 'Anti-rollback: version must not go down.' },
      { name: 'Health check fails', at: 2, result: 'Rolled back automatically', why: 'The previous release is re-verified and restored.' },
    ],
    pros: ['Revocations in Envoy route files take effect (tested live)', 'Every change attributable to a key'],
    cons: ['Release key in a file (no HSM)'],
    code: 'src/deploy.rs',
    evidence: 'phase13_deploy_results.json (23 of 23)',
  },
];

/** Where each algorithm is used, for the crypto overview table. */
export const CRYPTO_MAP: { alg: string; family: string; where: string[]; keyHolder: string }[] = [
  { alg: 'Ed25519', family: 'Signature', where: ['AINEB token', 'Per-request PoP', 'Exchange PoP', 'Revocation entries', 'Heartbeats', 'Approvals', 'Audit checkpoints', 'Release bundles'], keyHolder: 'identity service, agent, authority, approver device, gateway, release owner (one key each)' },
  { alg: 'X25519MLKEM768', family: 'Key exchange', where: ['TLS 1.3 agent to gateway'], keyHolder: 'ephemeral, per connection' },
  { alg: 'AES-GCM / ChaCha20-Poly1305', family: 'AEAD', where: ['TLS 1.3 records'], keyHolder: 'derived per connection' },
  { alg: 'SHA-256', family: 'Hash', where: ['Body hash in PoP', 'Action hash', 'Audit chain', 'Release file hashes'], keyHolder: 'none' },
  { alg: 'HMAC-SHA256', family: 'MAC', where: ['Raft node-to-node', 'Audit details', 'Canary values'], keyHolder: 'cluster key, gateway MAC key, canary key' },
  { alg: 'RS256 / ES256', family: 'Signature (verify only)', where: ['OIDC access tokens', 'SPIFFE JWT-SVIDs'], keyHolder: 'Entra / Okta / SPIRE (keys from JWKS)' },
];

/** Domain-separation prefixes: every signature says what it is for, so one cannot be replayed as another. */
export const DOMAINS = [
  'aineb-token-v1',
  'aineb-pop-v2',
  'aineb-exchange-v1',
  'aineb-revocation-v1',
  'aineb-beat-v1',
  'aineb-approval-v1',
  'aineb-action-v1',
  'aineb-audit-checkpoint-v1',
  'aineb-bundle-v1',
];
