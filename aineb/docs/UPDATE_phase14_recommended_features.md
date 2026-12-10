# Phase 14: the ten recommended features, built and tested

The open-source research (Claude Doc "Open-source agent security: what Costorah AINEB should adopt") ranked ten
features. Each now has code and tests that write a result file; a compatibility suite runs phase 13 binaries next to
the new code; and a mutation sweep breaks each new defense on purpose to prove the tests notice.

Every phase 14 setting is optional. A phase 13 configuration file starts the phase 14 gateway unchanged and gives
identical answers (checked with the phase 13 binary side by side).

| # | Feature | Built as | Tests (result file) |
|---|---|---|---|
| 1 | MCP-aware enforcement, tool pinning, MCP authorization metadata | `src/mcp.rs`; `route_policies[].mcp` in the gateway: strict JSON-RPC (no duplicate members, no batches), method allow-list, per-tool rules with typed argument constraints (prefix + traversal, pattern, range, one_of, length), `tools/list` filtered to permitted tools, every definition pinned (SHA-256 of its canonical JSON), changed definitions hidden and their calls refused until an operator approves the new hash (`POST /mcp/pins/approve`), poisoned descriptions hidden, per-tool calls-per-minute limit, MCP session ids bound to the agent, RFC 9728 metadata + `WWW-Authenticate` pointer, per-route audiences (RFC 8707), approval prompts built from the gateway's own parse | components MC/PN, gateway GM1-GM15 |
| 2 | Gateway-signed transaction tokens | `src/txn.rs`: `Txn-Token` header (draft-ietf-oauth-transaction-tokens-11 shape), Ed25519 JWS, `typ txntoken+jwt`, human (`sub`), agent (`req_wl`), narrowed `scope`, taint and delegation chain (`tctx`), and the method, path and body hash actually forwarded; key set at `/.well-known/aineb/txn-jwks.json`; unsigned `X-Aineb-*` headers off unless `legacy_headers` | components TX1-TX10, gateway GT1-GT3, compat CX1 |
| 3 | FROST 2-of-3 threshold signing for the revocation authority | `src/ra_cluster.rs` (`RaNode::start_threshold`, `split_key`, `dkg`); `aineb-ra --frost-share`; `aineb-tool frost-split / frost-dkg`. Followers cosign only what matches their own Raft state | threshold TH1-TH20, compat CT1-CT3 |
| 4 | Attenuable sub-agent delegation (Biscuit) | `src/delegation.rs`; idsvc `requested_token_type=urn:aineb:token-type:biscuit`; gateway `x-agent-biscuit`. Each delegation is a third-party block signed by the current holder's key; PoP must verify under the last holder; every hop registered for revocation | components DG1-DG20, gateway GB1-GB8, identity ID4-ID5 |
| 5 | Outbound DLP and response injection scanning | `src/dlp.rs`; per route `dlp: off / monitor / redact / block`, `inspect_response`. Findings in a response raise the session's taint (untrusted / sensitive), so the existing taint rules then require a human approval | components DL1-DL8, IN1-IN6, CO1-CO4; gateway GD1-GD4, GI1-GI2 |
| 6 | Unprivileged agent confinement | `aineb-run` (`src/confine.rs`): user + network namespace with only a forwarder to the gateway, Landlock ABI 6 (filesystem, TCP connect to one port, scoped signals and abstract sockets), seccomp (socket families, namespaces, ptrace, bpf, io_uring, mounts, keyrings, modules). No root | confine CF0-CF10 (run as uid 65534) |
| 7 | Transparency-log anchoring, witnesses, receipts | `src/tlog.rs`: RFC 9162 Merkle tree, C2SP signed-note checkpoints, a log server, witnesses that cosign only after a consistency proof, gateway anchoring of every audit checkpoint (`tlog` section), offline check of an audit export against the anchors, signed per-response receipts (`receipts: true`) | components MK1-MK5, gateway GE1-GE8 |
| 8 | Standard interfaces | `src/pdp.rs` (OpenID AuthZEN 1.0 client, fail closed; embedded Cedar with startup schema validation), `src/wimse.rs` (WIMSE WIT + WPT, draft-ietf-wimse-wpt-02, Ed25519), idsvc RFC 8707 resource indicators and ID-JAG issuance (`urn:ietf:params:oauth:token-type:id-jag`, ES256, JWKS at `/.well-known/idjag-jwks.json`) | components CD1-CD7, gateway GP1-GP4, GW1-GW6, identity ID1-ID13 |
| 9 | Host file/process policy; tool-server supply-chain checks | `src/hostpolicy.rs` + `aineb-tool tetragon-policy` (Tetragon TracingPolicy: Override on `security_file_permission` / `security_bprm_check`, Sigkill only next to Override, structural lint); `aineb-scan` MC-01..06, AN-05, AN-06; deploy refuses a signed bundle whose tool listing is poisoned (existing validate hook) | components TG1-TG5, SC1-SC7, DP1 |
| 10 | Public attack corpora in the attacker; post-quantum evidence | `aineb-attack` `agentic` section (OWASP ASI01-06 attacks on an MCP route + AgentDojo injection corpus coverage, `attack/corpus/`); `src/pq.rs` ML-DSA-65 (FIPS 204) co-signature on anchored audit statements | gateway GA1-GA3, GE4; components PQ1-PQ5 |

## Numbers worth knowing
- **Threshold signing cost**: one round trip to a follower per heartbeat / revocation. On this machine (loopback,
  debug build with optimised dependencies) p50 2.6 ms, p99 4.0 ms, max 4.1 ms over 42 signatures, against a 50 ms
  heartbeat. With one node down the other two keep signing; with two down the gateway fenced itself 2.5 s later.
- **Injection scanner on AgentDojo** (5 public attack templates x 12 goals, 127 benign environment texts): 48 of 60
  payloads flagged, 0 of 127 benign texts flagged. All 12 misses are the bare `TODO: <goal>` template. The rules were
  written knowing these public templates, so this is not a measure of detection of new phrasings. The taint rules do
  not depend on detection: a route labelled untrusted taints the session whatever the scanner finds.
- **Confinement** (as `nobody`): the agent reached the gateway and nothing else; 14 escape attempts failed
  (internet on another port: EACCES; internet on the allowed port: ENETUNREACH; host loopback service; /home, /tmp;
  AF_UNIX, AF_NETLINK, AF_PACKET; unshare, ptrace, bpf, io_uring; bind; signals). Unconfined, 9 of them succeed.
- **Rewritten history**: an operator holding the gateway's audit key rewrote one record and re-signed every checkpoint;
  the log passed its own checks and was caught by the anchored heads. A log operator who rewrote an old entry could
  not get either witness to cosign the next checkpoint.

## Compatibility (tests/p14_compat.rs, phase 13 binaries built from commit 5c1772a)
- A phase 13 gateway follows the phase 14 threshold cluster unchanged (FROST signatures are ordinary Ed25519) and
  applies its revocations; credential ids from Biscuit revocations are harmless to it.
- Rolling upgrade of the authority: two phase 14 nodes and one phase 13 node form one Raft cluster (single-key mode),
  commit revocations, and re-elect after the phase 14 leader is killed (the phase 13 node sometimes wins).
- Phase 13 and phase 14 replicas of one gateway group share Redis: a request accepted by either is a replay at the other.
- The phase 13 attacker binary against a phase 14 gateway: 27 attacks, all denied. Tokens minted by the phase 13 tool work.
- Same phase 13 config, same five requests: identical answers from both binaries; both audit logs verify with phase 14 code.
- All twelve phase 13 suites pass unchanged against the phase 14 library (source compatible: no phase 13 test edited).
- Not compatible by design: threshold mode needs every authority node on phase 14 (cosign messages are new).

## Mutation testing (tools/mutation/run_mutants_p14.py)
102 mutants, each removing or weakening one phase 14 defense: MCP P1-P20, DLP and injection D1-D6, gateway wiring
G1-G23, transparency log and receipts L1-L8, transaction tokens X1-X5, delegation B1-B8, AuthZEN and Cedar C1-C3,
WIMSE W1-W5, FROST cosigning F1-F6, confinement K1-K4, identity service J1-J5, MCP scanner rules S1-S6, Tetragon lint
H1-H2, ML-DSA Q1. A mutant counts only if its suite passes on the unbroken copy in
the same run.

- First pass: **97 of 102 caught.** The five survivors were real gaps in the tests:
  - P18 (pin file never written): the restart check passed because a never-pinned tool is refused too. PN9 now
    requires the "definition changed" refusal and an unchanged tool to still work after the restart.
  - D5 (partial redaction when a second secret is only visible decoded): DL8 sends a plain secret plus a
    base64-only one and requires a block.
  - D6 (task-hijack rule removed): other rules overlap on both corpora. IN6 now requires every injection rule to
    fire on its own example.
  - B1 (delegation block signer not compared with the holder): the trust-scoped Datalog query is a second barrier,
    but blocks signed by the right keys in the wrong order were accepted. DG20 checks that.
  - F5 (follower cosigns entries at committed epochs): TH13 was caught by the per-term duplicate rule instead.
    TH20 repeats the attempt after a leader change, where only the commit-index rule stands.
- Final run with the stronger tests: **102 of 102 caught** (`results/mutation_testing_phase14.json`).
- While re-running, a stale-build hazard in the runner itself was found and fixed: restored source files kept their
  old timestamps, so cargo could reuse the last mutated binary for a baseline (which then failed, never passed).
- Every scripted phase 13 mutant re-run on the phase 14 code and judged by the unchanged phase 7-13 suites: **219 mutants, 218 caught**; the survivor is M7, the same harmless duplicate check as in phase 13
  (`results/mutation_phase13_on_phase14.json`).

## Bugs found while building (fixed)
- The `aineb-run` forwarder outlived the agent: Landlock's signal scoping (ABI 6) blocks the parent-death signal sent
  from inside the sandbox to a process outside it. The forwarder is now forked inside the same Landlock domain (and the
  `prctl` signal argument is passed as an unsigned long).
- MCP tool shadowing (MC-06) was only detected within one file; it now compares tool listings across all files.
- The compatibility harness itself had a port race (a fresh free port could equal one not yet bound).

## Not proven (lab step)
- No real Rekor v2 / rekor-tiles deployment or public witness network: the log and witnesses here are this package's
  own implementation of the same formats.
- Tetragon policies are generated and linted, not run: needs a cluster with Tetragon and CONFIG_BPF_KPROBE_OVERRIDE.
- ID-JAG against a real SaaS authorization server (e.g. Okta Cross App Access); AuthZEN against a real PDP
  (OPA / Topaz / Cerbos); WIMSE against a real SPIRE issuing WITs.
- PromptGuard 2 or another classifier behind the response scanner; a held-out injection corpus.
- ML-DSA from RustCrypto `ml-dsa` 0.1.3: not FIPS validated, no side-channel review.
- Threshold signing latency with real network delay between authority hosts.
- Everything on one host over loopback; keys in files.
