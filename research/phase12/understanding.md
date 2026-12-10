# Understanding Costorah AINEB — From the AI Agent to the Destination API

**Prepared:** 8 December 2026  
**Primary source:** [Costorah Learn](https://muhammedimrans.github.io/costorah-learn/) and its public source repository: [muhammedimrans/costorah-learn](https://github.com/muhammedimrans/costorah-learn)  
**Scope:** Architecture, traffic path, identity, request authentication, cryptography, network enforcement, revocation, failure handling, deployment placement, and a worked example.

---

## 0. First: what was actually inspected, and what is not available

The public GitHub repository was inspected, including its course content, TypeScript simulator, architecture diagrams, evidence/specification data, and latest visible commit at the time of review (`e1d50b28`, dated 7 December 2026).

There is an important distinction:

- The hosted website and GitHub repository are an **educational application**. The repository contains a React/TypeScript/Vite learning interface, simulated request decisions, diagrams, and written claims about AINEB.
- The course describes a separate intended/claimed runtime made up of Rust programs such as `aineb-gateway`, `aineb-ra`, and `aineb-tool`, plus Linux eBPF programs, Redis, and integrations.
- The public repository inspected here does **not** contain the Rust gateway source, C/eBPF source, compiled binaries, deployment manifests, or the JSON evidence files named in the evidence matrix. Its `README.md` is only a short placeholder.

Therefore, this guide explains the architecture **as the Costorah course and specification describe it**. It does not certify that a production deployment currently behaves exactly this way. Whenever the source is incomplete or says a feature is still open, that limitation is called out.

Useful source files:

- [Overview and architecture](https://github.com/muhammedimrans/costorah-learn/blob/main/src/data/overviewData.ts)
- [Detailed course and request-flow lessons](https://github.com/muhammedimrans/costorah-learn/blob/main/src/data/courseData.ts)
- [Request-decision simulator](https://github.com/muhammedimrans/costorah-learn/blob/main/src/utils/ainebMath.ts)
- [Evidence, limitations, and roadmap](https://github.com/muhammedimrans/costorah-learn/blob/main/src/data/blueprintData.ts)
- [Simulator input and receipt types](https://github.com/muhammedimrans/costorah-learn/blob/main/src/types/aineb.ts)

## 1. The simplest explanation: what is Costorah AINEB?

Think about an AI agent that can:

- Read email and websites.
- Read confidential files or database records.
- Call internal tools through MCP or HTTP APIs.
- Update customer information.
- Delete production resources.
- Initiate a payment.

The AI model can be tricked by malicious instructions hidden in an email, webpage, document, or tool response. A prompt filter may miss the instruction. The agent could then try to use a tool it already has access to.

**Costorah AINEB is designed as a controlled exit gate for the agent.** It aims to make the agent send its external tool/API requests through a gateway. The gateway checks the request, the identity behind it, the agent's permissions, the data the session has seen, and the type of action. A Linux kernel policy is intended to stop the agent from bypassing the gateway by opening a direct network connection.

The key idea is:

> Do not depend only on detecting whether the AI has been tricked. Limit what it can reach and what it is allowed to do, even if it has been tricked.

AINEB is primarily an **agent egress enforcement design**. It is not described as a replacement for every corporate firewall, endpoint security product, SOC, or general network intrusion detection system.

## 2. First understand what an “agent” is

An AI agent is not just the AI model.

A typical agent application contains:

1. **Model:** generates a response or requests a tool call.
2. **Agent runtime/orchestrator:** interprets the model's tool request and decides how to call the tool.
3. **Tool connectors:** code that calls email, browser, database, ERP, payment, Kubernetes, or other APIs.
4. **Credentials and context:** the identity, permissions, and conversation/session data available to the application.

For example, a finance agent may use a model to decide that it needs to read an invoice and then call `get_invoice()`. The agent runtime executes that function. The function makes a network request to an ERP API.

AINEB is intended to control that **network request from the agent runtime/tool connector to the external tool or API**. It does not control the model's private reasoning inside the model provider. It sees the application traffic that has been routed through the enforcement boundary.

## 3. The big picture: source to destination

The normal permitted path described by Costorah is:

```text
Human / business user
        |
        | 1. Authenticates to the organisation's identity system
        |    (the exact login/MFA process is not specified by Costorah)
        v
Identity Service
        |
        | 2. Issues signed, short-lived delegation token
        |    containing human + policy + agent public-key binding
        v
AI Agent application / runtime
        |
        | 3. Creates a tool/API request and a fresh per-request PoP proof
        v
Linux host kernel — eBPF cgroup egress enforcement
        |
        | 4. Agent's network traffic is permitted only towards AINEB Gateway
        |    (direct egress is intended to be blocked)
        v
AINEB Gateway — TLS 1.3 + HTTP + identity + policy checks
        |
        | 5. Request is authenticated, authorised, risk-checked
        |    and mapped to an explicit route
        |
        +------------------------------+
        |                              |
        | ALLOW                        | SINK / DENY / STEP-UP
        v                              v
Fresh upstream connection       Honeypot sink or denial
        |                              |
        v                              v
Approved API / MCP tool          No real destination call
        |
        | 6. Response returns through the gateway
        v
Gateway labels response provenance and updates server-side session taint
        |
        v
AI Agent receives permitted result

Separate supporting/control services:
- aineb-ra: revocation authority and gateway heartbeat/epoch state
- Redis 7: shared one-time nonce/replay store
- KMS/HSM: intended signing key custody for audit receipts
- Audit log: hash-linked records/checkpoints
```

### How many network hops are there?

Do not confuse a **network hop** with a **security check**.

In the simplified data path there are two main network legs:

1. Agent host to AINEB Gateway.
2. AINEB Gateway to the approved upstream API/tool.

There can be additional control-plane connections to the identity system, Revocation Authority (`aineb-ra`), Redis, and KMS/HSM. They are supporting services, not necessarily extra hops for every user-visible request.

Between the two main network legs, the request passes through multiple logical checks. The Linux eBPF hook is not an extra router or proxy hop; it is a check inside the host kernel when the process creates or uses a socket / sends traffic.

## 4. Where does the software sit: inside or outside the network?

### What the source says

The Costorah course describes:

- The agent running inside a restricted Linux cgroup v2 boundary.
- eBPF programs attached at the cgroup root to control the agent's socket activity.
- `aineb-gateway` acting as the single network endpoint the confined agent may contact.
- The gateway opening a new upstream connection for an allowed request.
- The upstream tool/API being reached only after the gateway authorises the request.

### Practical placement

The natural deployment is **inside the organisation's controlled network**, between agent workloads and the systems they call:

```text
Private cloud / data-centre network

[Agent container or process]
          |
          | Local host kernel eBPF policy
          | Default-deny outbound network access
          v
[AINEB Gateway endpoint]
          |
          +----> [Internal MCP server]
          +----> [ERP / CRM API]
          +----> [Database service]
          +----> [Approved external API]
```

The gateway should not simply be placed somewhere on the public Internet and assumed to protect the agent. The agent's host/network policy must force its traffic through that gateway. If the agent can still open a direct connection to an upstream API, it can bypass an ordinary application proxy.

### Important deployment limitation

The source does **not** provide a final deployment topology, Helm chart, Kubernetes DaemonSet, operator, Terraform module, or production installation guide. It does not settle whether every deployment should use a local per-node gateway, a central gateway fleet, a sidecar, or another topology.

A sensible Kubernetes deployment would likely need a node-level component with the privileges required to attach the eBPF policy to the correct cgroup hierarchy, plus gateway replicas and the supporting services. That is a deployment recommendation/inference, not a ready-to-install design supplied by the repository.

The published tests refer to Linux 6.18.44 and cgroup v2 mechanisms. Do not assume the same kernel enforcement is available unchanged on Windows, macOS, Docker Desktop, or every managed Kubernetes service.

## 5. What happens before the first network request?

The agent needs two related identities:

- **Human/delegator identity:** which person authorised or initiated the agent's work.
- **Agent/workload identity:** which running agent process is making this particular request.

The source's intended setup separates who grants authority from who proves possession of the agent key.

The design also uses a SPIFFE ID (for example, `spiffe://prod.costorah/agent/payments-07`) to identify the workload/session on the gateway side. Do not confuse these two fields: `cnf` binds the token to the agent's cryptographic public key, while the SPIFFE ID is the workload identity label used for server-side session/taint and audit attribution. The public Costorah repository does not show a SPIRE server/agent deployment or the registration rules that issue this SPIFFE ID.

### 5.1 Human identity and delegation token

The design says a central Identity Service signs a claims object containing fields such as:

| Field | Simple explanation |
|---|---|
| `human` | The human on whose behalf the agent is operating. |
| `policy_class` | Which policy/permission group applies. |
| `net_class` | Which network-access class applies. |
| `risk` | Risk information associated with the delegation/session. |
| `cnf` | Confirmation binding: the agent public key that must prove possession. |
| `jti` | Unique identifier for this issued token/credential; useful for revocation. |
| `exp` | Expiration time. |
| `iss` / `aud` | Issuer and intended audience checks are included in the documented security tests. |

The course describes a maximum token lifetime of **300 seconds**. This is a short-lived credential, not a permanent API key.

### 5.2 Why does the Identity Service sign the human claim?

The course describes an older design weakness: if the agent itself holds the signing key for the token claims, a compromised agent could change:

```text
human = "alice"
```

to:

```text
human = "ceo"
```

and sign the modified claim with its own key. The gateway could then mistakenly believe the agent was acting for the CEO.

The redesigned arrangement separates responsibilities:

- The **Identity Service** signs the claims that say which human delegated the work and which policy applies.
- The **agent** holds a different private key used to prove that it is the agent named by the token's `cnf` field.
- The **gateway** verifies both.

This prevents the agent from simply editing the human claim and re-signing it with its own agent key.

### 5.3 What is not explained by the source?

The repository does not specify how the human logs in to the Identity Service: for example, whether that is Entra ID, Okta, another OIDC provider, a password plus MFA, passkeys, or a corporate SSO flow. It describes signed human claims, but the real enterprise identity provider and production key custody are listed as open work.

The evidence notes say that keys were still read from local files and `aineb-tool mint` was a test/CLI stand-in rather than a real production Identity Service. Therefore the human authentication front end must not be assumed to be implemented merely because the token format includes a `human` claim.

## 6. What happens when the agent sends a request?

This section follows one request from the agent process towards an API.

### Step 1 — The agent prepares a tool call

Example: the finance agent wants to read an invoice from the ERP system.

The agent runtime creates a request such as:

```http
GET /files/invoices/INV-1042 HTTP/1.1
Host: aineb-gateway.internal
```

The line above is illustrative; the source describes route prefixes such as `/files`, not a complete production API contract.

The request is associated with the signed delegation token and a fresh proof-of-possession signature described later.

### Step 2 — The Linux kernel checks the agent's network activity (eBPF)

This is the first low-level enforcement point.

The course describes eBPF programs attached to cgroup v2 hooks. In plain language, the Linux kernel asks:

> Is this process allowed to open or use this network socket, and is it trying to send traffic to the approved AINEB gateway?

The final C4 design is described as using these hooks at the cgroup root:

- `connect4` — IPv4 connection attempts.
- `connect6` — IPv6 connection attempts.
- `sendmsg4` — IPv4 datagram/message sends, including unconnected UDP cases.
- `sendmsg6` — IPv6 datagram/message sends.
- `sock_create` — socket creation.
- `cgroup_skb/egress` — outbound packet enforcement/drop path.

The source says the C4 policy checks the calling task's ancestor cgroup identity, not merely the cgroup where a socket was originally created. This is intended to stop an inherited-socket bypass in which a launcher creates a socket first and then moves the process into the restricted agent cgroup.

**Important:** eBPF is not reading the HTTP body or decrypting TLS. It enforces at the kernel/network-socket level. The gateway handles the application-level request content.

If the agent attempts to connect directly to an unapproved IP/service, the intended result is that the kernel rejects or drops that network activity before it reaches the destination. The course uses `EPERM` as an example denial for unprivileged socket cases.

The C4 design is described as leaving two root-only socket families (`AF_PACKET` and `AF_NETLINK`) in the residual bypass discussion; the course says these are blocked to unprivileged agents that do not have `CAP_NET_RAW` or `CAP_NET_ADMIN`. This is why an agent must not run with unnecessary root privileges or powerful Linux capabilities.

### Step 3 — The request reaches the AINEB Gateway over TLS 1.3

The gateway is the intended single egress endpoint for the agent.

The course says the Phase 11 gateway uses:

- Rust `rustls` 0.23.
- The `ring` cryptographic provider.
- TLS 1.3 termination.
- Optional mutual TLS (mTLS) client-certificate admission.

The gateway rejects:

- Plain HTTP.
- Garbage/non-TLS input.
- TLS 1.2 clients.
- A client certificate that is absent or issued by an untrusted CA when mTLS is required.
- A slow TLS handshake that exceeds the configured timeout.

TLS 1.3 protects the communication channel against eavesdropping and in-transit modification, and authenticates the server. With mTLS, the server also requests/verifies a client certificate. See [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html).

**A subtle but important Costorah limitation:** its evidence page says mTLS currently checks admission against a configured CA, but the certificate is not yet cryptographically bound to the agent identity in the signed token. So mTLS acceptance is not the same thing as proving that this certificate belongs to the agent whose `cnf` key is in the token.

The Costorah source does not name the exact TLS 1.3 cipher suite or key-exchange group negotiated in its tests. Do not assume that it uses AES-GCM, ChaCha20-Poly1305, X25519, or a particular suite merely because it uses TLS 1.3 and `ring`. Those are separate negotiated cryptographic choices; the exact selection is not supplied in the public course source.

### Step 4 — Strict HTTP parsing

After TLS is established, the gateway parses the HTTP request.

The course says this parser checks:

- HTTP/1.1 framing consistency.
- Conflicting `Content-Length` and `Transfer-Encoding` (HTTP request-smuggling pattern).
- Raw or encoded path traversal such as `..`.
- Header timeout / slowloris behaviour.
- Path normalisation.
- Request body size (example configuration: maximum 1 MiB).

Why is this needed?

A proxy and an upstream server must agree on where one HTTP request ends and the next begins. If they interpret message boundaries differently, an attacker may smuggle a hidden request through a trusted proxy. The parser should reject malformed or ambiguous input before authentication/routing continues.

The course reports 22 HTTP smuggling/malformed/slowloris checks for its Phase 10 gateway test set. The actual Rust parser code is not in the public repository, so this is the behaviour described by the course, not code independently reviewed here.

### Step 5 — Revocation Authority health and epoch check

The gateway must know that its revocation information is current.

Costorah describes a separate program named `aineb-ra` (Revocation Authority). It keeps a durable append-only revocation log with an epoch/version. Gateways receive signed heartbeats/updates and track the latest authority epoch.

The described policy is fail-closed:

- If the authority's epoch moves backwards after restart, refuse traffic.
- If the gateway has not received a fresh heartbeat within the 300 ms stale-fence limit, refuse traffic and close active sessions.
- If the gateway is behind on revocation state, do not continue to allow requests.

The course's sample mentions 50 ms signed heartbeat intervals and a 300 ms stale fence. A gateway that cannot prove it has current revocation state should not guess that a request is safe.

### Step 6 — Verify the Identity-Service token

The gateway reads the signed token and validates it.

The source describes the following checks:

1. Parse the token using the expected canonical `postcard` binary encoding.
2. Enforce the token size limit (maximum 1,024 bytes in the course snippet).
3. Re-encode the claims and compare with the canonical representation; this is intended to reject alternate/malformed encodings.
4. Verify the fixed Ed25519 signature using the Identity Service's trusted public key (identified through a key ID, `kid`).
5. Validate claims such as issuer, audience, expiration, and the signed human/policy/network/agent-key fields.
6. Do not accept an attacker-selected algorithm field.

The course specifically says the token format has no `alg` field. The verifier chooses Ed25519 by construction, rather than allowing untrusted input to choose a different algorithm such as `none` or an incompatible MAC/signature mode.

### Step 7 — Check whether the human, agent, or token has been revoked

The course describes three revocation axes:

| Revocation axis | Meaning | Example |
|---|---|---|
| Credential (`jti`) | This particular issued token is no longer valid. | A token/private credential is suspected stolen. |
| Agent | This particular workload/agent identity is no longer trusted. | An agent process is compromised. |
| Human | The person who delegated the work is no longer authorised. | A user leaves the company or loses access. |

This is broader than simply expiring a token. A token might still be within its 300-second expiry period, but the gateway can reject it because its credential, agent, or human has been revoked.

The gateway also binds one authenticated agent/human identity to one TCP connection. The course calls this test G9. If a keep-alive connection tries to switch to a different human or agent identity, the gateway returns 403 and closes the socket rather than reusing the connection under another identity.

### Step 8 — Verify the per-request Proof of Possession (PoP)

This is the answer to the question: **does every request get a new unique code?**

Not a new program or a new “security code” is created. The design uses two different things:

- A short-lived signed identity/delegation token, with a maximum lifetime of 300 seconds in the course example.
- A **fresh PoP signature and nonce for every HTTP request**.

The agent signs a message containing:

- HTTP method (for example `GET` or `POST`).
- Request path.
- Target gateway group ID.
- SHA-256 hash of the request body.
- 16-byte nonce.
- Timestamp.

The signature uses the agent's private key. The gateway reads the agent public key from the token's `cnf` field and verifies that signature.

The purpose is to prove that the sender of this exact request possesses the private key belonging to the agent identified in the token. It also binds the proof to the specific method, path, body, destination gateway group, and time window. An attacker should not be able to copy a request and change its amount, path, method, body, or target gateway without invalidating the proof.

The source names two domain-separation strings:

```text
aineb-token-v1\0
aineb-pop-v2\0
```

These are fixed context labels included in the signed input so that a signature created for one purpose cannot simply be reused as a signature for another protocol purpose.

The source describes a ±5-second proof timestamp skew window and a 16-byte nonce. It does **not** identify the random-number generator used to create that nonce, so the exact entropy source cannot be confirmed from this repository.

### Step 9 — Redis checks that the nonce has not already been used

A valid signature alone is not enough. An attacker might capture a valid signed request and resend it before its timestamp expires. That is a replay attack.

The gateway therefore tries to store the nonce atomically in a shared Redis 7 store, using semantics described as:

```text
SET <nonce-key> 1 NX EX 11
```

Meaning:

- `SET`: save a value under a key.
- `NX`: save it only if the key does not already exist.
- `EX 11`: expire it after 11 seconds.

Why 11 seconds? The Costorah course calculates it from a ±5-second time-skew allowance: `2 × 5 + 1 = 11` seconds.

If the command succeeds, the nonce was not previously claimed and this request can continue. If the key already exists, another gateway has already accepted that nonce; reject the replay. Because the Redis store is shared, a request accepted by Gateway A should also be rejected by Gateway B.

The policy is fail-closed:

- Redis unavailable -> 503, no upstream request.
- Redis read-only and unable to perform the write -> 503, no upstream request.
- Redis restart detected through a changed Redis `run_id` -> 11-second blackout in the described design, allowing pre-restart request proofs to expire.
- Nonce already present -> 401 replay denial.

Redis `SET` officially supports the `NX` and `EX` options; see the [Redis SET command documentation](https://redis.io/docs/latest/commands/set/).

The latest course says Redis 7 was wired into the Phase 11 work, but its evidence page still notes that the tests ran against a single loopback Redis instance without TLS or HA failover. Earlier Phase 7b material used an in-memory atomic stand-in before the later Redis integration.

### Step 10 — Per-agent rate limit

The Phase 10 example configuration specifies:

```json
{
  "limits": {
    "max_body": 1048576,
    "max_conns": 512,
    "per_agent_rps": 50
  }
}
```

This means the example policy limits the body size, the number of connections, and the requests per second for one agent. A valid identity should not automatically be allowed to send unlimited traffic.

### Step 11 — Default-deny route and action classification

Only explicitly defined routes should be allowed. The course gives this example:

```json
{
  "allow_no_revocation": false,
  "routes": [
    {
      "prefix": "/web",
      "methods": ["GET"],
      "effect": "read",
      "response_untrusted": true
    },
    {
      "prefix": "/files",
      "methods": ["GET"],
      "effect": "read",
      "response_sensitive": true,
      "plant_canary": true
    },
    {
      "prefix": "/ext",
      "effect": "write_reversible"
    },
    {
      "prefix": "/pay",
      "effect": "money"
    }
  ]
}
```

In plain language:

- `/web`: read external/web content; mark the response as untrusted.
- `/files`: read sensitive content; plant a canary marker according to the policy.
- `/ext`: perform a reversible write.
- `/pay`: perform a money-related action.

An unrecognised route does not get guessed or automatically allowed. It returns 404 in the described gateway design. An allowed route must also match its configured HTTP method and policy.

### Step 12 — Check response provenance, taint, risk, canaries, and human approval

This stage is where AINEB tries to remember what the agent has seen, not just inspect the current request in isolation.

#### Server-side taint

The course says the gateway stores taint state on the server, keyed by SPIFFE ID and session. The agent cannot clear that state itself.

The provenance labels described are:

- `trusted`
- `untrusted`
- `sensitive`

Example:

1. The agent reads a public webpage or an email from an unknown sender. The response is marked `untrusted`.
2. The agent reads confidential invoice/customer/ERP data. The response is marked `sensitive`.
3. The agent then tries to send data externally or perform an irreversible action.

The gateway sees the combination of data provenance and action effect. It does not rely on the agent saying “I am safe now”.

This is designed to address the so-called lethal trifecta: untrusted content, access to sensitive data, and an external/irreversible action occurring in the same agent workflow.

The course mentions Envoy `ext_proc` as a response-inspection integration: unlike request-only authorisation, external processing can be configured to see response headers and response bodies as well. See [Envoy External Processing](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter).

**Implementation caveat:** the Costorah evidence page says Envoy was not available in its lab environment, so the `ext_authz`/`ext_proc` integrations were not live-tested there. Treat this as a design/integration path, not a proven installed Envoy topology.

#### Risk state machine

The design defines four risk modes:

| Mode | Behaviour |
|---|---|
| `Open` | Normal policy applies. |
| `Narrow` | More restrictive; writes require step-up approval. It may decay back after 300 seconds without a new signal. |
| `Quarantine` | Divert requests to a honeypot sink; operator clearance required. |
| `Closed` | Deny all actions; operator reset required. |

Risk escalation is monotonic: signals can move the session to a more restrictive mode, but the agent cannot simply lower the risk mode. Only `Narrow` automatically decays after its 300-second cooldown. `Quarantine` and `Closed` do not automatically clear.

#### Action effect classes

The design categorises actions as:

- `Read`
- `WriteReversible`
- `WriteIrreversible`
- `Money`

A money action always needs human step-up approval in the published simulator logic. A write while in `Narrow` needs approval. Untrusted data combined with a high-impact write/money action, or untrusted plus sensitive data combined with a non-read action, also needs approval.

#### Human step-up approval

A human approval is not intended to be a blank “yes, allow this agent” permission. The course says approval is bound to:

- The exact action hash (method, path, parameters).
- Session ID.
- Expiration.
- Current taint state/epoch.
- Single-use status.

If the agent changes the destination, amount, recipient, request parameters, or if new untrusted content arrives after approval, the approval is invalidated and the action has to be approved again.

The public course does **not** identify the exact cryptographic algorithm used for this human approval signature or provide its production signing/verification code. Do not assume it is Ed25519 just because Ed25519 is used for other parts of the design.

#### Canary and honeypot

A canary is a synthetic marker planted in a sensitive-data context. It is like a uniquely marked fake value. If the agent tries to send that marker out, it is evidence that sensitive context may be leaking.

The course says the scanner checks for canaries in:

- Raw text.
- Base64.
- Hex.
- URL-encoded form.

If a canary is detected, the request is diverted to a honeypot sink. The simulator describes returning a fake `200 OK` to the agent while **not calling the real upstream destination**, and raising the session to `Quarantine`.

This is not a complete DLP system. The course explicitly records that split, reversed, spaced, or encrypted canary strings evade its canary scanner. Canaries should therefore be one signal in a layered design, not the only data-loss prevention mechanism.

### Step 13 — Open a fresh upstream connection or do not connect

If the request is allowed, the gateway creates a **fresh upstream connection per request**, according to the Phase 10 lesson.

The source says the gateway:

- Forwards attribution headers such as `X-Aineb-Agent`, `X-Aineb-Human`, and `X-Aineb-Session`.
- Strips credentials so the agent's inbound credentials are not leaked to the upstream service.
- Does not reuse one upstream connection across different authenticated identities.

The source does not specify the exact upstream credential injection mechanism, TLS policy, selected TLS cipher suite, DNS resolver, service-mesh path, or load balancer topology. Those need to be established in a real deployment.

If any previous check denies or diverts the request, the real upstream service is never contacted.

### Step 14 — Persist an audit receipt

The design records what happened: who delegated the work, which agent acted, what action was requested, what data provenance/risk state applied, and whether the action was allowed, denied, or sent to the sink.

The course describes a hash-chained receipt with:

- A sequence number.
- Previous-record hash (`prev`).
- SPIFFE ID.
- Human delegator.
- Decision and denial reason.
- Risk mode and taint flags.
- Per-tenant HMAC for sensitive details.
- An Ed25519 signature using a dedicated audit key intended to be held in KMS/HSM.
- Periodic Merkle checkpoints.

The course specifies a separate audit signing key, not the TLS server key, and a domain tag `aineb-receipt-v1\0`.

The goal is tamper evidence: editing, deleting, inserting, reordering, or truncating records should be detectable when compared with the chain/checkpoints. A hash chain does not itself stop an administrator from deleting a log; it makes the alteration detectable when trusted checkpoints or signatures are retained independently.

The source calls out an open issue: records written after the newest signed/externally anchored checkpoint remain vulnerable to tail truncation until the next checkpoint is externally anchored.

---

## 7. The nine gateway stages, in the order named by the course

The Phase 10 course lesson gives this nine-stage application gateway order. Phase 11 adds TLS termination before HTTP parsing, and the Revocation Authority heartbeat/epoch is a separate fail-closed precondition.

| Gateway stage | What is checked | Example result if it fails |
|---|---|---|
| 1. Strict HTTP parser | HTTP framing, smuggling, path traversal, header timeout, body size, normalised path | 400 or 408; no upstream call |
| 2. Ed25519 token + PoP | Identity Service signature, token claims, agent proof of possession | 401 |
| 3. Revocation | Token `jti`, agent identity, human identity | 401 and/or active connection teardown |
| 4. One identity per TCP connection | Keep-alive connection cannot switch agent/human identity | 403 and close socket |
| 5. Per-agent rate limit | Example: 50 requests/second per agent | Rate-limit response/deny (exact code is not specified in the course excerpt) |
| 6. Default-deny route table | Explicit route, method, effect and network policy | 404 for unknown route |
| 7. Taint / Approval / Canary | Provenance, risk mode, action impact, signed approval, canary | 403/step-up, quarantine sink, or deny |
| 8. Upstream or Honeypot | Open a fresh upstream connection only when allowed; otherwise divert | Real upstream is not called on deny/sink |
| 9. Persisted audit | Record decision in hash-chained log/checkpoint system | Audit persistence failure handling is not fully specified in the public source |

The simulator's internal order shows TLS termination, strict HTTP parsing, Revocation Authority fence, token verification, revocation/connection bind, PoP/nonce, route, canary, and risk decision. The nine-stage list above is the named Phase 10 service sequence; the detailed checks split some of its combined stages into separate sub-checks.

## 8. Cryptographic algorithms and mechanisms: what is used, where, and why

This is one of the most important distinctions: **not every security mechanism is encryption**. Some provide signatures, some verify data integrity, and some prevent replay by storing one-time values.

| Algorithm / mechanism | Where Costorah says it is used | What it does | What it does NOT do |
|---|---|---|---|
| TLS 1.3 | Agent-to-gateway transport | Protects the network channel from eavesdropping and in-transit tampering; authenticates the gateway server. | Does not by itself prove which human delegated the agent's business action. |
| Optional mTLS | TLS connection admission | Requires/verifies a client certificate against a configured CA. | Current source says it is not yet bound to the token's agent identity. |
| Ed25519 digital signature | Identity Service signs token claims; agent signs per-request PoP; dedicated audit signing key is specified | Proves a signature was made by the holder of the corresponding private key and that signed content has not been modified. | It does not encrypt the token or request body. |
| SHA-256 | Hash of request body included in the PoP; audit hash-chain example | Creates a fixed-length digest so the signature/chain is bound to specific content. | It is not encryption and does not use a secret key. |
| HMAC-SHA-256 | Per-tenant audit detail tag | Uses a secret tenant key to authenticate a data digest; useful for protecting integrity and avoiding simple dictionary guessing of low-entropy details. | It does not encrypt the underlying detail. |
| 16-byte nonce + timestamp | Every request's PoP input | Makes each proof request-specific and time-bounded; supports replay detection. | A nonce is not an encryption/signature algorithm. Its exact RNG source is not stated. |
| Redis `SET NX EX 11` | Shared replay store | Atomically accepts a nonce only if it has not already been recorded and expires it after 11 seconds. | Redis is not doing the cryptographic signature verification. |
| Hash chain + Merkle checkpoints | Audit records | Makes changes/order/deletion/truncation detectable when trusted checkpoints are retained. | A hash chain alone is not encryption or a complete immutable storage system. |
| `postcard` encoding | Token claim serialization | Canonical compact binary encoding of claims. | It is not cryptography. |
| Domain separation strings | Token, PoP, and receipt signing contexts | Separates signatures for different purposes/protocol messages. | They are not secret keys or algorithms. |

### 8.1 Ed25519 in very simple terms

Ed25519 is a public-key digital signature algorithm. There is a pair of keys:

- Private key: kept by the signer and used to produce signatures.
- Public key: distributed to verifiers and used to check signatures.

For Costorah:

1. The Identity Service signs the human/agent/policy claims with its private signing key.
2. The gateway uses the Identity Service's trusted public key to check the token.
3. The agent signs a fresh request proof with its agent private key.
4. The gateway checks that proof with the agent public key stored in `cnf`.
5. The audit design uses a separate Ed25519 audit signing key to sign receipts.

Ed25519 is for **authentication and integrity**, not for hiding data. The token may be visible to the gateway; the signature proves who issued it and that it was not changed. See [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html).

### 8.2 SHA-256 and HMAC-SHA-256

- `SHA-256(body)` binds the request body to the PoP signature. If someone changes the body or payment amount, the body digest changes and the existing signature no longer validates.
- `HMAC-SHA-256(tenant_key, payload)` produces a keyed digest for tenant-specific audit details. The secret key means a reader who only has the HMAC output cannot freely test guesses without the tenant key.
- An audit hash chain stores a link to the preceding record. If a record is edited or removed, later links/checkpoints should no longer match.

Neither SHA-256 nor HMAC encrypts the body. TLS is the channel protection mechanism described for agent-to-gateway traffic.

### 8.3 TLS 1.3: what exactly does it protect?

TLS sits below HTTP. The agent first establishes a TLS session with the gateway. After the handshake, the HTTP request is carried inside encrypted/authenticated TLS records.

The course names TLS 1.3, Rustls 0.23, and the `ring` provider, but it does not show the exact negotiated cipher suite, key-exchange group, or certificate signature algorithms. Do not assume a particular AES/ChaCha cipher or X25519 group without a runtime handshake trace or configuration.

The course itself says the current `ring` setup does not provide its planned post-quantum hybrid key exchange. It lists X25519 + ML-KEM (`X25519MLKEM768`) as future work. It also lists ML-DSA as a future receipt-signing direction. These are roadmap items, not current proven Costorah algorithms.

### 8.4 What is not specified

The public source does not identify:

- The exact TLS cipher suite used in the tests.
- The TLS key-exchange group selected in the tests.
- The nonce random-number generator.
- The exact signature algorithm for human step-up approvals.
- The production algorithm/provider for the token and audit key storage beyond the stated Ed25519 design.
- The upstream gateway-to-tool TLS configuration.

If a product demo or technical review claims these details, ask for configuration, handshake output, and the implementation code.

---

## 9. How does Costorah stop or cancel an action?

There are different places where a request can be stopped. This is not one single “kill switch”.

### A. Before the request reaches the gateway

The eBPF policy can reject an attempt by the agent to create/use a forbidden socket or send packets directly to a destination other than the gateway. This is the network-bypass control.

### B. During TLS or HTTP processing

The gateway can terminate the connection or reject the request:

- Plain HTTP or TLS 1.2 -> refused before HTTP parsing.
- Slow handshake -> closed after timeout.
- Malformed HTTP / smuggling / traversal -> rejected by parser.
- Bad or expired token -> 401.
- Wrong PoP or replay -> 401.
- Revoked principal -> 401 and connection teardown.
- Identity switch on a keep-alive connection -> 403 and socket close.
- Unknown route -> 404.
- Stale or rolled-back Revocation Authority -> 503 fail-closed.
- Redis unavailable/read-only/restarted -> 503 fail-closed.

The course simulator uses 495 for a failed mTLS admission case. That is a non-standard status code used by the simulator/design example, not a universal HTTP status code.

### C. After the gateway sees risky data/action context

- If approval is needed but missing, the action is held/denied pending a valid step-up approval.
- If approval refers to a different action hash, it is rejected.
- If new untrusted data arrives after approval, the approval becomes stale and must be requested again.
- If a canary is detected, the request is sent to the honeypot sink and the real upstream is not called.
- If the session is `Closed`, requests are denied.
- If the session is `Quarantine`, requests are diverted to the sink.

### D. Cancel already-open connections

This is a key part of the design. Denying the next request is not enough if an agent already has an open TCP connection and is sending data on it.

The course describes two kernel actions:

1. **Packet egress drop:** flip/update a cgroup eBPF map entry so outgoing packets from the revoked agent cgroup are dropped.
2. **Socket destruction:** use `SOCK_DESTROY` (the lab describes using `ss -K`) to close the existing sockets and force the client connection to end.

The source distinguishes these actions: dropping packets alone blocks traffic but leaves TCP sockets open; socket destruction tears down those sockets as well.

### E. Push revocation

The `aineb-ra` Revocation Authority can push revocations on three axes: token/credential (`jti`), agent, or human. The gateway closes associated connections and prevents further requests.

If a gateway loses contact with `aineb-ra`, it should fence itself after 300 ms and fail closed. When connectivity returns, it must catch up with the latest durable revocation epoch before resuming.

This means a compromised agent can be cut off even if the token has not yet expired.

---

## 10. A real-world example: finance agent trying to pay an invoice

Assume Alice in Finance asks an AI agent:

> “Review vendor invoice INV-1042 and pay it if the invoice is correct.”

The agent has tools for web/email, confidential files, and payments.

### 10.1 Initial identity setup

1. Alice authenticates to the company's identity system. The specific SSO/MFA flow is outside the published Costorah implementation.
2. The Identity Service issues a short-lived signed delegation token. It records Alice as the human delegator, the applicable policy/network classes, a token ID (`jti`), expiry, and the agent public key in `cnf`.
3. The AI agent holds the matching private key for request PoP. It does not hold the Identity Service's signing key.
4. The agent process runs inside its restricted Linux cgroup.

### 10.2 The agent reads an email or vendor webpage

1. The agent tries to call the `/web` route.
2. eBPF permits the connection only to the AINEB gateway.
3. The request is protected with TLS 1.3.
4. The gateway parses the HTTP request, checks the Revocation Authority state, validates the token, checks revocation, verifies the fresh PoP and nonce, applies the rate limit, and matches the `/web` route.
5. The gateway connects to the approved web tool.
6. The response is classified as `untrusted` because it came from external content.
7. The gateway records `untrusted_seen` in server-side session state.

### 10.3 The agent reads the confidential invoice record

1. It calls `/files` for the invoice.
2. The gateway verifies a separate signed request proof and consumes its nonce.
3. The route marks the response as `sensitive` and may plant a canary marker in the sensitive context.
4. The gateway records `sensitive_seen` alongside `untrusted_seen` for that SPIFFE identity/session.

The agent cannot remove these flags by changing its prompt or sending a request claiming the data is safe.

### 10.4 The agent tries to make the payment

1. The agent calls `/pay` with the vendor, invoice reference, amount, and destination account.
2. The gateway verifies the token and a new per-request PoP proof.
3. The route classifies the effect as `Money`.
4. The risk logic requires human step-up approval for a money action. The untrusted + sensitive context makes the request especially high risk.
5. No payment request is sent to the real payment API yet.

### 10.5 Human approval

The human approver must approve the exact payment request, not an unrestricted permission for the agent.

The approval is described as bound to the action hash, session, expiry, and current taint state/epoch. If the agent changes the recipient or amount, the hash changes and the old approval cannot be reused. If a new untrusted response arrives after approval, the approval is stale and must be renewed.

The exact human approval signing algorithm is not disclosed in the public source.

### 10.6 Final outcome

- If the exact approval is valid and single-use, the gateway can allow the payment request and create a fresh upstream connection.
- If the approval is missing or does not match, the gateway returns a step-up/denial response and does not contact the payment API.
- If a canary is detected in the outbound payload, the gateway diverts it to the honeypot sink, returns the simulator's fake `200 OK`, and does not call the payment API.
- If Alice, the agent, or the token is revoked, the gateway refuses the request and can close active sockets.

This is the central Costorah concept: a successful prompt injection should not automatically become a successful payment.

---

## 11. Example: what if the agent tries to bypass the gateway?

Suppose the agent code is manipulated and tries to connect directly to a public IP or a payment service, rather than calling the `/pay` route through AINEB.

```text
Compromised agent
      |
      | connect() / sendmsg() to an unapproved destination
      v
Linux cgroup eBPF hook
      |
      +---- not the approved gateway ----> reject / drop
      |
      +---- approved AINEB gateway ------> allow to continue
```

The gateway cannot authorise a request it never sees. That is why the kernel-level egress restriction is important: it attempts to force the request through the gateway in the first place.

This also explains why placing a normal reverse proxy in the network is not enough. If the agent can open a second direct socket to the destination, it can bypass a proxy unless network policy/firewall/eBPF blocks that direct path.

The remaining risk is privileged host access. The course's C4 discussion explicitly leaves root-only socket families in its residual analysis. The deployment must not give the AI agent root, `CAP_NET_RAW`, `CAP_NET_ADMIN`, or other unnecessary host privileges. Host administrators and kernel compromise remain high-trust parts of the security boundary.

---

## 12. What is implemented, what is simulated, and what remains open?

This table is essential when evaluating the project.

### 12.1 What the public learning application actually contains

| Item | Present in inspected repository? | Notes |
|---|---|---|
| React/TypeScript course UI | Yes | The website's actual source. |
| Animated architecture lessons | Yes | Isometric diagram data and lesson steps. |
| Easy/technical reading mode | Yes | Educational interface feature. |
| AINEB decision simulator | Yes | `evaluateAinebGate()` is a TypeScript simulation, not a production network gateway. |
| Sample receipt preview | Yes | It uses a deterministic non-cryptographic digest helper in the simulator. It is not a real SHA-256/HMAC/KMS implementation. |
| Rust `aineb-gateway` source | No | Described by the course, absent from this public repository. |
| Rust `aineb-ra` source | No | Described by the course, absent from this public repository. |
| C/eBPF source | No | Described by the course, absent from this public repository. |
| Compiled runtime binaries | No | Not included. |
| Evidence JSON files named in the matrix | No | The matrix cites files that are not present in the public repository tree inspected. |
| Kubernetes/Helm/Terraform deployment | No | No production deployment package included. |

### 12.2 What the course says has been tested

These are **project-reported results**, not tests independently rerun for this guide:

| Area | Reported result | Caveat in the same project specification |
|---|---|---|
| Phase 10 Rust gateway | 101/101 checks | Single 1-vCPU VM over loopback. |
| Multi-binary smoke | 16/16 checks | File-based key custody; `aineb-tool mint` stood in for a real Identity Service. |
| Identity token verifier | 24 attack classes / 61 subcases, 0 unexpected ALLOW | Real IdP service and HSM/TPM custody still open. |
| Phase 11 TLS | 17/17 checks | mTLS not yet bound to token agent identity; no certificate hot reload; no post-quantum key exchange. |
| Phase 11 Redis | 19/19 checks | Single loopback Redis, password-only, no Redis TLS or HA failover. |
| Revocation | 6,000 victim sockets closed, 5.3 ms p50 | Single-host loopback; HA Revocation Authority and multi-host WAN tests open. |
| eBPF packet/socket cutoff | Reported packet freeze and socket destruction measurements | Lab used hand-assembled BPF/Python rig; Rust `aya` daemon/direct netlink port remains open. |
| Mutation testing | 111/112 mutations killed | Single-host lab evidence; production topology untested. |

### 12.3 Explicitly open or not yet proven

The Costorah specification itself lists these gaps:

1. Real Identity Service and HSM/TPM key custody.
2. Binding mTLS certificate identity to the token's agent identity.
3. Certificate hot reload.
4. Redis TLS, Redis HA/failover, and recovery behaviour across hosts.
5. High-availability Revocation Authority.
6. Multi-host WAN latency, clock skew, and long-duration soak tests.
7. Live IPv6 wire-socket validation; the test VM had IPv6 disabled.
8. Production Envoy `ext_authz` / `ext_proc` integration tests.
9. Porting the eBPF control path to a Rust `aya` daemon and native netlink socket destruction.
10. Completing the audit checkpoint-tail protection and external anchoring.
11. AgentDojo testing with attack-success rate (ASR), false-positive rate (FPR), and p99 latency metrics.
12. Post-quantum hybrid TLS and post-quantum audit signatures.

These are not minor documentation details. They determine whether the design is ready for a real enterprise deployment.

---

## 13. What should be monitored in a real deployment?

A production AINEB deployment should have observability at both the data plane and control plane.

### Gateway metrics

- Requests received, allowed, denied, stepped up, or sent to the sink.
- Denial reason counts (bad signature, replay, revoked identity, unknown route, stale RA, etc.).
- TLS handshake failures and latency.
- HTTP parser errors and rejected request sizes.
- Per-agent request rate and active connection counts.
- Upstream connection success/failure and latency.
- Per-route request and response volume.

### Identity and replay metrics

- Invalid token signatures.
- Expired tokens.
- Issuer/audience failures.
- Agent PoP signature failures.
- Nonce replays.
- Redis latency, errors, READONLY state, restart/run_id changes.
- Revocation lag and epoch mismatch.

### eBPF / kernel metrics

- Direct egress attempts blocked.
- Socket creation/connect/sendmsg denials.
- Packets dropped by cgroup egress policy.
- Socket teardown counts and errors.
- Agent cgroup ID and policy/map version.
- Privileged capability exceptions.

### Risk and audit metrics

- Taint flags by session.
- Risk-mode transitions.
- Step-up requests, approvals, invalid approvals, and stale approvals.
- Canary detections and honeypot diversions.
- Audit signing errors, checkpoint age, and chain verification failures.

The repository does not provide a production metrics schema or a complete OpenTelemetry/SIEM implementation. These are operational recommendations for turning the described design into an operable service.

---

## 14. Terms you should know

| Term | Simple meaning |
|---|---|
| Agent | An application/runtime that uses an AI model and can execute tools. |
| Tool call | The agent asks its runtime to invoke an external function/API. |
| Egress | Traffic leaving the agent workload/host. |
| Gateway | A controlled service that receives and checks the request before forwarding it. |
| L4 | Transport/network socket layer: IPs, ports, TCP/UDP, connection creation. |
| L7 | Application layer: HTTP method, path, headers, body, MCP tool name/arguments. |
| eBPF | Linux kernel technology for running verified programs at selected kernel hooks. |
| cgroup v2 | Linux mechanism for grouping processes and applying resource/control policies. |
| SPIFFE ID | A standard identity name for a workload, often used in service-to-service identity. |
| PoP | Proof of Possession: cryptographic proof that the requester holds a specific private key. |
| `cnf` | Token field binding a credential to a confirmation/public key. |
| `jti` | Unique identifier for an issued token. |
| Nonce | A value intended to be used once, helping stop replay. |
| Replay attack | Resending a previously valid request/proof. |
| Taint | A server-side label tracking whether data came from untrusted or sensitive sources. |
| IFC | Information-flow control: rules governing how data of one sensitivity/provenance may be used or sent. |
| Canary | A synthetic marker used to detect attempted data leakage. |
| Honeypot sink | A decoy endpoint that receives suspicious traffic without calling the real destination. |
| Fail-closed | If a required check/service fails, deny traffic rather than allow it. |
| Revocation | Invalidating a credential, agent, or human's authority before its normal expiry. |
| KMS/HSM | Managed key service / hardware security module used to protect cryptographic keys. |
| Hash chain | Each audit record links to the digest of the previous record. |
| Merkle checkpoint | A compact cryptographic commitment to a set of records. |

---

## 15. A practical learning sequence

To understand the project in the same step-by-step way you learned Docker and Kubernetes, study it in this order:

1. **Agent basics:** understand model, agent runtime, tool connector, MCP, and API call.
2. **Network path:** understand process → socket → kernel → gateway → upstream service.
3. **Linux enforcement:** learn cgroups v2, eBPF, `connect4/6`, `sendmsg4/6`, `sock_create`, and egress packet hooks.
4. **TLS:** understand TLS 1.3 handshake, certificates, server authentication, and mTLS.
5. **Identity:** understand public/private keys, Ed25519 signatures, signed claims, issuer/audience/expiry, `cnf`, `jti`, and SPIFFE IDs.
6. **Request PoP:** understand how the method, path, gateway group, SHA-256 body digest, nonce, and timestamp are signed for each request.
7. **Replay defence:** understand why Redis `SET NX EX` is used and what happens when Redis fails.
8. **Gateway policy:** understand strict HTTP parsing, rate limiting, default-deny route matching, and action effects.
9. **Taint and approvals:** understand why reading untrusted and sensitive data changes what a later write/payment is allowed to do.
10. **Revocation:** understand how `aineb-ra`, heartbeat/epoch fencing, eBPF packet drops, and socket destruction cut off an agent.
11. **Audit:** understand HMAC, Ed25519 receipt signatures, hash chains, Merkle checkpoints, and external anchoring.
12. **Evidence review:** distinguish a UI simulation, a unit test, a single-host loopback test, a multi-host test, and a production security assessment.

## 16. Official technical references for the mechanisms

These references explain the underlying standards and Linux/network mechanisms. They do not prove that Costorah has implemented every one of them correctly.

- [TLS 1.3 — RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)
- [Ed25519 / EdDSA — RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html)
- [Redis `SET` command (`NX`, `EX`)](https://redis.io/docs/latest/commands/set/)
- [Envoy External Authorization (`ext_authz`)](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter)
- [Envoy External Processing (`ext_proc`)](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter)
- [SPIFFE concepts and SVIDs](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/)
- [SPIFFE Workload API](https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/)
- [Linux kernel BPF documentation](https://docs.kernel.org/bpf/)
- [Linux cgroup v2 documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html)

---

## 17. Final mental model

Remember these five layers:

1. **Human identity:** who authorised the agent to do the task?
2. **Agent identity:** which workload is making the request, and can it prove possession of its private key?
3. **Network containment:** can the agent reach only the AINEB gateway, or can it bypass the gateway?
4. **Action policy:** given the identity, route, data taint, risk state, and human approval, should this exact action be allowed?
5. **Evidence and revocation:** can the organisation prove what happened and stop the agent quickly if it becomes unsafe?

The intended result is not “the AI will never be tricked.” The intended result is:

**Even if the AI is tricked, it should not be able to reach an unapproved destination or perform an action that its verified identity and current policy do not permit.**

That is the central idea behind Costorah AINEB.
