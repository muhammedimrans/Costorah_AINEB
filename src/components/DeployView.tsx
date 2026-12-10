import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';

interface Step {
  title: string;
  why: string;
  cmd: string;
  note?: string;
}

// From phase17/aineb-token.zip README.md, gateway.example.json and the binaries' usage text.
const STEPS: Step[] = [
  {
    title: 'Build the binaries',
    why: 'One Rust workspace builds the gateway, the revocation authority, the identity service and the operator tools.',
    cmd: 'cargo build --release\nls target/release/aineb-{gateway,ra,idsvc,tool,scan,deploy,attack,run}',
    note: 'Built and tested with Rust 1.97 on Linux 6.18.',
  },
  {
    title: 'Create keys and secrets',
    why: 'The audit key, MAC keys, canary key and admin token stay on the gateway host; each signing role gets its own Ed25519 key.',
    cmd: 'aineb-tool init-secrets /etc/aineb/secrets\naineb-tool keygen   # identity service, revocation authority, release key',
    note: 'Keys are files today. Put them in an HSM or KMS for production.',
  },
  {
    title: 'Start the revocation authority (3 nodes)',
    why: 'Revocations are committed by a majority, so losing one node loses nothing. With threshold signing no node holds the authority key: any two of three sign together, and gateways still see one ordinary Ed25519 key.',
    cmd: 'aineb-tool frost-split --key ra.sk --out shares/   # or frost-dkg: the key never exists in one place\naineb-ra --frost-share shares/share-1.json --cluster-key-file cluster.key --node-id 1 --dir /var/lib/aineb-ra \\\n  --rpc-listen 10.0.0.6:7100 --listen 10.0.0.6:7000 \\\n  --peers "2=10.0.0.16:7100,3=10.0.0.26:7100"',
    note: 'Repeat with node ids 2 and 3, each with its own share. Nodes need NTP: heartbeats compare wall clocks. Without --frost-share a node runs as in phase 13 (shared --key).',
  },
  {
    title: 'Start the identity service',
    why: 'It trusts your OIDC issuers (Entra ID, Okta) and your SPIFFE trust domain, and holds the grants saying which human may delegate to which agent.',
    cmd: 'aineb-idsvc /etc/aineb/idsvc.json\n# human_issuers: [{ name: "entra", issuer, audience, algs: ["RS256"], keys, subject_claim, required_scope: "agent.delegate" }]\n# spiffe: { trust_domain: "acme.example", audience, bundle }\n# grants: [{ issuer, subject, agent, tenant, policy_class, net_class, risk }]\n# lifecycle.ssf: { transmitters: [{ issuer, audience, keys, human_issuer: "entra" }], push_token_file, ra_admin, state_dir }',
    note: 'With lifecycle.ssf, register https://<idsvc>/ssf/events as the push endpoint on your identity provider: disabled accounts and ended sessions then revoke live agent credentials.',
  },
  {
    title: 'Run Redis and the WAF next to the gateways',
    why: 'Replicas of one gateway must share one nonce store, or a request accepted by one can be replayed to another. The WAF sidecar listens on loopback only.',
    cmd: 'redis-server --requirepass "$REDIS_PASSWORD"\nwaf/build.sh && waf/aineb-waf -listen 127.0.0.1:8099',
  },
  {
    title: 'Configure and start the gateway',
    why: 'Routes are default deny. Each route declares its effect (read, write, money), its taint labels and its WAF mode.',
    cmd: 'cp gateway.example.json gateway.json\n# service_keys, revocation.ra_addrs + stale_ms (<= 5000), nonce_store: redis,\n# tls (kx: hybrid_preferred), waf: { addr, default_mode: "monitor" }, routes\n# route_policies: { "/mcp": { mcp: { tools: { read_file: { args: ... } } }, dlp: "block" } }\n# txn, pdp (cedar | authzen), delegation, tlog: { log_url, witnesses }\n# classifier: { mode: "http", url: "http://127.0.0.1:8098/classify", model_sha256 }\n# platform: { issuers: [{ issuer, audience, dpop: "required", agents: { <client id>: { agent, sponsor, tools } } }] }\n#   and allow_tiers: ["dpop"] on each route platform agents may use\naineb-clf serve --model models/injection-clf-v1.bin --sha256 <model hash> --listen 127.0.0.1:8098 &\naineb-gateway gateway.json',
  },
  {
    title: 'Confine the agents',
    why: 'Without root: aineb-run starts the agent in its own network namespace with Landlock and seccomp, so the gateway is the only thing it can reach. With root: a cgroup eBPF policy does the same for agents you cannot relaunch.',
    cmd: 'aineb-run --gateway 10.0.0.5:8443 --port 8443 --rw /srv/agent/work -- python agent.py\n# with root, instead:\ncd kernel-bypass && sh build.sh\nsudo ./loader attach agent_policy.bpf.o /mnt/cg2 c4t,c6t,s4t,s6t,sct allow.txt',
    note: 'aineb-run is tested (Linux 6.7+, as an unprivileged user). The eBPF path and Tetragon policies (aineb-tool tetragon-policy) are lab-tested only. See the final lab step.',
  },
  {
    title: 'Check every change before it ships',
    why: 'The scanner finds the six silent fail-opens in Envoy, APISIX, Istio and AINEB configs; releases are signed and switched atomically with automatic rollback.',
    cmd: 'aineb-scan check --sarif --strict ./config > scan.sarif\naineb-deploy sign --sk release.sk --dir bundle --version 42\naineb-deploy apply --pubkey <hex> --root /etc/envoy/rds --bundle bundle --health "curl -fs localhost:9901/ready"',
  },
  {
    title: 'Find the agents that go around it',
    why: 'AINEB only governs traffic sent to it. Discovery looks for agents talking straight to LLM APIs and for MCP servers configured outside the gateway, then joins that with your agent registry.',
    cmd: 'aineb-discover flows --format zeek --input conn.log --dns dns.log --ssl ssl.log --gateway 10.0.0.5 --out flows.json\naineb-discover host --gateway 10.0.0.5:8443 --out host.json   # on each agent host (root sees every namespace)\naineb-discover configs --root /home --gateway-host gw.acme.example\naineb-discover inventory --registry entra-agents.json --seen seen.json --flows flows.json --host host.json',
    note: 'Exit status 3 means findings. seen.json comes from GET /agents/seen on the gateway admin port.',
  },
  {
    title: 'Attack your own staging, all the time',
    why: 'A canary identity runs every known attack each round. Any allow raises an alert, and a gateway that is down is never reported as safe.',
    cmd: 'aineb-attack attack.json --rounds 0 --interval 60 \\\n  --alert-file /var/log/aineb-alerts.jsonl --on-alert "notify-oncall"',
  },
];

const OPS = [
  { what: 'Revoke an agent, a human or one credential', how: 'POST /revoke to any authority node: open connections are cut in milliseconds.' },
  { what: 'Rotate the identity service key', how: 'Add the new kid to service_keys, switch the signer, remove the old kid after 300 s.' },
  { what: 'Move a route from monitor to enforce', how: 'Read the would_block records in the audit log, add exclusions, ship the new mode as a signed release.' },
  { what: 'Require post-quantum key exchange', how: 'When /metrics shows no classical handshakes, set tls.kx to hybrid_required.' },
  { what: 'Prove what happened', how: 'GET /audit/export and verify the hash chain and the signed checkpoints with the audit public key; the anchors in the transparency log show it was not rewritten later.' },
  { what: 'Approve a changed MCP tool', how: 'GET /mcp/pins on the admin port, review the new definition, then POST /mcp/pins/approve with its exact hash.' },
  { what: 'Give a sub-agent less power', how: 'aineb-tool biscuit-delegate --token <biscuit> --root-pub <hex> --holder-sk orch.sk --sub <sub-agent key> --name helper --tools read_file --ops GET --ttl 600: offline, signed with the orchestrator\'s own key.' },
  { what: 'Undo a bad release', how: 'aineb-deploy rollback: the previous release is re-verified before it is restored.' },
];

function Cmd({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="relative">
      <pre className="whitespace-pre-wrap break-all rounded-lg border border-line bg-[#12101c] p-3 pr-11 text-[12.5px] leading-relaxed text-[#c9c3da]">{text}</pre>
      <button
        type="button"
        aria-label={done ? 'Copied' : 'Copy commands'}
        onClick={() => {
          navigator.clipboard?.writeText(text).then(() => {
            setDone(true);
            setTimeout(() => setDone(false), 1500);
          });
        }}
        className="absolute right-2 top-2 grid h-7 w-7 place-items-center rounded-md border border-line bg-ink-2 text-quiet hover:text-paper cursor-pointer focus-visible:outline-2 focus-visible:outline-tether"
      >
        {done ? <Check className="w-3.5 h-3.5 text-tether" /> : <Copy className="w-3.5 h-3.5" />}
      </button>
    </div>
  );
}

export const DeployView: React.FC = () => (
  <div className="space-y-10">
    <header className="max-w-3xl">
      <h1 className="font-display text-3xl sm:text-4xl font-semibold tracking-[-0.02em] text-paper" style={{ textWrap: 'balance' }}>
        Install it in the order the trust flows: authority first, agents last.
      </h1>
      <p className="mt-3 text-[15px] leading-relaxed text-quiet max-w-2xl">
        Commands are the real ones from the reference implementation. Everything here was run on one host; the multi-host and identity-tenant runs are the final lab step.
      </p>
    </header>

    <ol className="relative space-y-6 border-l border-line pl-6 max-w-4xl">
      {STEPS.map((s, i) => (
        <li key={s.title} className="relative">
          <span className="absolute -left-[37px] top-0 grid h-6 w-6 place-items-center rounded-full border border-tether/60 bg-ink text-[12px] font-semibold text-tether">{i + 1}</span>
          <h2 className="font-display text-lg font-semibold text-paper">{s.title}</h2>
          <p className="mt-1 mb-2 text-[14px] leading-relaxed text-[#d7d2e5] max-w-2xl">{s.why}</p>
          <Cmd text={s.cmd} />
          {s.note && <p className="mt-1.5 text-[12.5px] text-signal">{s.note}</p>}
        </li>
      ))}
    </ol>

    <section className="max-w-4xl">
      <h2 className="font-display text-xl font-semibold text-paper">Day-to-day operations</h2>
      <dl className="mt-3 divide-y divide-line border-y border-line">
        {OPS.map((o) => (
          <div key={o.what} className="grid grid-cols-1 sm:grid-cols-[260px_1fr] gap-1 sm:gap-6 py-3">
            <dt className="text-[14px] font-medium text-paper">{o.what}</dt>
            <dd className="text-[14px] text-[#d7d2e5]">{o.how}</dd>
          </div>
        ))}
      </dl>
    </section>

    <section className="max-w-4xl grid grid-cols-1 md:grid-cols-2 gap-6">
      <div>
        <h2 className="font-display text-xl font-semibold text-paper">What this design gets right</h2>
        <ul className="mt-3 space-y-2 text-[14px] text-[#d7d2e5] list-disc pl-4 marker:text-tether">
          <li>Every request proves who sent it, for which human, to which gateway, once.</li>
          <li>Revocation reaches open connections, and a cut-off gateway refuses instead of guessing.</li>
          <li>Every failure path tested so far ends in a refusal or a 503, never a silent allow.</li>
          <li>Standard building blocks: TLS 1.3, OIDC, SPIFFE, Raft, OWASP CRS, eBPF.</li>
        </ul>
      </div>
      <div>
        <h2 className="font-display text-xl font-semibold text-paper">What it costs, and what is not done</h2>
        <ul className="mt-3 space-y-2 text-[14px] text-[#d7d2e5] list-disc pl-4 marker:text-signal">
          <li>More moving parts: authority cluster, Redis, identity service, WAF sidecar.</li>
          <li>Agents must sign every request, so they need the client library or a sidecar.</li>
          <li>Keys in files; no HSM, no threshold signing on the authority yet.</li>
          <li>Measured on one host over loopback; real tenants, multi-host and a soak test are next.</li>
        </ul>
      </div>
    </section>
  </div>
);
