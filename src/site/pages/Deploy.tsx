import React from 'react';
import { CONTACT_URL, REPO_URL, repoFile } from '../config';
import { Link } from '../router';
import { Card, Code, H3, Inline, PageHead, Section, link } from '../ui';

const PATHS = [
  { id: 'try', name: 'Try it on your laptop', time: 'About 10 minutes', what: 'The whole checkpoint in Docker, with a guided tour and the console.', tone: 'accent' as const },
  { id: 'cloud', name: 'Pilot in Google Cloud', time: 'About 30 minutes, about $2 a day', what: 'Two VMs in their own network: the gateway with the console, and a test employee laptop.', tone: 'white' as const },
  { id: 'production', name: 'Production', time: 'Planned with your team', what: 'Gateways, a three-node authority and your identity provider, installed in the order trust flows.', tone: 'dark' as const },
];

const TOUR: [string, string][] = [
  ['Reads a file with its own pass', '200'],
  ['Uses a copied pass signed with another key', '401 BadPop'],
  ['Asks for a destination that is not listed', '404 no_route'],
  ['Reads an outside web page', '200'],
  ['Then tries to pay', '403 approval_required'],
  ['Pays again after Priya approves', '200'],
  ['Tries again after being cancelled', '401 RevokedAgent'],
];

const TRIAL_CMDS: [string, string][] = [
  ['./trial.sh up', 'Starts everything. The first run creates keys, secrets and the gateway settings.'],
  ['./trial.sh try', 'Runs the guided tour. Each run uses a fresh agent, so you can repeat it.'],
  ['./trial.sh console', 'Shows the console passwords (administrator and read-only).'],
  ['./trial.sh status', "Shows the containers and the gateway's health."],
  ['./trial.sh down', 'Stops everything. Keys, secrets and the audit log are kept.'],
  ['./trial.sh reset', 'Stops everything and deletes keys, secrets, the audit log and settings.'],
];

const PROD: { title: string; why: string; cmd: string; note?: string }[] = [
  {
    title: 'Build the binaries',
    why: 'One Rust workspace builds the gateway, the revocation authority, the identity service and the operator tools.',
    cmd: 'cd aineb && cargo build --release',
  },
  {
    title: 'Create keys and secrets',
    why: 'The audit key, MAC keys and admin token stay on the gateway host; each signing role gets its own Ed25519 key.',
    cmd: 'aineb-tool init-secrets /etc/aineb/secrets\naineb-tool keygen   # identity service, revocation authority, release key',
    note: 'Keys are files today. For production, keep them in an HSM or a cloud KMS.',
  },
  {
    title: 'Start the revocation authority on three nodes',
    why: 'Cancellations are committed by a majority, so losing one node loses nothing. With threshold signing, any two of three sign together and no node holds the whole key.',
    cmd: 'aineb-tool frost-split --key ra.sk --out shares/\naineb-ra --frost-share shares/share-1.json --cluster-key-file cluster.key --node-id 1 \\\n  --dir /var/lib/aineb-ra --rpc-listen 10.0.0.6:7100 --listen 10.0.0.6:7000 \\\n  --peers "2=10.0.0.16:7100,3=10.0.0.26:7100"',
    note: 'Repeat on nodes 2 and 3, each with its own share. The nodes need NTP.',
  },
  {
    title: 'Connect your identity provider',
    why: 'The identity service trusts your sign-in (Microsoft Entra ID, Google, Okta) and your SPIFFE domain, and holds the grants that say which person may run which agent.',
    cmd: 'aineb-idsvc /etc/aineb/idsvc.json',
    note: 'With Shared Signals turned on, disabling an account at your identity provider also cancels that person\'s live agents.',
  },
  {
    title: 'Run Redis and the web application firewall next to the gateways',
    why: 'Gateways share one store of used one-time numbers, so a request accepted by one cannot be replayed to another.',
    cmd: 'redis-server --requirepass "$REDIS_PASSWORD"\nwaf/build.sh && waf/aineb-waf -listen 127.0.0.1:8099',
  },
  {
    title: 'Configure and start the gateway',
    why: 'Every route is closed until you list it. Each route says what it does (read, write, money), what counts as outside content, and how strictly the firewall applies.',
    cmd: 'cp gateway.example.json gateway.json   # then edit routes, keys and the authority addresses\naineb-gateway gateway.json',
  },
  {
    title: 'Confine the agents',
    why: 'Make the gateway the only place an agent can reach: without root using aineb-run, with root using the eBPF policy, and in Kubernetes with Tetragon.',
    cmd: 'aineb-run --gateway 10.0.0.5:8443 --port 8443 --rw /srv/agent/work -- python agent.py',
    note: 'aineb-run needs Linux 6.7 or later and no admin rights.',
  },
  {
    title: 'Check every change before it ships',
    why: 'The scanner finds settings that silently let traffic through in Envoy, APISIX, Istio and Costorah configs. Releases are signed, switched at once, and rolled back automatically if health checks fail.',
    cmd: 'aineb-scan check --sarif --strict ./config > scan.sarif\naineb-deploy sign --sk release.sk --dir bundle --version 42',
  },
  {
    title: 'Find agents that go around it, and keep testing',
    why: 'Discovery looks for agents talking straight to AI services. A test identity runs every known attack on a schedule and raises an alert if any gets through.',
    cmd: 'aineb-discover flows --format zeek --input conn.log --dns dns.log --ssl ssl.log --gateway 10.0.0.5 --out flows.json\naineb-attack attack.json --rounds 0 --interval 60 --alert-file /var/log/aineb-alerts.jsonl',
  },
];

const OPS: [string, string][] = [
  ['Cancel an agent, a person or one pass', 'The kill switch in the console, or POST /revoke to any authority node.'],
  ['Approve a risky action', "The approvals inbox in the console; the person's key signs exactly that action."],
  ['Move a route from watching to blocking', 'Read what would have been blocked in the audit log, then ship the stricter setting as a signed release.'],
  ['Require post-quantum key exchange', 'Once the metrics show no classical handshakes, switch the gateway to hybrid-only.'],
  ['Prove what happened', 'Export the audit log and check its chain and signed checkpoints with the audit public key.'],
  ['Undo a bad release', 'aineb-deploy rollback re-checks the previous release before restoring it.'],
];

export const Deploy: React.FC = () => (
  <>
    <PageHead kicker="Deploy" title="Start on a laptop. Grow into your cloud.">
      <p>
        The same software runs everywhere: try the full checkpoint on one machine, run a pilot in your own cloud account, then
        roll it out to your agents.
      </p>
    </PageHead>

    <Section>
      <div className="grid gap-4 md:grid-cols-3">
        {PATHS.map((p) => (
          <Card key={p.id} tone={p.tone} className="flex flex-col">
            <H3>{p.name}</H3>
            <p className={`mt-1 text-sm font-semibold ${p.tone === 'dark' ? 'text-[#B9B8B3]' : 'text-[#3D3C39]'}`}>{p.time}</p>
            <p className={`mt-3 ${p.tone === 'dark' ? 'text-[#ECEBE7]' : ''}`}>{p.what}</p>
            <span className="flex-1" />
            <Link
              to={`/deploy#${p.id}`}
              className={`mt-5 self-start rounded font-semibold underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 ${
                p.tone === 'dark' ? 'focus-visible:outline-white' : 'focus-visible:outline-[#141414]'
              }`}
            >
              See the steps
            </Link>
          </Card>
        ))}
      </div>
    </Section>

    <Section id="try" title="Try it on your laptop" intro="You need Docker with Compose v2 and about 1 GB of free memory. Nothing is exposed beyond your own machine.">
      <div className="grid gap-4 lg:grid-cols-[1.15fr_1fr]">
        <Card>
          <H3>1. Get the code and start it</H3>
          <Code text={`git clone ${REPO_URL}.git\ncd Costorah_AINEB/aineb/deploy/compose\n./trial.sh up`} />
          <H3 className="mt-6">2. Run the guided tour</H3>
          <Code text="./trial.sh try" />
          <H3 className="mt-6">3. Open the console</H3>
          <p className="mt-2 text-[#3D3C39]">
            Go to <Inline>http://127.0.0.1:8080</Inline> and sign in with the password from <Inline>./trial.sh console</Inline>.
            Run the tour again with the console open to watch requests arrive and the payment wait for approval.
          </p>
        </Card>
        <Card tone="chip">
          <H3>What the tour should show</H3>
          <ol className="mt-4 space-y-2">
            {TOUR.map(([what, ans], k) => (
              <li key={what} className="flex items-start justify-between gap-3 rounded-2xl bg-white px-4 py-2.5">
                <span>
                  <span className="mr-2 text-sm font-bold text-[#6B6A66]">{k + 1}</span>
                  {what}
                </span>
                <span className="shrink-0 font-semibold">{ans}</span>
              </li>
            ))}
          </ol>
          <p className="mt-4">
            It ends with "7 passed, 0 failed".{' '}
            <Link to="/follow-a-request" className={link}>
              What each answer means
            </Link>
          </p>
        </Card>
      </div>
      <Card className="mt-4">
        <H3>Trial commands</H3>
        <dl className="mt-4 grid gap-x-6 gap-y-3 sm:grid-cols-[auto_1fr]">
          {TRIAL_CMDS.map(([c, d]) => (
            <React.Fragment key={c}>
              <dt>
                <Inline>{c}</Inline>
              </dt>
              <dd className="text-[#3D3C39]">{d}</dd>
            </React.Fragment>
          ))}
        </dl>
      </Card>
    </Section>

    <Section
      id="cloud"
      title="Pilot in Google Cloud"
      intro="A script creates two VMs in their own network: aineb-gw runs the gateway, the authority, the firewall and the console; aineb-laptop plays an employee's machine with the host agent."
    >
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <H3>Create it</H3>
          <p className="mt-2 text-[#3D3C39]">From the repository, with gcloud signed in to your project:</p>
          <Code text={'cd Costorah_AINEB/aineb/deploy/gcp\nPROJECT=my-project BRANCH=main ./create.sh\nPROJECT=my-project ./status.sh'} />
          <p className="mt-3 text-[#3D3C39]">
            Setup takes 20 to 30 minutes. <Inline>./teardown.sh</Inline> removes everything.
          </p>
        </Card>
        <Card tone="chip">
          <H3>What's open</H3>
          <ul className="mt-3 space-y-2 text-[#3D3C39]">
            <li>The console and dashboards only through Google's Identity-Aware Proxy, or a Cloudflare Tunnel if you add one.</li>
            <li>The agent port only inside the network, unless you turn on the rule for outside agents.</li>
            <li>The gateway's admin API, the authority and the metrics stay on the VM itself.</li>
            <li>About $61 a month while both VMs run; a few dollars a month when stopped.</li>
          </ul>
          <a href={repoFile('aineb/deploy/gcp/README.md')} className={`mt-4 inline-block ${link}`}>
            Google Cloud guide on GitHub
          </a>
        </Card>
      </div>
    </Section>

    <Section
      id="production"
      title="Production"
      intro="Install in the order trust flows: the authority first, the agents last. These are the real commands; we'll help you plan the rollout."
    >
      <ol className="space-y-3">
        {PROD.map((s, k) => (
          <li key={s.title}>
            <Card>
              <div className="flex gap-4">
                <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-[#CFF26A] text-sm font-bold">
                  {k + 1}
                </span>
                <div className="min-w-0 flex-1">
                  <H3 className="text-[20px]">{s.title}</H3>
                  <p className="mt-1 max-w-[52em] text-[#3D3C39]">{s.why}</p>
                  <Code text={s.cmd} />
                  {s.note && <p className="mt-2 text-sm text-[#6B6A66]">{s.note}</p>}
                </div>
              </div>
            </Card>
          </li>
        ))}
      </ol>
    </Section>

    <Section id="operate" title="Running it day to day">
      <div className="grid gap-4 [grid-template-columns:repeat(auto-fit,minmax(280px,1fr))]">
        {OPS.map(([what, how]) => (
          <Card key={what}>
            <p className="text-[18px] font-bold">{what}</p>
            <p className="mt-1.5 text-[#3D3C39]">{how}</p>
          </Card>
        ))}
      </div>
      <Card tone="dark" className="mt-4 flex flex-wrap items-center justify-between gap-4">
        <div>
          <H3>Planning a rollout?</H3>
          <p className="mt-1 text-[#B9B8B3]">Tell us how your agents run today and we'll map out the pilot with you.</p>
        </div>
        <a href={CONTACT_URL} className="inline-flex items-center justify-center rounded-full bg-[#CFF26A] px-[18px] py-2.5 font-semibold text-[#141414] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white">
          Book a demo
        </a>
      </Card>
    </Section>
  </>
);
