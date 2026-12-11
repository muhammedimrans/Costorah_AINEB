import React from 'react';
import { CONTACT_URL } from '../config';
import { Link } from '../router';
import { Card, H3, PageHead, Section, btnDark, btnLight, link } from '../ui';

/** The checks, grouped under the four steps the home page names. Wording follows the gateway's real pipeline. */
const GROUPS: { step: string; sum: string; checks: [string, string][] }[] = [
  {
    step: 'Show the pass',
    sum: 'Who is asking, and can they prove it?',
    checks: [
      ['Private line', 'TLS 1.3 with post-quantum key exchange. Older, weaker versions are refused.'],
      ['Well-formed request', 'Requests shaped to confuse one program into reading them differently from another are refused.'],
      ['Genuine pass', 'Signed by your identity service, for your company and this gateway, and at most five minutes old.'],
      ['Proof of possession', "The agent signs this exact request with the key named on its pass. A copied pass without the key fails."],
      ['Not a replay', 'Each request carries a one-time number that every gateway remembers, so an exact copy is refused anywhere.'],
    ],
  },
  {
    step: "Check it isn't revoked",
    sum: 'Has anyone cancelled this agent, this person or this pass?',
    checks: [
      ['Up to date', 'A gateway that has lost touch with the revocation authority for more than a few seconds refuses everything until it catches up.'],
      ['Live cancellation list', 'The pass, the agent and the person are looked up on the list your administrators control.'],
      ['One identity per connection', 'Each open connection belongs to one agent and one person, so cancelling either cuts it at once.'],
    ],
  },
  {
    step: 'Ask your policy',
    sum: 'Is this action allowed, for this person, right now?',
    checks: [
      ['Rate limit', 'An agent sending far more requests than allowed is slowed down.'],
      ['Listed destinations only', 'Every route is closed unless you open it. Anything else gets "not found".'],
      ['Attack filter', 'A web application firewall checks for known attack patterns, per route: off, watch or block.'],
      ['Tools and helpers', 'Only approved MCP tools with allowed settings, unchanged since approval. A helper agent only gets the narrower rights it was handed.'],
      ['Your rules', 'Your policy engine (built in, or Open Policy Agent) is asked. If it cannot answer, the answer is no.'],
      ['Secrets stay in', 'Passwords and keys about to leave in a request are blocked, removed or flagged.'],
      ['A person decides', 'After an agent has read outside content, payments and irreversible actions wait for a person to approve.'],
    ],
  },
  {
    step: 'Write it down',
    sum: 'Send it on, look at the answer, keep a record.',
    checks: [
      ['Forward with a signed note', 'Your system receives the request with a signed note naming the agent and the person it acts for.'],
      ['Read the answer', 'Planted instructions or secrets in the reply mark the agent as having read untrusted content.'],
      ['Sealed record', 'Every decision, allowed or refused, goes into a hash-chained log with signed checkpoints.'],
    ],
  },
];

const PASS_FIELDS: [string, string][] = [
  ['Agent', 'invoice-bot-7'],
  ['Works for', 'priya@acme.example'],
  ['Company', 'acme'],
  ['Valid at', 'gateway eu-1'],
  ['Expires', 'in 5 minutes'],
  ['Agent key', 'ed25519 · 9f3c…a41b'],
];

export const HowItWorks: React.FC = () => (
  <>
    <PageHead kicker="How it works" title="One checkpoint between your AI agents and everything they touch.">
      <p>
        Agents don't get passwords or long-lived API keys. Each one gets a short pass that names the person it works for, and
        every request goes through the gateway, which answers four questions before anything reaches your systems. It adds about
        5 milliseconds.
      </p>
    </PageHead>

    <Section>
      <div className="grid gap-4 lg:grid-cols-[1.1fr_1fr]">
        <Card>
          <H3>The pass</H3>
          <p className="mt-2 text-[#3D3C39]">
            When a person starts an agent, your identity service issues it a pass. The person signs in once with the account they
            already have (Google, Microsoft Entra ID, or any OpenID Connect provider); machines can get theirs from SPIFFE.
          </p>
          <ul className="mt-4 space-y-2 text-[#3D3C39]">
            <li>
              <strong className="text-[#141414]">Short-lived.</strong> Five minutes at most, renewed quietly while the agent works.
            </li>
            <li>
              <strong className="text-[#141414]">Bound to a key.</strong> Only the agent holds the private key named on the pass, so
              a stolen pass is useless.
            </li>
            <li>
              <strong className="text-[#141414]">Tied to a person.</strong> Every request can be traced to the human who is
              responsible for it.
            </li>
          </ul>
        </Card>
        <Card tone="dark" className="flex flex-col justify-center">
          <div className="rounded-[18px] bg-white p-5 text-[#141414]" aria-label="Example pass">
            <div className="flex items-center justify-between">
              <span className="font-bold">Agent pass</span>
              <span className="rounded-full bg-[#CFF26A] px-3 py-1 text-xs font-bold">Signed</span>
            </div>
            <dl className="mt-4 grid grid-cols-[auto_1fr] gap-x-5 gap-y-2 text-sm">
              {PASS_FIELDS.map(([k, v]) => (
                <React.Fragment key={k}>
                  <dt className="text-[#6B6A66]">{k}</dt>
                  <dd className="font-semibold">{v}</dd>
                </React.Fragment>
              ))}
            </dl>
          </div>
          <p className="mt-4 text-sm text-[#B9B8B3]">An example. The real pass is a signed token the agent sends with each request.</p>
        </Card>
      </div>
    </Section>

    <Section
      id="checks"
      title="Every request, checked in four steps"
      intro="The gateway runs these checks in order. The first one that fails decides the answer, and the refusal is recorded like everything else."
    >
      <ol className="grid gap-4 md:grid-cols-2">
        {GROUPS.map((g, i) => (
          <li key={g.step}>
            <Card className="h-full">
              <div className="flex items-baseline gap-3">
                <span className="text-[15px] font-bold text-[#6B6A66]">{i + 1}</span>
                <div>
                  <H3>{g.step}</H3>
                  <p className="mt-1 text-[#6B6A66]">{g.sum}</p>
                </div>
              </div>
              <ul className="mt-4 space-y-2">
                {g.checks.map(([t, d]) => (
                  <li key={t} className="rounded-2xl bg-[#F2F1EE] px-4 py-3">
                    <p className="font-semibold">{t}</p>
                    <p className="mt-0.5 text-sm text-[#3D3C39]">{d}</p>
                  </li>
                ))}
              </ul>
            </Card>
          </li>
        ))}
      </ol>
      <p className="mt-5">
        <Link to="/follow-a-request" className={link}>
          Follow a real request through these steps
        </Link>
      </p>
    </Section>

    <Section title="When something goes wrong">
      <div className="grid gap-4 [grid-template-columns:repeat(auto-fit,minmax(280px,1fr))]">
        <Card className="flex flex-col" style={{ background: 'linear-gradient(160deg, #FF9F5A 0%, #FFD36B 48%, #CFF26A 100%)' }}>
          <H3>Kill switch</H3>
          <p className="mt-2">
            Cancel one pass, one agent, or everything a person's agents can do. Open connections are cut, and every gateway refuses
            the next request.
          </p>
          <span className="flex-1" />
          <p className="mt-6 text-[44px] font-bold leading-none tracking-[-1.5px]">20 ms</p>
          <p className="mt-1.5 text-sm">median in one region; about 0.15 s across zones</p>
        </Card>
        <Card>
          <H3>An agent reads something sneaky</H3>
          <p className="mt-2 text-[#3D3C39]">
            A web page or email can hide instructions for the agent. Once an agent has read outside content, the gateway treats it
            as possibly misled: payments, deletes and other irreversible actions wait for the person's approval, signed on their
            phone for exactly that action.
          </p>
        </Card>
        <Card>
          <H3>The authority goes down</H3>
          <p className="mt-2 text-[#3D3C39]">
            Cancellations are kept by three authority nodes and committed by a majority, so losing one loses nothing. With
            threshold signing, no single node holds the signing key. A gateway that can't reach them refuses traffic instead of
            guessing.
          </p>
        </Card>
      </div>
    </Section>

    <Section title="No way around it" intro="A checkpoint only helps if agents can't skip it. Costorah closes the side doors on the machines agents run on.">
      <div className="grid gap-4 [grid-template-columns:repeat(auto-fit,minmax(260px,1fr))]">
        <Card>
          <H3>On laptops and servers</H3>
          <p className="mt-2 text-[#3D3C39]">
            <strong>aineb-run</strong> starts an agent in its own network space, with Linux Landlock and seccomp limits, so the
            gateway is the only place it can reach. It needs no admin rights.
          </p>
        </Card>
        <Card>
          <H3>In the kernel</H3>
          <p className="mt-2 text-[#3D3C39]">
            For agents you can't wrap, an eBPF policy refuses any connection that doesn't go to the gateway, and stops them
            accepting connections in.
          </p>
        </Card>
        <Card>
          <H3>In Kubernetes</H3>
          <p className="mt-2 text-[#3D3C39]">
            Tetragon policies stop an agent's process the moment it connects anywhere but the gateway or reads credentials it shouldn't.
          </p>
        </Card>
        <Card>
          <H3>Finding the rest</H3>
          <p className="mt-2 text-[#3D3C39]">
            Discovery looks through network logs and hosts for agents talking straight to AI services or tool servers set up
            outside the gateway.
          </p>
        </Card>
      </div>
    </Section>

    <Section>
      <div className="grid gap-4 lg:grid-cols-[1fr_1fr]">
        <Card tone="dark">
          <H3>A record you can prove</H3>
          <p className="mt-2 text-[#B9B8B3]">
            Each entry is chained to the one before it, and signed checkpoints are published to a witnessed log. Anyone with the
            public key can check that nothing was removed or rewritten later. Your system also receives a signed note with each
            request, naming the agent and the person.
          </p>
        </Card>
        <Card tone="accent" className="flex flex-col">
          <H3>See it on your own machine</H3>
          <p className="mt-2">The whole checkpoint runs on a laptop with Docker in about ten minutes, with a guided tour.</p>
          <span className="flex-1" />
          <div className="mt-5 flex flex-wrap gap-2.5">
            <Link to="/deploy#try" className={btnDark}>
              Run it yourself
            </Link>
            <a href={CONTACT_URL} className={btnLight}>
              Book a demo
            </a>
          </div>
        </Card>
      </div>
    </Section>
  </>
);
