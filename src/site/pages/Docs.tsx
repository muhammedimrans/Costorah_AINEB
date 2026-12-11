import React from 'react';
import { CONTACT_URL, REPO_URL, repoFile } from '../config';
import { Link } from '../router';
import { Card, H3, Inline, PageHead, Section, link } from '../ui';

const START = [
  { to: '/deploy#try', title: 'Quick start', text: 'Run the full checkpoint on your laptop with Docker and take the guided tour.' },
  { to: '/how-it-works', title: 'How it works', text: 'The pass, the four steps every request goes through, and the kill switch.' },
  { to: '/follow-a-request', title: 'Follow a request', text: 'Seven real requests from one agent, and the answer to each.' },
];

const GUIDES = [
  { path: 'aineb/deploy/compose/README.md', title: 'Laptop trial', text: 'Every trial command, the tour, the console and the admin tokens.' },
  { path: 'aineb/deploy/gcp/README.md', title: 'Google Cloud pilot', text: 'Two VMs, the firewall rules, Google sign-in for the console, costs and teardown.' },
  { path: 'docs/DEPLOY_CLOUDFLARE.md', title: 'Console on your own domain', text: 'Publish the console through a Cloudflare Tunnel, open to listed accounts only.' },
  { path: 'aineb/docs/management-api.md', title: 'Management API', text: 'Events, blocks, approvals, agents and people, releases, the host agent.' },
  { path: 'aineb/deploy/host/hostd.example.json', title: 'Host agent settings', text: 'An example configuration for aineb-hostd on an employee machine.' },
];

const API: [string, string][] = [
  ['GET /v1/health', 'Gateway health and counters'],
  ['GET /v1/events/stream', 'Every decision, live, as it happens'],
  ['GET /v1/agents · GET /v1/people', 'The agents seen, and the people they act for'],
  ['POST /v1/blocks', 'Block an agent or a person, for a while or until lifted'],
  ['GET /v1/approvals?status=pending', 'The approvals inbox'],
  ['POST /v1/approvals/{id}/approve', 'Approve with a person\'s signed approval'],
];

const DECISIONS: [string, string][] = [
  ['allow', 'let through'],
  ['deny', 'refused: no route, firewall, secret in the request, policy or the outside-content rule'],
  ['approval_required', "held for a person's approval"],
  ['unauthenticated', 'no valid pass, or not signed by its key'],
  ['blocked', "an administrator's block"],
  ['rate_limited', "over the agent's rate limit"],
  ['error', 'the gateway or something it depends on failed, so it refused'],
];

const GLOSSARY: [string, string][] = [
  ['Agent pass', 'A signed token, valid for five minutes at most, naming the agent, the person it works for, your company and the gateway.'],
  ['Proof of possession', 'The agent signs every request with the private key named on its pass, so a copied pass alone is useless.'],
  ['Revocation authority', 'Three nodes that keep the list of cancelled passes, agents and people, and push changes to every gateway.'],
  ['Fence', "A gateway that hasn't heard from the authority for a few seconds refuses all traffic until it catches up."],
  ['Outside content', 'Anything the agent read from beyond your company. After that, risky actions need a person to approve them.'],
  ['Approvals inbox', 'Where held actions wait. The person approves with their own key, for exactly that action.'],
  ['Audit log', 'A hash-chained record of every decision, with signed checkpoints that show nothing was changed later.'],
  ['Route', 'A destination agents may use, with what it does (read, write, money) and how strictly it is filtered.'],
];

const FAQ: [string, string][] = [
  ['Does it slow agents down?', 'About 5 milliseconds per request in our tests, for all the checks together.'],
  ['What if the gateway or the authority fails?', 'It refuses rather than lets traffic through. Run two or more gateways behind a load balancer; with connection retries in the agent, failovers in our tests lost fewer than 0.03% of requests.'],
  ['Does Costorah see our passwords?', 'No. People sign in with your own identity provider, and agents never get passwords or long-lived keys.'],
  ['Which agents does it work with?', 'Anything that makes HTTP requests: your own agents, MCP tool servers and hosted agent platforms. Your own agents sign each request with their key using the Rust client in the repository; platforms that use OAuth with DPoP connect with their own tokens.'],
  ['Can we keep our policy engine?', 'Yes. Use the built-in rules, or connect Open Policy Agent through the AuthZEN standard; in our tests a policy change took effect within 0.02 s.'],
  ['Is it open source?', 'Yes. The code, the test scripts and the raw results are on GitHub.'],
];

const RESULTS: [string, string][] = [
  ['24-hour run on Google Cloud with faults injected', '0 of 594,432 requests failed outside the fault windows (first four hours)'],
  ['Kill switch, one region', 'about 20 ms median from the click until the gateways refuse'],
  ['Gateway failover, draining first', '0.005% of requests failed'],
  ['Open Policy Agent through AuthZEN', '14 of 14 checks passed; a policy change took effect in 0.02 s'],
  ['Envoy in front of the gateway', '13 of 13 checks passed'],
  ['Tetragon on Google Kubernetes Engine', 'every bypass attempt stopped'],
  ['Agents accepting connections in (eBPF)', '13 of 13 checks passed'],
];

export const Docs: React.FC = () => (
  <>
    <PageHead kicker="Docs" title="Everything you need to run Costorah.">
      <p>Start with the trial, then use the guides and the reference when you set it up for real.</p>
    </PageHead>

    <Section>
      <div className="grid gap-4 md:grid-cols-3">
        {START.map((s, k) => (
          <Link
            key={s.to}
            to={s.to}
            className={`block rounded-[22px] p-[26px] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#141414] ${
              k === 0 ? 'bg-[#CFF26A] hover:bg-[#c3e85c]' : 'bg-white hover:bg-[#FAFAF8]'
            }`}
          >
            <H3>{s.title}</H3>
            <p className="mt-2 text-[#3D3C39]">{s.text}</p>
          </Link>
        ))}
      </div>
    </Section>

    <Section id="guides" title="Guides" intro="Step-by-step guides, kept with the code on GitHub so they always match the release you run.">
      <div className="grid gap-4 [grid-template-columns:repeat(auto-fit,minmax(260px,1fr))]">
        {GUIDES.map((g) => (
          <a
            key={g.path}
            href={repoFile(g.path)}
            className="block rounded-[22px] bg-white p-[26px] hover:bg-[#FAFAF8] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#141414]"
          >
            <p className="text-[18px] font-bold">{g.title}</p>
            <p className="mt-1.5 text-[#3D3C39]">{g.text}</p>
            <p className="mt-3 text-sm text-[#6B6A66]">{g.path}</p>
          </a>
        ))}
      </div>
    </Section>

    <Section id="api" title="Management API">
      <div className="grid gap-4 lg:grid-cols-[1.2fr_1fr]">
        <Card>
          <p className="text-[#3D3C39]">
            Each gateway has a management API on its admin port, under <Inline>/v1</Inline>. Send an admin token, or a read-only
            viewer token, as <Inline>Authorization: Bearer &lt;token&gt;</Inline>. Keep the admin port on a private network.
          </p>
          <dl className="mt-4 space-y-2">
            {API.map(([e, d]) => (
              <div key={e} className="rounded-2xl bg-[#F2F1EE] px-4 py-3">
                <dt>
                  <Inline>{e}</Inline>
                </dt>
                <dd className="mt-1 text-sm text-[#3D3C39]">{d}</dd>
              </div>
            ))}
          </dl>
          <a href={repoFile('aineb/docs/management-api.md')} className={`mt-4 inline-block ${link}`}>
            Full API reference
          </a>
        </Card>
        <Card tone="dark">
          <H3>Decisions you'll see</H3>
          <p className="mt-1 text-[#B9B8B3]">Every event carries one of these.</p>
          <dl className="mt-4 space-y-3">
            {DECISIONS.map(([k, v]) => (
              <div key={k}>
                <dt className="font-semibold text-[#CFF26A]">{k}</dt>
                <dd className="text-sm text-[#ECEBE7]">{v}</dd>
              </div>
            ))}
          </dl>
        </Card>
      </div>
    </Section>

    <Section id="glossary" title="Words we use">
      <dl className="grid gap-4 [grid-template-columns:repeat(auto-fit,minmax(280px,1fr))]">
        {GLOSSARY.map(([k, v]) => (
          <Card key={k}>
            <dt className="text-[18px] font-bold">{k}</dt>
            <dd className="mt-1.5 text-[#3D3C39]">{v}</dd>
          </Card>
        ))}
      </dl>
    </Section>

    <Section id="test-results" title="Test results" intro="Run on Google Cloud VMs and Google Kubernetes Engine in December 2026. The scripts and raw results are in the repository.">
      <Card>
        <dl className="divide-y divide-[#E4E3DF]">
          {RESULTS.map(([k, v]) => (
            <div key={k} className="grid gap-1 py-3 sm:grid-cols-[1fr_1.2fr] sm:gap-6">
              <dt className="font-semibold">{k}</dt>
              <dd className="text-[#3D3C39]">{v}</dd>
            </div>
          ))}
        </dl>
        <div className="mt-4 flex flex-wrap gap-x-6 gap-y-2">
          <a href={repoFile('aineb/docs/UPDATE_phase22_multivm.md')} className={link}>
            The full test report
          </a>
          <a href={`${REPO_URL}/tree/main/aineb/results`} className={link}>
            Raw results
          </a>
        </div>
      </Card>
    </Section>

    <Section id="faq" title="Questions">
      <div className="grid gap-4 md:grid-cols-2">
        {FAQ.map(([q, a]) => (
          <Card key={q}>
            <p className="text-[18px] font-bold">{q}</p>
            <p className="mt-1.5 text-[#3D3C39]">{a}</p>
          </Card>
        ))}
      </div>
      <Card tone="accent" className="mt-4 flex flex-wrap items-center justify-between gap-4">
        <p className="text-[18px] font-bold">Something not covered here?</p>
        <a href={CONTACT_URL} className="rounded-full bg-[#141414] px-[18px] py-2.5 font-semibold text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#141414]">
          Ask us
        </a>
      </Card>
    </Section>
  </>
);
