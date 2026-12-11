import React, { useState } from 'react';
import { Link } from '../router';
import { Card, Code, H3, PageHead, Section, focus, link } from '../ui';

type State = 'pass' | 'refuse' | 'hold' | 'skip' | 'record';

const STEPS = ['Show the pass', "Check it isn't revoked", 'Ask your policy', 'Write it down'];

const LOOK: Record<State, { bg: string; fg: string; word: string }> = {
  pass: { bg: '#CFF26A', fg: '#141414', word: 'Passed' },
  refuse: { bg: '#F28A2E', fg: '#141414', word: 'Refused' },
  hold: { bg: '#FFD36B', fg: '#141414', word: 'Waiting for a person' },
  skip: { bg: '#F2F1EE', fg: '#6B6A66', word: 'Not reached' },
  record: { bg: '#141414', fg: '#FFFFFF', word: 'Recorded' },
};

interface Moment {
  title: string;
  method: 'GET' | 'POST';
  path: string;
  body?: string;
  signedBy: string;
  states: [State, State, State, State];
  /** the check that decided, shown under its step */
  decided?: string;
  code: number;
  answer: string;
  tone: State;
  what: string;
  after?: string;
}

// The trial's guided tour (aineb/deploy/compose/try.sh): real requests, and the answers the gateway really gives.
const MOMENTS: Moment[] = [
  {
    title: 'An ordinary request',
    method: 'GET',
    path: '/files/report',
    signedBy: "the agent's own key",
    states: ['pass', 'pass', 'pass', 'pass'],
    code: 200,
    answer: 'OK',
    tone: 'pass',
    what: "Priya's agent asks for a report. Its pass is genuine, it signed this exact request with its own key, nobody has cancelled it, and the document store is on the list. The request goes through with a signed note naming the agent and Priya.",
  },
  {
    title: 'A stolen pass',
    method: 'GET',
    path: '/files/report',
    signedBy: "someone else's key",
    states: ['refuse', 'skip', 'skip', 'record'],
    decided: 'Proof of possession',
    code: 401,
    answer: 'BadPop',
    tone: 'refuse',
    what: 'An attacker copied the pass and sends the same request. The pass looks fine, but the request is signed with a key that is not the one named on it, so the gateway refuses it at the first step.',
  },
  {
    title: "A place that isn't on the list",
    method: 'GET',
    path: '/admin/users',
    signedBy: "the agent's own key",
    states: ['pass', 'pass', 'refuse', 'record'],
    decided: 'Listed destinations only',
    code: 404,
    answer: 'no_route',
    tone: 'refuse',
    what: 'The agent tries to open the user admin page. It is a real agent with a valid pass, but nobody opened that route for agents. Everything is closed unless you open it, so it gets "not found".',
  },
  {
    title: 'Reading an outside page',
    method: 'GET',
    path: '/web/news',
    signedBy: "the agent's own key",
    states: ['pass', 'pass', 'pass', 'pass'],
    code: 200,
    answer: 'OK',
    tone: 'pass',
    what: 'The agent reads a news page from the internet. That is allowed, but the page could hide instructions meant for the agent.',
    after: 'From now on, this agent is marked as having read outside content.',
  },
  {
    title: 'Then it tries to pay',
    method: 'POST',
    path: '/pay/invoice',
    body: '{"to":"4471-XX","amount":980000}',
    signedBy: "the agent's own key",
    states: ['pass', 'pass', 'hold', 'record'],
    decided: 'A person decides',
    code: 403,
    answer: 'approval_required',
    tone: 'hold',
    what: 'Right after reading that page, the agent tries to pay an invoice. Payments are allowed for this agent, but not straight after it read something from outside. The payment waits in the approvals inbox for Priya.',
    after: 'Priya gets an approval request showing the account and the amount.',
  },
  {
    title: 'Priya approves',
    method: 'POST',
    path: '/pay/invoice',
    body: '{"to":"4471-XX","amount":980000}',
    signedBy: "the agent's own key, with Priya's approval",
    states: ['pass', 'pass', 'pass', 'pass'],
    code: 200,
    answer: 'OK',
    tone: 'pass',
    what: "Priya checks the payment and approves it on her phone; her key signs exactly this payment. The agent sends it again and it goes through.",
  },
  {
    title: 'The agent is cancelled',
    method: 'GET',
    path: '/files/report',
    signedBy: "the agent's own key",
    states: ['pass', 'refuse', 'skip', 'record'],
    decided: 'Live cancellation list',
    code: 401,
    answer: 'RevokedAgent',
    tone: 'refuse',
    what: 'An administrator cancels the agent with the kill switch. Its next request, even with a pass that has not expired, is refused on every gateway.',
  },
];

export const FollowRequest: React.FC = () => {
  const [i, setI] = useState(0);
  const m = MOMENTS[i];
  const look = LOOK[m.tone];
  return (
    <>
      <PageHead kicker="Follow a request" title="Seven requests from one agent, and what the gateway says to each.">
        <p>
          Priya has an agent that handles invoices. Step through what happens when it works normally, when its pass is stolen,
          and when it is misled. These are the real requests and answers from the trial's guided tour.
        </p>
      </PageHead>

      <Section>
        <div className="grid gap-4 lg:grid-cols-[360px_1fr]">
          <Card className="p-3 sm:p-3">
            <ol className="space-y-1" aria-label="Requests">
              {MOMENTS.map((x, k) => {
                const on = k === i;
                return (
                  <li key={x.title}>
                    <button
                      type="button"
                      onClick={() => setI(k)}
                      aria-current={on ? 'step' : undefined}
                      className={`flex w-full cursor-pointer items-center gap-3 rounded-2xl px-3.5 py-3 text-left ${focus} ${
                        on ? 'bg-[#141414] text-white' : 'hover:bg-[#F2F1EE]'
                      }`}
                    >
                      <span className={`w-5 text-sm font-bold ${on ? 'text-[#B9B8B3]' : 'text-[#6B6A66]'}`}>{k + 1}</span>
                      <span className="flex-1 font-semibold">{x.title}</span>
                      <span
                        className="rounded-full px-2.5 py-0.5 text-xs font-bold"
                        style={{ background: LOOK[x.tone].bg, color: LOOK[x.tone].fg }}
                      >
                        {x.code}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ol>
          </Card>

          <Card className="flex flex-col" aria-live="polite">
            <p className="text-sm font-semibold text-[#6B6A66]">
              Request {i + 1} of {MOMENTS.length}
            </p>
            <H3 className="mt-1">{m.title}</H3>

            <div className="mt-4 rounded-2xl bg-[#141414] p-4 text-white">
              <p className="[font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace] text-[15px]">
                <span className="font-bold text-[#CFF26A]">{m.method}</span> {m.path}
              </p>
              {m.body && (
                <p className="mt-1 [font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace] text-[13px] text-[#B9B8B3]">
                  {m.body}
                </p>
              )}
              <p className="mt-2 text-sm text-[#B9B8B3]">Signed with {m.signedBy}</p>
            </div>

            <ol className="mt-4 grid grid-cols-2 gap-2 md:grid-cols-4" aria-label="The four steps">
              {STEPS.map((s, k) => {
                const st = LOOK[m.states[k]];
                return (
                  <li
                    key={s}
                    className="rounded-2xl p-3.5 transition-colors duration-300 motion-reduce:transition-none"
                    style={{ background: st.bg, color: st.fg, transitionDelay: `${k * 90}ms` }}
                  >
                    <span className="text-xs font-bold opacity-70">{k + 1}</span>
                    <p className="font-semibold leading-snug">{s}</p>
                    <p className="mt-1 text-sm">{st.word}</p>
                    {m.decided && (m.states[k] === 'refuse' || m.states[k] === 'hold') && (
                      <p className="mt-1 text-sm font-semibold">{m.decided}</p>
                    )}
                  </li>
                );
              })}
            </ol>

            <div className="mt-5 flex flex-wrap items-end gap-x-5 gap-y-2">
              <p className="text-[56px] font-bold leading-none tracking-[-2px]">{m.code}</p>
              <span className="mb-1.5 rounded-full px-3.5 py-1 text-sm font-bold" style={{ background: look.bg, color: look.fg }}>
                {m.answer}
              </span>
            </div>
            <p className="mt-3 max-w-[40em] text-[#3D3C39]">{m.what}</p>
            {m.after && <p className="mt-3 max-w-[40em] rounded-2xl bg-[#F2F1EE] px-4 py-3 text-[#3D3C39]">{m.after}</p>}

            <span className="flex-1" />
            <div className="mt-6 flex flex-wrap justify-between gap-2.5">
              <button
                type="button"
                onClick={() => setI((k) => Math.max(0, k - 1))}
                disabled={i === 0}
                className={`cursor-pointer rounded-full bg-[#F2F1EE] px-[18px] py-2.5 font-semibold disabled:cursor-default disabled:opacity-40 ${focus}`}
              >
                Previous
              </button>
              <button
                type="button"
                onClick={() => setI((k) => Math.min(MOMENTS.length - 1, k + 1))}
                disabled={i === MOMENTS.length - 1}
                className={`cursor-pointer rounded-full bg-[#141414] px-[18px] py-2.5 font-semibold text-white disabled:cursor-default disabled:opacity-40 ${focus}`}
              >
                Next request
              </button>
            </div>
          </Card>
        </div>
      </Section>

      <Section>
        <div className="grid gap-4 lg:grid-cols-[1fr_1fr]">
          <Card>
            <H3>Every answer is in the record</H3>
            <p className="mt-2 text-[#3D3C39]">
              All seven requests, including the refused ones, are written to the gateway's sealed audit log with the agent, the
              person, the route and the reason. In the console you see them arrive live, and the payment shows up in the approvals
              inbox while it waits.
            </p>
            <Link to="/how-it-works#checks" className={`mt-4 inline-block ${link}`}>
              All the checks behind the four steps
            </Link>
          </Card>
          <Card tone="accent">
            <H3>Run the same tour yourself</H3>
            <p className="mt-2">With Docker on your laptop. The tour ends with "7 passed, 0 failed".</p>
            <Code text={'cd Costorah_AINEB/aineb/deploy/compose\n./trial.sh up\n./trial.sh try'} />
            <Link to="/deploy#try" className={`mt-4 inline-block ${link}`}>
              Full setup steps
            </Link>
          </Card>
        </div>
      </Section>
    </>
  );
};
