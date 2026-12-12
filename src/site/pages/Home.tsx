import React from 'react';
import { LoginPanel } from '../LoginPanel';
import { Link } from '../router';
import { focus, link, pill } from '../ui';
import { Compare } from '../Compare';

const ACCENT = '#CFF26A';


const STEPS = [
  ['Show the pass', 'and prove the agent holds its key'],
  ["Check it isn't revoked", 'agent, person and pass'],
  ['Ask your policy', 'risky actions wait for a person'],
  ['Write it down', 'in a signed audit log'],
];
const WORKS_WITH = [
  'Google sign-in',
  'Microsoft Entra ID',
  'SPIFFE / SPIRE',
  'Open Policy Agent',
  'Envoy',
  'Kubernetes + Tetragon',
  'Post-quantum TLS',
];

/** The home page: what Costorah is, then the way into the console. */
export const Home: React.FC = () => (
  <>
        <section className="mx-auto flex max-w-[1280px] flex-wrap items-center gap-12 px-[18px] pb-16 pt-[72px]">
          <div className="min-w-0 flex-[1_1_560px]">
            <span className={`${pill} inline-flex items-center gap-2 py-1.5`}>
              <span className="h-2 w-2 rounded-full bg-[#2FA36B]" aria-hidden="true" />
              Security gateway for AI agents
            </span>
            <h1 className="[font-family:inherit] mt-[22px] text-[clamp(44px,5.2vw,72px)] font-bold leading-[1.02] tracking-[-0.03em]">
              Know every AI agent at work. Stop any of them in one click.
            </h1>
            <p className="mt-[22px] max-w-[33em] text-[19px] text-[#3D3C39]">
              Each agent gets a short-lived pass that names the person it works for. Every request is checked against your
              rules, written to a signed record, and can be cut off on every gateway within milliseconds.
            </p>
            <ul className="mt-7 flex flex-wrap gap-2.5">
              <li className={pill}>Every agent tied to a person</li>
              <li className={pill}>Cut off in about 20 ms</li>
              <li className={pill}>Signed record of every action</li>
            </ul>
          </div>

          <LoginPanel id="login" className="flex-[0_1_420px]" />
        </section>

        <section id="how" aria-label="What it does" className="mx-auto max-w-[1280px] px-[18px] pb-10 pt-2">
          <div className="grid gap-4 [grid-template-columns:repeat(auto-fit,minmax(270px,1fr))]">
            <div className="min-w-0 rounded-[22px] bg-white p-[26px] sm:col-span-2">
              <h2 className="[font-family:inherit] text-[22px] font-bold">Every request, checked in four steps</h2>
              <p className="mb-[18px] mt-1 text-[#6B6A66]">About 5 milliseconds, before the request reaches your systems</p>
              <ol className="grid grid-cols-1 gap-3 min-[480px]:grid-cols-2 lg:grid-cols-4">
                {STEPS.map(([title, sub], i) => (
                  <li key={title} className="rounded-2xl bg-[#F2F1EE] p-3.5">
                    <span className="text-[13px] font-bold text-[#6B6A66]">{i + 1}</span>
                    <p className="mt-1 font-semibold">{title}</p>
                    <p className="mt-0.5 text-sm text-[#3D3C39]">{sub}</p>
                  </li>
                ))}
              </ol>
              <Link to="/how-it-works" className={`mt-5 inline-block ${link}`}>
                How each step works
              </Link>
            </div>

            <div
              className="flex min-h-[240px] flex-col rounded-[22px] p-[26px]"
              style={{ background: `linear-gradient(160deg, #FF9F5A 0%, #FFD36B 48%, ${ACCENT} 100%)` }}
            >
              <h2 className="[font-family:inherit] text-[22px] font-bold">Kill switch</h2>
              <p className="mt-1">Block an agent, a person or one pass</p>
              <span className="flex-1" />
              <p className="text-[52px] font-bold leading-none tracking-[-2px]">20 ms</p>
              <p className="mt-1.5 text-sm">median from the click until the gateways refuse it, in one region (about 0.15 s across zones)</p>
            </div>

            <div id="proof" className="flex min-h-[240px] flex-col rounded-[22px] bg-[#141414] p-[26px] text-white">
              <h2 className="[font-family:inherit] text-[22px] font-bold">Tested on real machines</h2>
              <p className="mt-1 text-[#B9B8B3]">24-hour run on Google Cloud, faults injected on purpose</p>
              <span className="flex-1" />
              <p className="text-[40px] font-bold leading-[1.05] tracking-[-1px]">0 of 594,432</p>
              <p className="mt-1.5 text-sm text-[#B9B8B3]">requests failed outside the injected faults (first four hours)</p>
              <Link to="/docs#test-results" className="mt-4 self-start rounded font-semibold underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white">
                See the test results
              </Link>
            </div>

            <div className="rounded-[22px] bg-white p-[26px]">
              <h2 className="[font-family:inherit] text-[22px] font-bold">Stops agents that read something sneaky</h2>
              <p className="mt-2 text-[#3D3C39]">Once an agent has read an outside page, payments and deletes wait for a person's yes.</p>
              <Link to="/follow-a-request" className={`mt-3 inline-block ${link}`}>
                Watch it happen
              </Link>
            </div>
            <div className="rounded-[22px] bg-white p-[26px]">
              <h2 className="[font-family:inherit] text-[22px] font-bold">No way around it</h2>
              <p className="mt-2 text-[#3D3C39]">On laptops and in Kubernetes, the operating system refuses an agent's other connections.</p>
            </div>
            <div className="min-w-0 rounded-[22px] p-[26px] sm:col-span-2" style={{ background: ACCENT }}>
              <h2 className="[font-family:inherit] text-[22px] font-bold">Works with what you run</h2>
              <ul className="mt-2.5 flex flex-wrap gap-2">
                {WORKS_WITH.map((w) => (
                  <li key={w} className="rounded-full bg-white/75 px-3.5 py-1.5 text-sm font-semibold">
                    {w}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </section>

        <Compare />
  </>
);
