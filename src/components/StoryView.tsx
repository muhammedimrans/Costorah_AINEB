import React, { useEffect, useState } from 'react';
import { Check, ChevronRight, KeyRound, Pause, RotateCcw, Smartphone, X } from 'lucide-react';
import { CAST, CHAPTERS, Chapter, GLOSSARY, QUESTIONS, SITUATIONS, Situation, Verdict } from '../lib/storyData';

const reduced = () => typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

const VERDICT: Record<Verdict, { label: string; color: string }> = {
  approved: { label: 'Approved', color: '#5ed6b9' },
  refused: { label: 'Refused', color: '#ff6159' },
  held: { label: 'Held for Priya', color: '#f3b649' },
};

/* ------------------------------------------------------------------ the pass, the page's one memorable object */

/** Fine wavy lines, like the background print on a passport or banknote. */
function Guilloche({ id, color }: { id: string; color: string }) {
  return (
    <svg className="absolute inset-0 h-full w-full" aria-hidden="true" preserveAspectRatio="none">
      <defs>
        <pattern id={id} width="56" height="18" patternUnits="userSpaceOnUse">
          <path d="M0 9 C 7 1, 21 1, 28 9 S 49 17, 56 9" fill="none" stroke={color} strokeWidth="0.6" opacity="0.5" />
          <path d="M0 13 C 7 5, 21 5, 28 13 S 49 21, 56 13" fill="none" stroke={color} strokeWidth="0.4" opacity="0.35" />
        </pattern>
      </defs>
      <rect width="100%" height="100%" fill={`url(#${id})`} opacity="0.22" />
    </svg>
  );
}

export function Stamp({ verdict, animate, size = 132 }: { verdict: Verdict; animate?: boolean; size?: number }) {
  const v = VERDICT[verdict];
  const words = v.label.split(' ');
  return (
    <div
      className={`pointer-events-none select-none ${animate ? 'stamp-in' : ''}`}
      style={{ width: size, height: size, transform: 'rotate(-11deg)' }}
      role="img"
      aria-label={`Stamp: ${v.label}`}
    >
      <svg viewBox="0 0 120 120" width={size} height={size} aria-hidden="true">
        <circle cx="60" cy="60" r="55" fill="none" stroke={v.color} strokeWidth="4" />
        <circle cx="60" cy="60" r="47" fill="none" stroke={v.color} strokeWidth="1.5" strokeDasharray="2 3" />
        {words.length === 1 ? (
          <text x="60" y="68" textAnchor="middle" fill={v.color} fontSize="21" fontWeight="800" style={{ fontFamily: 'var(--font-display)' }}>
            {v.label}
          </text>
        ) : (
          <>
            <text x="60" y="58" textAnchor="middle" fill={v.color} fontSize="19" fontWeight="800" style={{ fontFamily: 'var(--font-display)' }}>
              {words[0]}
            </text>
            <text x="60" y="78" textAnchor="middle" fill={v.color} fontSize="15" fontWeight="700" style={{ fontFamily: 'var(--font-display)' }}>
              {words.slice(1).join(' ')}
            </text>
          </>
        )}
      </svg>
    </div>
  );
}

function PassField({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-[12px] text-[#6b6385]">{label}</dt>
      <dd className="text-[15px] font-semibold leading-snug text-[#1b1828]">{value}</dd>
    </div>
  );
}

/** An agent pass, printed on light card stock so it reads as a physical object against the dark page. */
export function Pass({
  forWhom = CAST.person,
  action = 'Pay approved suppliers, up to ₹5,00,000',
  verdict,
  animateStamp,
  uid = 'p',
}: {
  forWhom?: string;
  action?: string;
  verdict?: Verdict | null;
  animateStamp?: boolean;
  uid?: string;
}) {
  return (
    <div className="relative w-full max-w-[440px]" aria-label="An agent pass">
      <div className="relative flex overflow-hidden rounded-[14px] bg-[#f3f0fa] text-[#1b1828] shadow-[0_24px_60px_-20px_rgba(0,0,0,0.7)]">
        <Guilloche id={`g-${uid}`} color="#2a9c82" />
        <div className="relative flex-1 p-5">
          <div className="flex items-baseline justify-between gap-3">
            <p className="font-display text-[17px] font-bold tracking-[-0.01em]">{CAST.company}</p>
            <p className="text-[12px] text-[#6b6385]">Agent pass</p>
          </div>
          <dl className="mt-4 grid grid-cols-2 gap-x-4 gap-y-3">
            <PassField label="Agent" value={CAST.agent} />
            <PassField label="On behalf of" value={forWhom} />
            <div className="col-span-2">
              <PassField label="May do" value={action} />
            </div>
            <PassField label="Expires" value="In 5 minutes" />
            <PassField label="Signed by" value="Identity service" />
          </dl>
        </div>
        {/* perforation and stub */}
        <div className="relative w-[78px] shrink-0 border-l-2 border-dashed border-[#c9c3da] px-3 py-5">
          <div className="absolute -left-[9px] -top-[9px] h-[18px] w-[18px] rounded-full bg-[#12101c]" aria-hidden="true" />
          <div className="absolute -left-[9px] -bottom-[9px] h-[18px] w-[18px] rounded-full bg-[#12101c]" aria-hidden="true" />
          <div className="flex h-full flex-col justify-between">
            <KeyRound className="h-5 w-5 text-[#2a9c82]" aria-hidden="true" />
            <div className="flex h-[92px] gap-[2px]" aria-hidden="true">
              {[3, 1, 2, 1, 3, 2, 1, 1, 3, 1, 2, 2, 1, 3].map((w, i) => (
                <span key={i} className="bg-[#1b1828]" style={{ width: w }} />
              ))}
            </div>
            <p className="text-[10.5px] leading-tight text-[#6b6385]">Bound to Ledger’s key</p>
          </div>
        </div>
      </div>
      {verdict && (
        <div className="absolute -bottom-14 -right-3 sm:-right-10" key={`${verdict}-${forWhom}-${action}`}>
          <Stamp verdict={verdict} animate={animateStamp} />
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ the checkpoint: seven questions */

type QState = 'idle' | 'checking' | 'yes' | 'no' | 'held' | 'skipped';

function QuestionRow({ i, state }: { i: number; state: QState }) {
  const q = QUESTIONS[i];
  const tone =
    state === 'yes' ? '#5ed6b9' : state === 'no' ? '#ff6159' : state === 'held' || state === 'checking' ? '#f3b649' : '#4e4766';
  const answer =
    state === 'yes' ? 'Yes' : state === 'no' ? 'No, stopped here' : state === 'held' ? 'Not without Priya' : state === 'checking' ? 'Checking' : state === 'skipped' ? 'Not reached' : '';
  return (
    <li className={`relative grid grid-cols-[36px_minmax(0,1fr)] gap-3 py-3 transition-opacity ${state === 'skipped' ? 'opacity-40' : ''}`}>
      <span
        className="mt-0.5 flex h-9 w-9 items-center justify-center rounded-full border-2 transition-colors"
        style={{ borderColor: tone, background: state === 'idle' || state === 'skipped' ? 'transparent' : `${tone}22`, color: tone }}
        aria-hidden="true"
      >
        {state === 'yes' ? <Check className="h-4 w-4" /> : state === 'no' ? <X className="h-4 w-4" /> : state === 'held' ? <Pause className="h-4 w-4" /> : <span className="text-[13px] font-semibold">{i + 1}</span>}
      </span>
      <div>
        <div className="flex flex-wrap items-baseline justify-between gap-x-3">
          <p className="font-display text-[17px] font-semibold text-paper">{q.ask}</p>
          {answer && (
            <p className="text-[13px] font-semibold" style={{ color: tone }}>
              {answer}
            </p>
          )}
        </div>
        <p className="mt-0.5 text-[14.5px] leading-relaxed text-slate-400">{q.plain}</p>
      </div>
    </li>
  );
}

function Checkpoint() {
  const [sid, setSid] = useState('normal');
  const [reached, setReached] = useState(-1); // how many questions have been answered
  const [done, setDone] = useState(false);
  const s = SITUATIONS.find((x) => x.id === sid)!;
  const last = s.stopsAt ?? QUESTIONS.length - 1;
  const [startedS, setStarted] = useState(false);
  const [runId, setRunId] = useState(0);
  const started = { current: startedS };

  const run = (id: string) => {
    setSid(id);
    setDone(false);
    setRunId((r) => r + 1);
    if (reduced()) {
      const st = SITUATIONS.find((x) => x.id === id)!;
      setReached(st.stopsAt ?? QUESTIONS.length - 1);
      setDone(true);
      return;
    }
    setReached(-1);
  };

  useEffect(() => {
    if (done) return;
    if (!startedS) return;
    if (reached >= last) {
      const t = setTimeout(() => setDone(true), 380);
      return () => clearTimeout(t);
    }
    const t = setTimeout(() => setReached((r) => r + 1), reached < 0 ? 250 : 420);
    return () => clearTimeout(t);
  }, [reached, last, done, sid, runId, startedS]);

  // the lane starts only when the reader picks a situation (or presses Run), never on its own
  const start = (id: string) => {
    setStarted(true);
    run(id);
  };

  const stateOf = (i: number): QState => {
    if (!started.current) return 'idle';
    if (i > last) return done ? 'skipped' : 'idle';
    if (i < reached) return 'yes';
    if (i === reached) {
      if (i === s.stopsAt && done) return s.verdict === 'held' ? 'held' : 'no';
      if (i === last && done) return 'yes';
      return 'checking';
    }
    return 'idle';
  };

  return (
    <div className="grid grid-cols-1 gap-8 lg:grid-cols-[260px_minmax(0,1fr)_380px]">
      <fieldset>
        <legend className="mb-3 text-[14px] text-slate-400">Pick what happens</legend>
        <div className="flex flex-col gap-1.5">
          {SITUATIONS.map((x) => {
            const on = started.current && x.id === sid;
            return (
              <button
                key={x.id}
                type="button"
                onClick={() => start(x.id)}
                aria-pressed={on}
                className={`flex items-center justify-between gap-2 rounded-lg px-3.5 py-2.5 text-left text-[15px] transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-tether ${
                  on ? 'bg-paper font-semibold text-[#12101c]' : 'text-slate-200 hover:bg-slate-800'
                }`}
              >
                {x.name}
                <ChevronRight className={`h-4 w-4 shrink-0 ${on ? 'text-[#12101c]' : 'text-slate-500'}`} aria-hidden="true" />
              </button>
            );
          })}
        </div>
      </fieldset>

      <div>
        <p className="min-h-[3.2em] text-[16px] leading-relaxed text-slate-200" aria-live="polite">
          {started.current ? s.setup : 'Every request Ledger sends meets the same seven questions, in this order. Pick a situation on the left to see where it stops.'}
        </p>
        <ol className="mt-2 divide-y divide-slate-800" aria-label="The checkpoint’s seven questions">
          {QUESTIONS.map((_, i) => (
            <QuestionRow key={i} i={i} state={stateOf(i)} />
          ))}
        </ol>
      </div>

      <div className="pr-6 lg:pt-8 sm:pr-10">
        <Pass uid="lane" forWhom={s.passFor} action={started.current ? s.passAction : 'Pay approved suppliers, up to ₹5,00,000'} verdict={started.current && done ? s.verdict : null} animateStamp={!reduced()} />
        <div className="mt-10 min-h-[9rem]" aria-live="polite">
          {started.current && done ? (
            <div className="step-enter">
              <p className="font-display text-[20px] font-semibold" style={{ color: VERDICT[s.verdict].color }}>
                {s.verdict === 'approved' ? 'Let through' : s.verdict === 'held' ? 'Waiting for Priya' : 'Stopped'}
              </p>
              <p className="mt-2 text-[15px] leading-relaxed text-slate-200">{s.result}</p>
              <details className="group mt-3">
                <summary className="cursor-pointer text-[13.5px] text-slate-400 hover:text-slate-200">For engineers</summary>
                <p className="mt-2 font-mono text-[12.5px] leading-relaxed text-slate-300">{s.tech}</p>
              </details>
              <button type="button" onClick={() => start(sid)} className="mt-4 inline-flex items-center gap-1.5 text-[13.5px] text-slate-400 hover:text-slate-100 cursor-pointer">
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Run it again
              </button>
            </div>
          ) : !started.current ? (
            <button
              type="button"
              onClick={() => start('normal')}
              className="inline-flex items-center gap-2 rounded-full bg-tether px-5 py-2.5 text-[15px] font-semibold text-[#12101c] hover:brightness-110 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-paper"
            >
              Send an ordinary payment
            </button>
          ) : null}
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ chapter illustrations */

function KeyVsPass() {
  return (
    <div className="grid grid-cols-1 gap-6 sm:grid-cols-2">
      <div className="rounded-2xl border border-rose-400/40 p-5">
        <KeyRound className="h-7 w-7 text-rose-400" aria-hidden="true" />
        <p className="mt-3 font-display text-[18px] font-semibold text-paper">A shared key</p>
        <ul className="mt-2 space-y-1.5 text-[14.5px] text-slate-300">
          <li>Works for whoever holds a copy</li>
          <li>Says nothing about which person</li>
          <li>Lasts for months</li>
          <li>Hard to take back</li>
        </ul>
      </div>
      <div className="rounded-2xl border border-tether/50 p-5">
        <svg viewBox="0 0 28 28" className="h-7 w-7" aria-hidden="true">
          <rect x="3" y="6" width="22" height="16" rx="3" fill="none" stroke="#5ed6b9" strokeWidth="2" />
          <path d="M18 6v16" stroke="#5ed6b9" strokeWidth="1.5" strokeDasharray="2 2" />
          <path d="M7 11h7M7 15h5" stroke="#5ed6b9" strokeWidth="2" strokeLinecap="round" />
        </svg>
        <p className="mt-3 font-display text-[18px] font-semibold text-paper">An AINEB pass</p>
        <ul className="mt-2 space-y-1.5 text-[14.5px] text-slate-300">
          <li>Useless without the agent’s own key</li>
          <li>Names the person it acts for</li>
          <li>Expires within five minutes</li>
          <li>Cancelled everywhere in under a second</li>
        </ul>
      </div>
    </div>
  );
}

function PassIssue() {
  return (
    <svg viewBox="0 0 520 250" className="h-auto w-full" role="img" aria-label="Priya signs in with the company login, Ledger proves which program it is, and the identity service issues a pass naming both.">
      <defs>
        <marker id="ar-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0,0 L10,5 L0,10 z" fill="#5ed6b9" />
        </marker>
      </defs>
      {[
        { x: 20, y: 30, t: 'Priya', s: 'signs in: Entra or Okta' },
        { x: 20, y: 160, t: 'Ledger', s: 'proves which program it is' },
      ].map((b) => (
        <g key={b.t}>
          <rect x={b.x} y={b.y} width="170" height="62" rx="12" fill="#1b1828" stroke="#463f5e" />
          <text x={b.x + 16} y={b.y + 27} fill="#ece9f4" fontSize="17" fontWeight="700" style={{ fontFamily: 'var(--font-display)' }}>
            {b.t}
          </text>
          <text x={b.x + 16} y={b.y + 48} fill="#a7a0bd" fontSize="12.5">
            {b.s}
          </text>
        </g>
      ))}
      <rect x="250" y="92" width="120" height="66" rx="12" fill="#221e31" stroke="#5ed6b9" />
      <text x="310" y="120" textAnchor="middle" fill="#ece9f4" fontSize="14.5" fontWeight="700" style={{ fontFamily: 'var(--font-display)' }}>
        Identity
      </text>
      <text x="310" y="139" textAnchor="middle" fill="#ece9f4" fontSize="14.5" fontWeight="700" style={{ fontFamily: 'var(--font-display)' }}>
        service
      </text>
      <path d="M190 61 C 225 61, 225 110, 248 112" fill="none" stroke="#5ed6b9" strokeWidth="2" markerEnd="url(#ar-m)" />
      <path d="M190 191 C 225 191, 225 140, 248 138" fill="none" stroke="#5ed6b9" strokeWidth="2" markerEnd="url(#ar-m)" />
      <path d="M370 125 H 404" fill="none" stroke="#5ed6b9" strokeWidth="2" markerEnd="url(#ar-m)" />
      <g transform="translate(410 88)">
        <rect width="98" height="74" rx="9" fill="#f3f0fa" />
        <path d="M70 0 V74" stroke="#c9c3da" strokeDasharray="3 3" />
        <rect x="10" y="14" width="44" height="6" rx="3" fill="#1b1828" />
        <rect x="10" y="28" width="52" height="5" rx="2.5" fill="#6b6385" />
        <rect x="10" y="40" width="36" height="5" rx="2.5" fill="#6b6385" />
        <rect x="10" y="52" width="48" height="5" rx="2.5" fill="#6b6385" />
        {[0, 1, 2, 3, 4, 5].map((i) => (
          <rect key={i} x={76 + i * 3} y="24" width={i % 2 ? 1 : 2} height="30" fill="#1b1828" />
        ))}
      </g>
      <text x="459" y="185" textAnchor="middle" fill="#a7a0bd" fontSize="12.5">
        a pass naming both
      </text>
    </svg>
  );
}

function SignedRequest() {
  const [tampered, setTampered] = useState(false);
  const rows: [string, string][] = [
    ['Asking to', 'Create a payment'],
    ['At', 'payments tool, Meridian checkpoint'],
    ['Pay', 'Kaveri Steel'],
    ['Amount', tampered ? '₹9,40,000' : '₹2,40,000'],
    ['Time', '10:02:14'],
    ['One-time number', '7f3a…c91e'],
  ];
  return (
    <div>
      <div className="rounded-2xl border border-slate-700 bg-[#1b1828] p-5">
        <p className="text-[13px] text-slate-400">One request from Ledger</p>
        <dl className="mt-3 divide-y divide-slate-800">
          {rows.map(([k, v]) => (
            <div key={k} className="flex justify-between gap-4 py-2 text-[14.5px]">
              <dt className="text-slate-400">{k}</dt>
              <dd className={`font-semibold ${k === 'Amount' && tampered ? 'text-rose-400' : 'text-paper'}`}>{v}</dd>
            </div>
          ))}
        </dl>
        <div className={`mt-4 flex items-center gap-3 rounded-xl px-4 py-3 ${tampered ? 'bg-rose-400/12 text-rose-300' : 'bg-tether/10 text-emerald-300'}`} aria-live="polite">
          {tampered ? <X className="h-5 w-5 shrink-0" aria-hidden="true" /> : <Check className="h-5 w-5 shrink-0" aria-hidden="true" />}
          <p className="text-[14.5px]">
            {tampered ? 'Signature does not match. One changed digit and the checkpoint refuses it.' : 'Signed with Ledger’s key over every line above.'}
          </p>
        </div>
      </div>
      <button
        type="button"
        onClick={() => setTampered((t) => !t)}
        className="mt-3 text-[14px] text-slate-300 underline decoration-slate-600 underline-offset-4 hover:text-paper hover:decoration-paper cursor-pointer"
      >
        {tampered ? 'Put the amount back' : 'Try changing the amount on the way'}
      </button>
    </div>
  );
}

function PhoneApproval() {
  const [answer, setAnswer] = useState<null | 'declined' | 'approved'>(null);
  return (
    <div className="mx-auto w-[270px] rounded-[34px] border-[6px] border-[#2e2940] bg-[#f3f0fa] p-4 text-[#1b1828] shadow-[0_24px_60px_-20px_rgba(0,0,0,0.7)]">
      <div className="mx-auto mb-4 h-1.5 w-16 rounded-full bg-[#c9c3da]" aria-hidden="true" />
      <div className="flex items-center gap-2 text-[12.5px] text-[#6b6385]">
        <Smartphone className="h-4 w-4" aria-hidden="true" /> Meridian approvals, now
      </div>
      <p className="mt-3 font-display text-[18px] font-bold leading-snug">Ledger wants to make a payment</p>
      <dl className="mt-3 space-y-2 text-[14px]">
        <div>
          <dt className="text-[12px] text-[#6b6385]">To</dt>
          <dd className="font-semibold">Account 4471-XX (not a known supplier)</dd>
        </div>
        <div>
          <dt className="text-[12px] text-[#6b6385]">Amount</dt>
          <dd className="font-semibold">₹9,80,000</dd>
        </div>
        <div>
          <dt className="text-[12px] text-[#6b6385]">Why you are asked</dt>
          <dd>Ledger read an email from outside the company before this.</dd>
        </div>
      </dl>
      {answer ? (
        <p className={`mt-4 rounded-xl px-3 py-2.5 text-[14px] font-semibold ${answer === 'declined' ? 'bg-[#e5f6f1] text-[#1c5e50]' : 'bg-[#fff0ef] text-[#a8241f]'}`} aria-live="polite">
          {answer === 'declined' ? 'Declined. No money moved, and the attempt is in the record.' : 'Approved for this one payment only. In real life, check the account first.'}
        </p>
      ) : (
        <div className="mt-4 grid grid-cols-2 gap-2">
          <button type="button" onClick={() => setAnswer('declined')} className="rounded-xl bg-[#1b1828] py-2.5 text-[14px] font-semibold text-[#f3f0fa] cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#2a9c82]">
            Decline
          </button>
          <button type="button" onClick={() => setAnswer('approved')} className="rounded-xl border border-[#c9c3da] py-2.5 text-[14px] font-semibold cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#2a9c82]">
            Approve
          </button>
        </div>
      )}
      {answer && (
        <button type="button" onClick={() => setAnswer(null)} className="mt-2 w-full text-center text-[12.5px] text-[#6b6385] underline cursor-pointer">
          Show the request again
        </button>
      )}
    </div>
  );
}

function CancelBroadcast() {
  const [phase, setPhase] = useState<0 | 1 | 2>(0);
  const sites = [
    { name: 'Bengaluru office', t: '0.10 s' },
    { name: 'Mumbai warehouse', t: '0.12 s' },
    { name: 'Cloud region', t: '0.40 s' },
  ];
  const go = () => {
    if (reduced()) return setPhase(2);
    setPhase(1);
    setTimeout(() => setPhase(2), 900);
  };
  return (
    <div className="rounded-2xl border border-slate-700 bg-[#1b1828] p-5">
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="font-display text-[16px] font-semibold text-paper">Three authority servers</p>
          <p className="text-[13.5px] text-slate-400">any two must sign each cancellation</p>
        </div>
        <div className="flex gap-1.5" aria-hidden="true">
          {[0, 1, 2].map((i) => (
            <span key={i} className={`flex h-9 w-9 items-center justify-center rounded-lg border ${phase > 0 && i < 2 ? 'border-tether bg-tether/15 text-tether' : 'border-slate-600 text-slate-500'}`}>
              <KeyRound className="h-4 w-4" />
            </span>
          ))}
        </div>
      </div>
      <ul className="mt-5 space-y-2" aria-live="polite">
        {sites.map((s) => (
          <li key={s.name} className="flex items-center justify-between gap-3 rounded-xl border border-slate-800 px-4 py-3">
            <span className="text-[15px] text-slate-200">Checkpoint, {s.name}</span>
            <span className={`text-[13.5px] font-semibold ${phase === 2 ? 'text-rose-400' : 'text-slate-500'}`}>
              {phase === 2 ? `Ledger cut off after ${s.t}` : phase === 1 ? 'receiving…' : 'serving Ledger'}
            </span>
          </li>
        ))}
      </ul>
      <div className="mt-4 flex flex-wrap items-center gap-3">
        {phase === 0 ? (
          <button type="button" onClick={go} className="rounded-full bg-deny px-4 py-2 text-[14.5px] font-semibold text-[#12101c] cursor-pointer hover:brightness-110 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-paper">
            Disable Priya’s account
          </button>
        ) : (
          <button type="button" onClick={() => setPhase(0)} className="inline-flex items-center gap-1.5 text-[13.5px] text-slate-400 hover:text-slate-100 cursor-pointer">
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Reset
          </button>
        )}
        <p className="text-[12.5px] text-slate-500">Times are illustrative, in the range measured between separate sites in our lab tests.</p>
      </div>
    </div>
  );
}

function RecordChain() {
  const entries = [
    { t: '10:02:14', what: 'Ledger for Priya: pay Kaveri Steel ₹2,40,000', v: 'allowed' },
    { t: '10:04:51', what: 'Unknown laptop with Ledger’s pass: refused', v: 'refused' },
    { t: '10:05:03', what: 'Ledger for Priya: pay 4471-XX ₹9,80,000, waiting for Priya', v: 'held' },
    { t: '10:05:40', what: 'Priya declined', v: 'refused' },
  ];
  const col = (v: string) => (v === 'allowed' ? '#5ed6b9' : v === 'held' ? '#f3b649' : '#ff6159');
  return (
    <div className="relative">
      <ol className="space-y-0">
        {entries.map((e, i) => (
          <li key={i} className="relative grid grid-cols-[22px_minmax(0,1fr)] gap-3 pb-4">
            <span className="relative mt-1.5 flex justify-center" aria-hidden="true">
              <span className="h-3 w-3 rounded-full" style={{ background: col(e.v) }} />
              {i < entries.length - 1 && <span className="absolute top-4 h-[calc(100%+4px)] w-px bg-slate-600" />}
            </span>
            <div className="rounded-xl border border-slate-800 bg-[#1b1828] px-4 py-2.5">
              <p className="text-[12.5px] text-slate-500">
                Entry {1041 + i}, {e.t}, linked to entry {1040 + i}
              </p>
              <p className="text-[14.5px] text-slate-200">{e.what}</p>
            </div>
          </li>
        ))}
      </ol>
      <div className="ml-[34px] flex items-center gap-3 rounded-xl border border-seal/50 px-4 py-3">
        <svg viewBox="0 0 24 24" className="h-6 w-6 shrink-0" aria-hidden="true">
          <circle cx="12" cy="12" r="10" fill="none" stroke="#b3a2ff" strokeWidth="2" />
          <path d="M7.5 12.5l3 3 6-7" fill="none" stroke="#b3a2ff" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        <p className="text-[14px] text-slate-200">Sealed at entry 1044 and countersigned by two outside witnesses.</p>
      </div>
    </div>
  );
}

function AroundList() {
  const rows = [
    { where: 'Priya’s laptop', what: 'A Python script calling an AI service directly', ok: false },
    { where: 'Build server', what: 'A coding assistant using a tool server outside the company', ok: false },
    { where: 'Ledger', what: 'Goes through the checkpoint', ok: true },
  ];
  return (
    <div className="rounded-2xl border border-slate-700 bg-[#1b1828] p-5">
      <p className="text-[13px] text-slate-400">What the discovery report shows</p>
      <ul className="mt-3 divide-y divide-slate-800">
        {rows.map((r) => (
          <li key={r.where} className="flex items-start gap-3 py-3">
            {r.ok ? <Check className="mt-0.5 h-5 w-5 shrink-0 text-tether" aria-hidden="true" /> : <X className="mt-0.5 h-5 w-5 shrink-0 text-signal" aria-hidden="true" />}
            <div>
              <p className="text-[15px] font-semibold text-paper">{r.where}</p>
              <p className="text-[14px] text-slate-400">{r.what}</p>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

const ART: Record<string, React.ReactNode> = {
  problem: <KeyVsPass />,
  pass: <PassIssue />,
  sign: <SignedRequest />,
  hidden: <PhoneApproval />,
  cancel: <CancelBroadcast />,
  record: <RecordChain />,
  around: <AroundList />,
};

/* ------------------------------------------------------------------ page */

function ChapterBlock({ c, n }: { c: Chapter; n: number }) {
  return (
    <section id={c.id} aria-labelledby={`${c.id}-h`} className="grid grid-cols-1 gap-10 border-t border-slate-800 py-16 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] lg:gap-16">
      <div className="max-w-[62ch]">
        <p className="font-display text-[15px] font-semibold text-tether">Part {n}</p>
        <h2 id={`${c.id}-h`} className="mt-1 text-[30px] font-bold leading-tight tracking-[-0.02em] text-paper sm:text-[36px]" style={{ textWrap: 'balance' }}>
          {c.title}
        </h2>
        <p className="mt-4 text-[18px] leading-relaxed text-slate-100">{c.lead}</p>
        <ul className="mt-5 space-y-3">
          {c.body.map((b, i) => (
            <li key={i} className="flex gap-3 text-[16px] leading-relaxed text-slate-300">
              <span className="mt-[0.65em] h-1.5 w-1.5 shrink-0 rounded-full bg-slate-500" aria-hidden="true" />
              <span>{b}</span>
            </li>
          ))}
        </ul>
        <blockquote className="mt-6 border-l-2 border-tether pl-4 text-[16px] leading-relaxed text-slate-200">
          <span className="font-semibold text-paper">In everyday terms: </span>
          {c.likeThis}
        </blockquote>
        <details className="mt-5">
          <summary className="cursor-pointer text-[14px] text-slate-400 hover:text-slate-200">For engineers: what actually happens</summary>
          <ul className="mt-3 space-y-2">
            {c.tech.map((t, i) => (
              <li key={i} className="font-mono text-[12.5px] leading-relaxed text-slate-300">
                {t}
              </li>
            ))}
          </ul>
        </details>
      </div>
      <div className="flex items-start justify-center lg:pt-10">{ART[c.id]}</div>
    </section>
  );
}

export const StoryView: React.FC<{ onOpen: (tab: string) => void }> = ({ onOpen }) => {
  const [stamped, setStamped] = useState(false);
  useEffect(() => {
    // the page's one orchestrated moment: the hero pass is stamped once, shortly after load
    if (reduced()) return setStamped(true);
    const t = setTimeout(() => setStamped(true), 900);
    return () => clearTimeout(t);
  }, []);
  const before = CHAPTERS.slice(0, 3);
  const after = CHAPTERS.slice(3);

  return (
    <div className="-mt-2">
      {/* hero */}
      <section className="grid grid-cols-1 items-center gap-14 pb-16 pt-6 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
        <div>
          <h1 className="text-[42px] font-bold leading-[1.03] tracking-[-0.03em] text-paper sm:text-[60px]" style={{ textWrap: 'balance' }}>
            An AI agent is about to pay an invoice. Who checks it?
          </h1>
          <p className="mt-6 max-w-[58ch] text-[19px] leading-relaxed text-slate-200">
            Costorah AINEB is a checkpoint between a company’s AI agents and the systems they use. Every request must show which person the agent works for, prove it really comes from that agent, and pass the company’s rules. Any of it can be cancelled in a fraction of a second, and every decision is kept in a record nobody can quietly change.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <a href="#checkpoint" className="rounded-full bg-tether px-5 py-2.5 text-[15.5px] font-semibold text-[#12101c] hover:brightness-110 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-paper">
              Watch the checkpoint work
            </a>
            <a href="#problem" className="rounded-full px-5 py-2.5 text-[15.5px] font-semibold text-paper ring-1 ring-slate-600 hover:ring-slate-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-tether">
              Read the story
            </a>
          </div>
        </div>
        <div className="flex justify-center lg:justify-end lg:pr-8">
          <Pass uid="hero" verdict={stamped ? 'approved' : null} animateStamp />
        </div>
      </section>

      {/* the short version */}
      <section aria-label="The short version" className="grid grid-cols-1 gap-8 border-t border-slate-800 py-12 md:grid-cols-3">
        {[
          ['It knows who is asking', 'Every request carries a pass naming the agent and the person it works for, and a signature only that agent can make.'],
          ['It checks every request', 'Seven questions, in order, before anything reaches a payment system, a database or a tool. Anything risky waits for a person.'],
          ['It can stop everything at once', 'Cancel a person or an agent and every checkpoint stops them within a fraction of a second. The record shows what happened.'],
        ].map(([h, p]) => (
          <div key={h}>
            <h2 className="text-[22px] font-bold tracking-[-0.01em] text-paper">{h}</h2>
            <p className="mt-2 text-[16px] leading-relaxed text-slate-300">{p}</p>
          </div>
        ))}
      </section>

      {/* cast */}
      <section aria-label="The people in this story" className="border-t border-slate-800 py-10">
        <p className="max-w-[70ch] text-[17px] leading-relaxed text-slate-200">
          The story follows one invented company. At <strong className="text-paper">{CAST.company}</strong>, <strong className="text-paper">{CAST.person}</strong> {CAST.personRole}. <strong className="text-paper">{CAST.agent}</strong> is {CAST.agentRole}. <strong className="text-paper">{CAST.it}</strong> {CAST.itRole}. Their supplier is {CAST.supplier}.
        </p>
      </section>

      {before.map((c, i) => (
        <ChapterBlock key={c.id} c={c} n={i + 1} />
      ))}

      {/* the checkpoint */}
      <section id="checkpoint" aria-labelledby="checkpoint-h" className="border-t border-slate-800 py-16">
        <div className="max-w-[62ch]">
          <p className="font-display text-[15px] font-semibold text-tether">Part 4</p>
          <h2 id="checkpoint-h" className="mt-1 text-[30px] font-bold leading-tight tracking-[-0.02em] text-paper sm:text-[36px]">
            The checkpoint asks seven questions
          </h2>
          <p className="mt-4 text-[18px] leading-relaxed text-slate-100">
            Every request, every time, not once per session. If any answer is no, nothing reaches the payment system, and the attempt is written down.
          </p>
        </div>
        <div className="mt-10">
          <Checkpoint />
        </div>
      </section>

      {after.map((c, i) => (
        <ChapterBlock key={c.id} c={c} n={i + 5} />
      ))}

      {/* glossary */}
      <section aria-labelledby="words-h" className="border-t border-slate-800 py-16">
        <h2 id="words-h" className="text-[30px] font-bold tracking-[-0.02em] text-paper sm:text-[36px]">
          The words, in plain terms
        </h2>
        <dl className="mt-8 grid grid-cols-1 gap-x-12 gap-y-6 md:grid-cols-2">
          {GLOSSARY.map((g) => (
            <div key={g.term} className="border-t border-slate-800 pt-4">
              <dt className="font-display text-[18px] font-semibold text-paper">{g.term}</dt>
              <dd className="mt-1 text-[15.5px] leading-relaxed text-slate-300">{g.plain}</dd>
            </div>
          ))}
        </dl>
      </section>

      {/* honest status */}
      <section aria-labelledby="proof-h" className="grid grid-cols-1 gap-10 border-t border-slate-800 py-16 lg:grid-cols-2">
        <div>
          <h2 id="proof-h" className="text-[30px] font-bold tracking-[-0.02em] text-paper sm:text-[36px]">
            What is proven, and what is not yet
          </h2>
          <p className="mt-4 max-w-[60ch] text-[16.5px] leading-relaxed text-slate-300">
            Everything on this page is built and tested in a lab, and anyone can re-run the tests from the published evidence. It has not yet run inside a real company.
          </p>
        </div>
        <div className="grid grid-cols-1 gap-6 sm:grid-cols-2">
          <div>
            <p className="font-display text-[17px] font-semibold text-tether">Tested in the lab</p>
            <ul className="mt-2 space-y-2 text-[15px] leading-relaxed text-slate-300">
              <li>Over 1,000 automated checks pass</li>
              <li>About 600 deliberate breakages of the code, all but three caught (each explained)</li>
              <li>Seven emulated sites with real network delay, outages and an upgrade under attack</li>
            </ul>
          </div>
          <div>
            <p className="font-display text-[17px] font-semibold text-signal">Still to do</p>
            <ul className="mt-2 space-y-2 text-[15px] leading-relaxed text-slate-300">
              <li>Real company logins (Entra, Okta) and real platform agents</li>
              <li>Separate machines over a real network for days</li>
              <li>An outside security team trying to break it</li>
            </ul>
          </div>
        </div>
      </section>

      {/* next */}
      <section aria-label="Go deeper" className="border-t border-slate-800 py-14">
        <h2 className="text-[24px] font-bold text-paper">Go deeper</h2>
        <div className="mt-5 flex flex-wrap gap-3">
          {[
            ['flow', 'Follow one request through every component'],
            ['protocols', 'See each protocol message by message'],
            ['deploy', 'Deploy it'],
          ].map(([t, l]) => (
            <button
              key={t}
              type="button"
              onClick={() => onOpen(t)}
              className="inline-flex items-center gap-2 rounded-full px-5 py-2.5 text-[15px] font-semibold text-paper ring-1 ring-slate-600 hover:ring-slate-300 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-tether"
            >
              {l} <ChevronRight className="h-4 w-4" aria-hidden="true" />
            </button>
          ))}
        </div>
      </section>
    </div>
  );
};
