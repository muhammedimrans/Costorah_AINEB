import React, { useEffect, useState } from 'react';
import { Pause, Play, RotateCcw } from 'lucide-react';
import { CRYPTO_MAP, DOMAINS, PROTOCOLS, Protocol } from '../lib/protocolData';

const LAYERS = ['Transport', 'Identity', 'Request', 'Control plane', 'Inspection', 'Integrity', 'Kernel', 'Operations'] as const;
const reduced = () => typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

function Sequence({ p, upto, failAt }: { p: Protocol; upto: number; failAt: number | null }) {
  const W = 760;
  const top = 64;
  const row = 62;
  const xs = p.parties.map((_, i) => 70 + (i * (W - 140)) / Math.max(1, p.parties.length - 1));
  const H = top + p.messages.length * row + 30;
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full min-w-[560px] h-auto" role="img" aria-label={`Message sequence for ${p.name}`}>
      <defs>
        {['tether', 'deny', 'idle'].map((k) => (
          <marker key={k} id={`arr-${k}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M0,0 L10,5 L0,10 z" fill={k === 'tether' ? '#3ccfb4' : k === 'deny' ? '#f2555a' : '#3a4d68'} />
          </marker>
        ))}
      </defs>
      {p.parties.map((name, i) => (
        <g key={name}>
          <rect x={xs[i] - 64} y={8} width={128} height={34} rx={9} fill="#15233a" stroke="#33465f" />
          <text x={xs[i]} y={30} textAnchor="middle" fill="#e6ecf5" fontSize="13" fontWeight={600}>
            {name}
          </text>
          <line x1={xs[i]} y1={42} x2={xs[i]} y2={H - 10} stroke="#2a3a52" strokeDasharray="3 5" />
        </g>
      ))}
      {p.messages.map((m, i) => {
        const y = top + i * row + 14;
        const shown = i <= upto;
        const failed = failAt === i;
        const cut = failAt !== null && i > failAt;
        const col = failed ? '#f2555a' : shown && !cut ? '#3ccfb4' : '#3a4d68';
        const mk = failed ? 'deny' : shown && !cut ? 'tether' : 'idle';
        const opacity = cut ? 0.25 : shown ? 1 : 0.35;
        const x1 = xs[m.from];
        const x2 = xs[m.to];
        const current = i === upto && failAt === null;
        return (
          <g key={i} opacity={opacity}>
            {m.from === m.to ? (
              <path d={`M${x1},${y} h46 v22 h-40`} fill="none" stroke={col} strokeWidth={current || failed ? 2.4 : 1.6} markerEnd={`url(#arr-${mk})`} className={current && !reduced() ? 'flow-trail' : undefined} />
            ) : (
              <line x1={x1} y1={y + 10} x2={x2 + (x2 > x1 ? -4 : 4)} y2={y + 10} stroke={col} strokeWidth={current || failed ? 2.4 : 1.6} markerEnd={`url(#arr-${mk})`} className={current && !reduced() ? 'flow-trail' : undefined} />
            )}
            <text x={m.from === m.to ? x1 + 54 : (x1 + x2) / 2} y={m.from === m.to ? y + 4 : y + 2} textAnchor={m.from === m.to ? 'start' : 'middle'} fill={failed ? '#f2555a' : '#e6ecf5'} fontSize="12.5" fontWeight={current || failed ? 600 : 500}>
              {i + 1}. {m.label}
              {failed ? '  (fails here)' : ''}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export const ProtocolExplorerView: React.FC = () => {
  const [id, setId] = useState(PROTOCOLS[0].id);
  const [upto, setUpto] = useState(PROTOCOLS[0].messages.length - 1);
  const [failure, setFailure] = useState<number | null>(null);
  const [playing, setPlaying] = useState(false);
  const p = PROTOCOLS.find((x) => x.id === id)!;
  const f = failure === null ? null : p.failures[failure];
  const shownMsg = p.messages[Math.min(f ? f.at : upto, p.messages.length - 1)];

  useEffect(() => {
    if (!playing) return;
    if (upto >= p.messages.length - 1) {
      setPlaying(false);
      return;
    }
    const t = setTimeout(() => setUpto((u) => u + 1), reduced() ? 0 : 1500);
    return () => clearTimeout(t);
  }, [playing, upto, p.messages.length]);

  const open = (pid: string) => {
    setId(pid);
    setFailure(null);
    setUpto(0);
    setPlaying(true);
  };

  return (
    <div className="space-y-8">
      <header className="max-w-3xl">
        <h1 className="font-display text-3xl sm:text-4xl font-semibold tracking-[-0.02em] text-paper" style={{ textWrap: 'balance' }}>
          Nine protocols keep an agent honest. Here is what each one sends, signs and checks.
        </h1>
        <p className="mt-3 text-[15px] leading-relaxed text-quiet max-w-2xl">
          Choose a protocol to watch its messages in order, then break it: each failure shows where it stops and what the caller gets back.
        </p>
      </header>

      <div className="grid grid-cols-1 lg:grid-cols-[240px_minmax(0,1fr)] gap-6 items-start">
        <nav aria-label="Protocols" className="lg:sticky lg:top-24 space-y-4">
          {LAYERS.filter((l) => PROTOCOLS.some((x) => x.layer === l)).map((layer) => (
            <div key={layer}>
              <p className="text-[12px] font-medium text-[#6f8098] mb-1.5">{layer}</p>
              <ul className="space-y-1">
                {PROTOCOLS.filter((x) => x.layer === layer).map((x) => (
                  <li key={x.id}>
                    <button
                      type="button"
                      onClick={() => open(x.id)}
                      aria-current={x.id === id ? 'true' : undefined}
                      className={`w-full text-left rounded-lg px-3 py-2 text-[13.5px] leading-snug transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-tether ${
                        x.id === id ? 'bg-tether/12 text-paper border-l-2 border-tether' : 'text-quiet hover:text-paper hover:bg-ink-2'
                      }`}
                    >
                      {x.name}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>

        <article key={p.id} className="step-enter space-y-6 min-w-0">
          <div>
            <h2 className="font-display text-2xl font-semibold text-paper">{p.name}</h2>
            <p className="mt-2 text-[15px] text-paper max-w-3xl">{p.oneLine}</p>
            <p className="mt-2 text-[14px] leading-relaxed text-quiet max-w-3xl">{p.why}</p>
          </div>

          <section className="rounded-2xl border border-line bg-ink p-4" aria-label="Message sequence">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-2">
              <h3 className="text-[14px] font-semibold text-paper">{f ? `Breaking it: ${f.name}` : 'Messages in order'}</h3>
              <div className="flex items-center gap-1.5">
                <button type="button" onClick={() => { setFailure(null); if (upto >= p.messages.length - 1) setUpto(0); setPlaying(!playing); }} aria-label={playing ? 'Pause' : 'Play'} className="grid h-8 w-8 place-items-center rounded-lg border border-line bg-ink-2 text-paper hover:border-tether/60 cursor-pointer focus-visible:outline-2 focus-visible:outline-tether">
                  {playing ? <Pause className="w-4 h-4" /> : <Play className="w-4 h-4" />}
                </button>
                <button type="button" onClick={() => { setFailure(null); setPlaying(false); setUpto(p.messages.length - 1); }} aria-label="Show all messages" className="grid h-8 w-8 place-items-center rounded-lg border border-line bg-ink-2 text-paper hover:border-tether/60 cursor-pointer focus-visible:outline-2 focus-visible:outline-tether">
                  <RotateCcw className="w-4 h-4" />
                </button>
              </div>
            </div>
            <div className="overflow-x-auto">
              <Sequence p={p} upto={f ? f.at : upto} failAt={f ? f.at : null} />
            </div>
            <div className="mt-3 flex flex-wrap gap-1.5" aria-label="Pick a message">
              {p.messages.map((m, i) => (
                <button key={i} type="button" onClick={() => { setFailure(null); setPlaying(false); setUpto(i); }} className={`rounded-md border px-2 py-1 text-[12px] cursor-pointer focus-visible:outline-2 focus-visible:outline-tether ${!f && i === upto ? 'border-tether/70 text-paper bg-tether/10' : 'border-line text-quiet hover:text-paper'}`}>
                  {i + 1}. {m.label}
                </button>
              ))}
            </div>
            <div key={`${p.id}-${upto}-${failure}`} className="step-enter mt-4 rounded-xl border border-line bg-[#0b1422] p-4">
              {f ? (
                <>
                  <p className="text-[13px] font-semibold text-deny">Result: {f.result}</p>
                  <p className="mt-1 text-[14px] text-[#c9d4e3]">{f.why}</p>
                  <p className="mt-2 text-[12.5px] text-quiet">Stops at message {f.at + 1}, {shownMsg.label.toLowerCase()}.</p>
                </>
              ) : (
                <>
                  <p className="text-[13px] font-semibold text-paper">{shownMsg.label}</p>
                  <p className="mt-1 text-[14px] leading-relaxed text-[#c9d4e3]">{shownMsg.detail}</p>
                  {shownMsg.wire && <pre className="mt-3 whitespace-pre-wrap break-all text-[12px] leading-relaxed text-[#b8c6da]">{shownMsg.wire}</pre>}
                </>
              )}
            </div>
          </section>

          <section aria-label="Break it">
            <h3 className="text-[14px] font-semibold text-paper mb-2">Break it</h3>
            <div className="flex flex-wrap gap-2">
              {p.failures.map((x, i) => (
                <button key={x.name} type="button" aria-pressed={failure === i} onClick={() => { setPlaying(false); setFailure(failure === i ? null : i); }} className={`rounded-lg border px-3 py-1.5 text-[13px] cursor-pointer focus-visible:outline-2 focus-visible:outline-deny ${failure === i ? 'border-deny/70 bg-deny/10 text-paper' : 'border-line text-quiet hover:text-paper hover:border-deny/40'}`}>
                  {x.name}
                </button>
              ))}
            </div>
          </section>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
            <section className="md:col-span-1">
              <h3 className="text-[14px] font-semibold text-paper mb-2">Cryptography</h3>
              <dl className="space-y-2">
                {p.algorithms.map((a) => (
                  <div key={a.name}>
                    <dt className="text-[13px] text-note">{a.name}</dt>
                    <dd className="text-[13px] text-quiet">{a.use}</dd>
                  </div>
                ))}
              </dl>
            </section>
            <section>
              <h3 className="text-[14px] font-semibold text-paper mb-2">Why it helps</h3>
              <ul className="space-y-1.5 text-[13px] text-[#c9d4e3] list-disc pl-4 marker:text-tether">
                {p.pros.map((x) => <li key={x}>{x}</li>)}
              </ul>
            </section>
            <section>
              <h3 className="text-[14px] font-semibold text-paper mb-2">Limits today</h3>
              <ul className="space-y-1.5 text-[13px] text-[#c9d4e3] list-disc pl-4 marker:text-signal">
                {p.cons.map((x) => <li key={x}>{x}</li>)}
              </ul>
            </section>
          </div>
          <p className="text-[12.5px] text-quiet">
            Code <code className="text-[#b8c6da]">{p.code}</code>. Evidence <code className="text-[#b8c6da]">{p.evidence}</code>.
          </p>
        </article>
      </div>

      <section className="rounded-2xl border border-line bg-ink p-5 space-y-4" aria-label="Every algorithm and where it is used">
        <h2 className="font-display text-xl font-semibold text-paper">Every algorithm, and where it is used</h2>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-left text-[13px]">
            <thead className="text-quiet">
              <tr className="border-b border-line">
                <th className="py-2 pr-4 font-medium">Algorithm</th>
                <th className="py-2 pr-4 font-medium">Kind</th>
                <th className="py-2 pr-4 font-medium">Used for</th>
                <th className="py-2 font-medium">Key held by</th>
              </tr>
            </thead>
            <tbody>
              {CRYPTO_MAP.map((c) => (
                <tr key={c.alg} className="border-b border-line/60 align-top">
                  <td className="py-2.5 pr-4 text-note font-medium whitespace-nowrap">{c.alg}</td>
                  <td className="py-2.5 pr-4 text-quiet whitespace-nowrap">{c.family}</td>
                  <td className="py-2.5 pr-4 text-paper">{c.where.join(', ')}</td>
                  <td className="py-2.5 text-quiet">{c.keyHolder}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="text-[13px] text-quiet max-w-3xl">
          Every signature starts with a label naming its purpose, so a signature made for one protocol can never be replayed as another:{' '}
          {DOMAINS.map((d, i) => (
            <React.Fragment key={d}>
              <code className="text-[#b8c6da]">{d}</code>
              {i < DOMAINS.length - 1 ? ', ' : '.'}
            </React.Fragment>
          ))}
        </p>
      </section>
    </div>
  );
};
