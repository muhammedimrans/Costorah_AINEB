import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Pause, Play, RotateCcw, SkipBack, SkipForward } from 'lucide-react';
import { NODES, NodeId, SCENARIOS, STAGES, STATUS_COLOR, STATUS_LABEL, StepStatus, ZONES } from '../lib/flowData';
import { PLAIN_NODE, PLAIN_SCENARIO, PLAIN_STAGE, PLAIN_STAGE_WHY } from '../lib/plainData';

const NODE_W = 150;
const NODE_H = 54;
const STEP_MS = 2600;
const MOVE_MS = 750;
const node = (id: NodeId) => NODES.find((n) => n.id === id)!;

const prefersReducedMotion = () => typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

/** Every connection any scenario uses, drawn faintly so the reader sees the whole system before anything moves. */
const ALL_EDGES: [NodeId, NodeId][] = (() => {
  const seen = new Set<string>();
  const out: [NodeId, NodeId][] = [];
  for (const s of SCENARIOS) {
    for (const st of s.steps) {
      if (st.from === st.to) continue;
      const k = [st.from, st.to].sort().join('|');
      if (!seen.has(k)) {
        seen.add(k);
        out.push([st.from, st.to]);
      }
    }
  }
  return out;
})();

function StatusPill({ status }: { status: StepStatus }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[12px] font-medium" style={{ color: STATUS_COLOR[status], borderColor: `${STATUS_COLOR[status]}66`, background: `${STATUS_COLOR[status]}14` }}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: STATUS_COLOR[status] }} aria-hidden="true" />
      {STATUS_LABEL[status]}
    </span>
  );
}

export const TrafficFlowView: React.FC = () => {
  const [scenarioId, setScenarioId] = useState('allowed');
  const [eng, setEng] = useState(false); // plain words by default; engineering detail on request
  const [step, setStep] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [progress, setProgress] = useState(1); // 0..1 packet position along the current edge
  const firstLoad = useRef(true);
  const scenario = SCENARIOS.find((s) => s.id === scenarioId)!;
  const cur = scenario.steps[step];
  const atEnd = step === scenario.steps.length - 1;

  // one autoplay of the allowed request on first load: the page's single orchestrated moment
  useEffect(() => {
    if (firstLoad.current) {
      firstLoad.current = false;
      if (!prefersReducedMotion()) {
        const t = setTimeout(() => setPlaying(true), 1400);
        return () => clearTimeout(t);
      }
    }
  }, []);

  // packet animation for the current step
  useEffect(() => {
    if (prefersReducedMotion()) {
      setProgress(1);
      return;
    }
    let raf = 0;
    const t0 = performance.now();
    setProgress(0);
    const tick = (t: number) => {
      const p = Math.min(1, (t - t0) / MOVE_MS);
      setProgress(p);
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [scenarioId, step]);

  // autoplay through the steps
  useEffect(() => {
    if (!playing) return;
    if (atEnd) {
      setPlaying(false);
      return;
    }
    const t = setTimeout(() => setStep((s) => s + 1), STEP_MS);
    return () => clearTimeout(t);
  }, [playing, step, atEnd]);

  const choose = (id: string) => {
    setScenarioId(id);
    setStep(0);
    setPlaying(true);
  };

  // edges already travelled in this scenario, with the colour of the step that used them last
  const travelled = useMemo(() => {
    const m = new Map<string, StepStatus>();
    scenario.steps.slice(0, step).forEach((s) => {
      if (s.from !== s.to) m.set(`${s.from}|${s.to}`, s.status);
    });
    return m;
  }, [scenario, step]);

  // gateway pipeline state up to this step
  const pipeline = useMemo(() => {
    const reached = scenario.steps.slice(0, step + 1).filter((s) => s.stage);
    if (reached.length === 0) return null;
    const last = reached[reached.length - 1];
    const lastIdx = STAGES.findIndex((x) => x.id === last.stage);
    const maxIdx = Math.max(...reached.map((s) => STAGES.findIndex((x) => x.id === s.stage)));
    return STAGES.map((st, i) => {
      if (i === lastIdx) return { ...st, state: last.status === 'deny' ? 'deny' : last.status === 'ok' ? 'ok' : 'check' } as const;
      if (i < lastIdx || (i <= maxIdx && last.status !== 'deny')) return { ...st, state: 'ok' } as const;
      return { ...st, state: 'idle' } as const;
    });
  }, [scenario, step]);

  const a = node(cur.from);
  const b = node(cur.to);
  const self = cur.from === cur.to;
  const px = a.x + (b.x - a.x) * progress;
  const py = a.y + (b.y - a.y) * progress;
  const color = STATUS_COLOR[cur.status];

  return (
    <div className="space-y-6">
      <header className="max-w-3xl">
        <h1 className="font-display text-[34px] sm:text-[44px] font-bold leading-[1.05] tracking-[-0.025em] text-paper" style={{ textWrap: 'balance' }}>
          Follow one request from an AI agent to the system it wants, past every check.
        </h1>
        <p className="mt-4 text-[17px] leading-relaxed text-slate-300 max-w-2xl">
          Pick a situation and watch it travel. Each step says in plain words what is happening. Switch to engineering detail to see the protocol on the wire, the cryptography and the code that decides it.
        </p>
      </header>

      <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Level of detail">
        {[
          [false, 'Plain words'],
          [true, 'Engineering detail'],
        ].map(([v, l]) => (
          <button
            key={String(l)}
            type="button"
            aria-pressed={eng === v}
            onClick={() => setEng(v as boolean)}
            className={`rounded-full px-4 py-1.5 text-[14px] font-semibold transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-tether ${eng === v ? 'bg-paper text-[#12101c]' : 'text-slate-300 ring-1 ring-slate-700 hover:text-paper'}`}
          >
            {l as string}
          </button>
        ))}
      </div>

      <div role="tablist" aria-label="Scenarios" className="flex flex-wrap gap-2">
        {SCENARIOS.map((s) => (
          <button
            key={s.id}
            role="tab"
            aria-selected={s.id === scenarioId}
            type="button"
            onClick={() => choose(s.id)}
            className={`rounded-lg border px-3 py-1.5 text-[14px] font-medium transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-tether ${
              s.id === scenarioId ? 'border-tether/70 bg-tether/10 text-paper' : 'border-line bg-ink text-slate-300 hover:text-paper hover:border-quiet/60'
            }`}
          >
            {eng ? s.name : PLAIN_SCENARIO[s.id]?.name ?? s.name}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_380px] gap-5 items-start">
        {/* the route map */}
        <section aria-label="Network map" className="rounded-2xl border border-line bg-ink p-3 sm:p-4">
          {eng || !PLAIN_SCENARIO[scenario.id] ? (
            <p className="px-1 pb-3 text-[14px] text-paper">{scenario.summary}</p>
          ) : (
            <div className="px-1 pb-4">
              <p className="text-[16px] leading-relaxed text-paper">{PLAIN_SCENARIO[scenario.id].plain}</p>
              <p className="mt-2 border-l-2 border-tether pl-3 text-[14.5px] leading-relaxed text-slate-300">
                <span className="font-semibold text-paper">In everyday terms: </span>
                {PLAIN_SCENARIO[scenario.id].likeThis}
              </p>
            </div>
          )}
          <p className="px-1 pb-2 text-[12.5px] text-quiet md:hidden">Scroll the map sideways to see every component.</p>
          <div className="overflow-x-auto">
            <svg viewBox="0 0 1000 560" className="min-w-[760px] w-full h-auto" role="img" aria-label={`Step ${step + 1}: ${cur.title}`}>
              <defs>
                <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
                  <feGaussianBlur stdDeviation="4" result="b" />
                  <feMerge>
                    <feMergeNode in="b" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>
              {ZONES.map((z, i) => (
                <g key={z.id}>
                  <rect x={z.x + 4} y={4} width={z.w - 8} height={552} rx={14} fill={i % 2 ? '#1a1726' : '#1a1726'} stroke="#272236" />
                  <text x={z.x + 16} y={30} fill="#8e87a6" fontSize="12" fontWeight={500}>
                    {z.label}
                  </text>
                </g>
              ))}
              {ALL_EDGES.map(([f, t]) => {
                const A = node(f);
                const B = node(t);
                const k1 = `${f}|${t}`;
                const k2 = `${t}|${f}`;
                const used = travelled.get(k1) ?? travelled.get(k2);
                const active = !self && ((cur.from === f && cur.to === t) || (cur.from === t && cur.to === f));
                return (
                  <line
                    key={k1}
                    x1={A.x}
                    y1={A.y}
                    x2={B.x}
                    y2={B.y}
                    stroke={active ? color : used ? STATUS_COLOR[used] : '#3a344f'}
                    strokeWidth={active ? 2.5 : used ? 2 : 1.2}
                    strokeOpacity={active ? 1 : used ? 0.7 : 0.8}
                    className={active ? 'flow-trail' : undefined}
                  />
                );
              })}
              {NODES.map((n) => {
                const involved = n.id === cur.from || n.id === cur.to;
                const isGw = n.id === 'gw';
                return (
                  <g key={n.id} transform={`translate(${n.x - NODE_W / 2}, ${n.y - NODE_H / 2})`}>
                    <rect
                      width={NODE_W}
                      height={NODE_H}
                      rx={isGw ? 16 : 10}
                      fill={involved ? '#262040' : '#1b1828'}
                      stroke={involved ? color : isGw ? '#5ed6b9' : '#463f5e'}
                      strokeWidth={involved ? 2 : isGw ? 1.5 : 1}
                      filter={involved && self && n.id === cur.from ? 'url(#glow)' : undefined}
                    />
                    <text x={14} y={23} fill="#ece9f4" fontSize="14" fontWeight={600}>
                      {n.label}
                    </text>
                    <text x={14} y={41} fill="#a7a0bd" fontSize="11.5">
                      {eng ? n.sub : PLAIN_NODE[n.id] ?? n.sub}
                    </text>
                  </g>
                );
              })}
              {self ? (
                <circle cx={a.x} cy={a.y} r={NODE_W / 2 + 8 * (1 - progress)} fill="none" stroke={color} strokeOpacity={1 - progress} strokeWidth={2} />
              ) : (
                <g filter="url(#glow)">
                  <circle cx={px} cy={py} r={7} fill={color} />
                  <circle cx={px} cy={py} r={3} fill="#1b1828" />
                </g>
              )}
            </svg>
          </div>

          {/* transport */}
          <div className="mt-3 flex flex-wrap items-center justify-between gap-3 px-1">
            <div className="flex items-center gap-1.5">
              {[
                { label: 'Previous step', icon: <SkipBack className="w-4 h-4" />, on: () => { setPlaying(false); setStep((s) => Math.max(0, s - 1)); }, disabled: step === 0 },
                { label: playing ? 'Pause' : atEnd ? 'Play again' : 'Play', icon: playing ? <Pause className="w-4 h-4" /> : <Play className="w-4 h-4" />, on: () => { if (atEnd && !playing) setStep(0); setPlaying(!playing); }, disabled: false },
                { label: 'Next step', icon: <SkipForward className="w-4 h-4" />, on: () => { setPlaying(false); setStep((s) => Math.min(scenario.steps.length - 1, s + 1)); }, disabled: atEnd },
                { label: 'Restart', icon: <RotateCcw className="w-4 h-4" />, on: () => { setStep(0); setPlaying(false); }, disabled: step === 0 },
              ].map((c) => (
                <button
                  key={c.label}
                  type="button"
                  onClick={c.on}
                  disabled={c.disabled}
                  aria-label={c.label}
                  title={c.label}
                  className="grid h-9 w-9 place-items-center rounded-lg border border-line bg-ink-2 text-paper transition-colors hover:border-tether/60 disabled:opacity-35 disabled:cursor-not-allowed cursor-pointer focus-visible:outline-2 focus-visible:outline-tether"
                >
                  {c.icon}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-1" aria-label={`Step ${step + 1} of ${scenario.steps.length}`}>
              {scenario.steps.map((s, i) => (
                <button
                  key={i}
                  type="button"
                  aria-label={`Go to step ${i + 1}: ${s.title}`}
                  onClick={() => { setPlaying(false); setStep(i); }}
                  className="h-2 rounded-full transition-all cursor-pointer"
                  style={{ width: i === step ? 22 : 8, background: i <= step ? STATUS_COLOR[s.status] : '#3a344f' }}
                />
              ))}
            </div>
          </div>
        </section>

        {/* inspector */}
        <aside aria-live="polite" className="rounded-2xl border border-line bg-ink p-5 space-y-4">
          <div key={`${scenarioId}-${step}`} className="step-enter space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px] text-quiet">
                Step {step + 1} of {scenario.steps.length}: {node(cur.from).label}
                {cur.from !== cur.to ? ` to ${node(cur.to).label}` : ''}
              </span>
              <StatusPill status={cur.status} />
            </div>
            <h2 className="font-display text-xl font-semibold text-paper leading-snug">{cur.title}</h2>
            {cur.stage && !eng && (
              <p className="rounded-lg bg-[#12101c] px-3 py-2 text-[14px] text-paper">
                <span className="text-slate-400">The checkpoint asks: </span>
                {PLAIN_STAGE[cur.stage]}
              </p>
            )}
            {eng && <p className="text-[13px] text-tether">{cur.protocol}</p>}
            {!eng && cur.stage && PLAIN_STAGE_WHY[cur.stage] ? (
              <>
                <p className="text-[15px] leading-relaxed text-[#d7d2e5]">{PLAIN_STAGE_WHY[cur.stage]}</p>
                <details>
                  <summary className="cursor-pointer text-[13px] text-slate-400 hover:text-slate-200">Technical description of this step</summary>
                  <p className="mt-2 text-[13.5px] leading-relaxed text-slate-300">{cur.detail}</p>
                </details>
              </>
            ) : (
              <p className="text-[14.5px] leading-relaxed text-[#d7d2e5]">{cur.detail}</p>
            )}
            {eng && cur.wire && <pre className="whitespace-pre-wrap break-all rounded-lg border border-line bg-[#12101c] p-3 text-[12px] leading-relaxed text-[#c9c3da]">{cur.wire}</pre>}
            {eng && cur.crypto && (
              <ul className="flex flex-wrap gap-1.5" aria-label="Cryptography in this step">
                {cur.crypto.map((c) => (
                  <li key={c} className="rounded-md border border-note/30 bg-note/10 px-2 py-0.5 text-[12px] text-note">
                    {c}
                  </li>
                ))}
              </ul>
            )}
            {eng && cur.code && <p className="text-[12px] text-quiet">Code: <code className="text-[#c9c3da]">{cur.code}</code></p>}
          </div>

          <div className="border-t border-line pt-4">
            <h3 className="text-[14px] font-semibold text-paper">{eng ? 'Gateway pipeline' : 'The checkpoint’s questions, in order'}</h3>
            {pipeline ? (
              <ol className="mt-2 space-y-1">
                {pipeline.map((p) => (
                  <li key={p.id} className={`flex items-start gap-2 ${eng ? 'text-[12.5px]' : 'text-[13.5px]'}`} title={p.note}>
                    <span
                      className="mt-1 h-2.5 w-2.5 shrink-0 rounded-full border"
                      style={{
                        background: p.state === 'idle' ? 'transparent' : STATUS_COLOR[p.state as StepStatus],
                        borderColor: p.state === 'idle' ? '#4e4766' : STATUS_COLOR[p.state as StepStatus],
                      }}
                      aria-hidden="true"
                    />
                    <span className={p.state === 'idle' ? 'text-[#7a7393]' : 'text-paper'}>
                      {eng ? p.label : PLAIN_STAGE[p.id] ?? p.label}
                      {p.state === 'deny' && <span className="text-deny"> (refused here)</span>}
                    </span>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="mt-2 text-[12.5px] text-quiet">{eng ? 'This scenario does not go through the gateway pipeline.' : 'In this situation the request never reaches the checkpoint’s questions.'}</p>
            )}
          </div>

          {atEnd && (
            <div className="step-enter rounded-lg border p-3" style={{ borderColor: `${STATUS_COLOR[scenario.outcomeStatus]}66`, background: `${STATUS_COLOR[scenario.outcomeStatus]}12` }}>
              <p className="text-[13px] font-semibold" style={{ color: STATUS_COLOR[scenario.outcomeStatus] }}>
                Outcome
              </p>
              <p className="mt-1 text-[13.5px] text-paper">{scenario.outcome}</p>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
};
