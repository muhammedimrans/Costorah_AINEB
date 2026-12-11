import { useMemo, useState } from 'react';
import { Activity, ArrowRight, Bot, Crosshair, Inbox } from 'lucide-react';
import { api, Ev, Me, Pending } from '../api.ts';
import type { Feed, Go, ScreenId } from '../App.tsx';
import { usePoll } from '../hooks.ts';
import { ago, Button, Card, CardHead, CountUp, Segmented, shortAgent, shortHuman, Title, useNow } from '../ui.tsx';

export interface OverviewData {
  gateways: Array<{ name: string; status: number; body: any }>;
  idsvc: { status: number; body: any } | null;
  ra: Array<{ name: string; status: number; body: any }>;
  attack?: { status: number; body: any } | null;
  hosts?: Array<{ name: string; status: number; body: any }>;
}

const WINDOWS = { '1h': 3600, '6h': 6 * 3600, '24h': 86400 } as const;
type Win = keyof typeof WINDOWS;
const REFUSED = new Set(['deny', 'blocked', 'unauthenticated', 'sink', 'error', 'rate_limited']);

function greeting(user: string) {
  const h = new Date().getHours();
  const part = h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening';
  if (!user.includes('@')) return part;
  const n = user.split('@')[0].split(/[._-]/)[0];
  return `${part}, ${n.charAt(0).toUpperCase()}${n.slice(1)}`;
}
const hhmm = (t: number) => new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });

/** Capsule bars: each a soft track, the decisions inside; the chosen bar is dark with its refusals in lime. */
function DecisionChart({ events, now }: { events: Ev[]; now: number }) {
  const [win, setWin] = useState<Win>('1h');
  const [sel, setSel] = useState<number | null>(null);
  const span = WINDOWS[win];
  const n = 7;
  const step = span / n;
  const buckets = useMemo(() => {
    const b = Array.from({ length: n }, (_, i) => ({ from: now - span + i * step, total: 0, refused: 0, held: 0 }));
    for (const e of events) {
      if (e.kind !== 'request') continue;
      const i = Math.floor((e.ts - (now - span)) / step);
      if (i < 0 || i >= n) continue;
      b[i].total++;
      if (REFUSED.has(e.decision)) b[i].refused++;
      if (e.decision === 'approval_required') b[i].held++;
    }
    return b;
  }, [events, now, span, step]);
  const total = buckets.reduce((a, b) => a + b.total, 0);
  const refused = buckets.reduce((a, b) => a + b.refused, 0);
  const held = buckets.reduce((a, b) => a + b.held, 0);
  const max = Math.max(1, ...buckets.map((b) => b.total));
  const pick = sel ?? n - 1;
  const p = buckets[pick];
  return (
    <Card className="flex flex-col xl:col-span-1">
      <CardHead title="Decisions" sub="Every gateway, every agent" right={<Segmented label="Time window" items={(Object.keys(WINDOWS) as Win[]).map((id) => ({ id, label: id }))} value={win} onChange={(w) => (setWin(w), setSel(null))} />} />
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <p className="num font-display text-[3.2rem] leading-none font-medium tracking-[-0.03em]">
          <CountUp value={total} />
        </p>
        <span className="rounded-full bg-lime-soft px-3 py-1 text-sm text-tether">{total - refused - held} allowed</span>
        {refused > 0 && (
          <a href="#/live?filter=refused" className="rounded-full bg-deny/10 px-3 py-1 text-sm text-deny hover:underline">
            {refused} refused
          </a>
        )}
        {held > 0 && (
          <a href="#/live?filter=held" className="rounded-full bg-orange/15 px-3 py-1 text-sm text-signal hover:underline">
            {held} held
          </a>
        )}
        <span className="ml-auto flex items-center gap-4 text-sm text-quiet">
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-paper" aria-hidden /> Requests
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-lime" aria-hidden /> Refused or held
          </span>
        </span>
      </div>
      <div className="relative mt-6 flex min-h-[240px] flex-1 items-end justify-between gap-3 px-1" role="img" aria-label={`Decisions per ${Math.round(step / 60)} minutes: ${buckets.map((b) => b.total).join(', ')}`}>
        {buckets.map((b, i) => {
          const h = 18 + (82 * b.total) / max;
          const bad = b.total ? ((b.refused + b.held) / b.total) * 100 : 0;
          const on = i === pick;
          return (
            <button key={i} onMouseEnter={() => setSel(i)} onFocus={() => setSel(i)} onClick={() => setSel(i)} aria-label={`${hhmm(b.from)}: ${b.total} decisions`} className="group relative flex h-full flex-1 flex-col items-center justify-end gap-2.5">
              <span className="relative flex h-[210px] w-full max-w-[64px] items-end overflow-hidden rounded-full bg-ink-3/70">
                <span className={`bar-in flex w-full flex-col justify-start overflow-hidden rounded-full ${on ? 'bg-coal' : 'bg-[#cacac6] group-hover:bg-[#b9b9b4] [[data-theme=dark]_&]:bg-[#3a3f3d]'}`} style={{ height: `${h}%`, animationDelay: `${i * 40}ms` }}>
                  {bad > 0 && <span className={`block w-full rounded-full ${on ? 'bg-lime' : 'bg-[#e8e8e3] [[data-theme=dark]_&]:bg-[#59605d]'}`} style={{ height: `${Math.max(14, bad)}%` }} />}
                </span>
              </span>
              <span className={`text-sm ${on ? 'font-medium text-paper' : 'text-quiet'}`}>{hhmm(b.from + step)}</span>
            </button>
          );
        })}
        {p && (
          <div className="pointer-events-none absolute top-0 z-10 w-[190px] rounded-2xl bg-coal px-4 py-3 text-snow shadow-xl transition-all duration-300" style={{ left: `clamp(0px, calc(${((pick + 0.5) / n) * 100}% - 95px), calc(100% - 190px))` }}>
            <p className="text-sm text-snow/60">
              {hhmm(p.from)} to {hhmm(p.from + step)}
            </p>
            <p className="num font-display text-xl font-medium">{p.total} decisions</p>
            <p className="flex items-center gap-2 text-sm">
              <span className="h-2 w-2 rounded-full bg-lime" aria-hidden />
              {p.refused} refused, {p.held} held
            </p>
          </div>
        )}
      </div>
    </Card>
  );
}

function GatewaysCard({ data, feed, me, go }: { data: OverviewData | null; feed: Feed; me: Me; go: (s: ScreenId) => void }) {
  const gws = data?.gateways || [];
  const ok = gws.filter((g) => g.status === 200);
  const fenced = ok.filter((g) => g.body.status === 'fenced').length;
  const records = ok.reduce((a, g) => a + (g.body.audit?.records || 0), 0);
  const live = Object.values(feed.conn).filter((c) => c === 'live').length;
  const blocks = ok.reduce((a, g) => a + (g.body.blocks || 0), 0);
  return (
    <Card tone="glow" className="flex min-h-[320px] flex-col md:min-h-[420px]">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="font-display text-[1.3rem] font-medium">Gateways</h2>
          <p className="max-w-[15ch] text-[0.95rem] opacity-75">Checking every agent request</p>
        </div>
        <span className="flex shrink-0 items-center gap-1.5 rounded-full bg-white/60 py-1 pr-1 pl-2.5 text-[0.82rem] font-medium">
          {fenced ? 'Fenced' : 'Enforcing'}
          <span aria-hidden className={`relative h-5 w-9 rounded-full ${fenced ? 'bg-deny' : 'bg-coal'}`}>
            <span className="absolute top-1 right-1 h-3 w-3 rounded-full bg-white" />
          </span>
        </span>
      </div>
      <div className="mt-auto">
        <p className="text-[0.95rem] opacity-75">Signed audit records</p>
        <p className="num font-display text-[2.6rem] leading-tight font-medium tracking-[-0.03em]">
          <CountUp value={records} />
        </p>
        <p className="opacity-80">
          {live} of {me.gateways.length} live{fenced ? `, ${fenced} cut off` : ''}, {blocks} block{blocks === 1 ? '' : 's'} in force
        </p>
        <div className="mt-5 flex gap-2.5">
          {[
            [Activity, 'Open the live feed', 'live'],
            [Bot, 'Agents', 'agents'],
            [ArrowRight, 'Health', 'health'],
          ].map(([Icon, l, to]: any) => (
            <button key={l} aria-label={l} title={l} onClick={() => go(to)} className="grid h-12 w-12 place-items-center rounded-full bg-coal text-snow transition hover:scale-105">
              <Icon size={19} />
            </button>
          ))}
        </div>
      </div>
    </Card>
  );
}

function WaitingCard({ waiting, events, now, go }: { waiting: Pending[]; events: Ev[]; now: number; go: (s: ScreenId) => void }) {
  // the last 30 minutes, one bar a minute: lime when requests were allowed, dark when one was held
  const mins = useMemo(() => {
    const m = Array.from({ length: 30 }, () => ({ n: 0, held: 0 }));
    for (const e of events) {
      if (e.kind !== 'request') continue;
      const i = 29 - Math.floor((now - e.ts) / 60);
      if (i < 0 || i > 29) continue;
      m[i].n++;
      if (e.decision === 'approval_required') m[i].held++;
    }
    return m;
  }, [events, now]);
  const oldest = waiting.length ? Math.min(...waiting.map((w) => w.created)) : null;
  return (
    <Card className="flex flex-col">
      <CardHead title="Needs a person" sub="Held for approval" right={<Button onClick={() => go('approvals')}>Open</Button>} />
      <p className="flex items-baseline gap-2">
        <span className="num font-display text-[2.4rem] leading-none font-medium">
          <CountUp value={waiting.length} />
        </span>
        <span className="text-quiet">{waiting.length === 1 ? 'request' : 'requests'}</span>
        <span className="ml-auto rounded-full bg-ink-3 px-3 py-1 text-sm">{mins.reduce((a, m) => a + m.held, 0)} held in 30 min</span>
      </p>
      <div className="mt-4 flex h-12 items-stretch gap-[3px]" aria-hidden>
        {mins.map((m, i) => (
          <span key={i} className={`flex-1 rounded-full ${m.held ? 'bg-orange' : m.n ? 'bg-lime' : 'bg-ink-3'}`} />
        ))}
      </div>
      <p className="mt-3 text-sm text-quiet">{oldest ? `Oldest asked ${ago(oldest, now)}: ${shortAgent(waiting[waiting.length - 1].agent)} for ${shortHuman(waiting[waiting.length - 1].human)}` : 'Nothing is waiting. Held requests appear here within seconds.'}</p>
    </Card>
  );
}

function LoadCard({ events, now }: { events: Ev[]; now: number }) {
  const per = useMemo(() => {
    const m = Array.from({ length: 60 }, () => 0);
    for (const e of events) {
      if (e.kind !== 'request') continue;
      const i = 59 - Math.floor((now - e.ts) / 60);
      if (i >= 0 && i < 60) m[i]++;
    }
    return m;
  }, [events, now]);
  const peak = Math.max(0, ...per);
  const at = per.lastIndexOf(peak);
  return (
    <Card className="flex flex-col">
      <CardHead title="Request load" sub="Last hour, per minute" />
      <span className="w-fit rounded-full bg-ink-3 px-3 py-1 text-sm">{peak ? `peak at ${hhmm(now - (59 - at) * 60)}` : 'quiet'}</span>
      <div className="mt-auto flex items-end justify-between gap-4 pt-4">
        <p>
          <span className="num block font-display text-[2.4rem] leading-none font-medium">
            <CountUp value={peak} />
          </span>
          <span className="text-sm text-quiet">requests a minute at most</span>
        </p>
        <div className="flex h-16 w-[46%] items-end gap-[2px]" aria-hidden>
          {per.map((v, i) => (
            <span key={i} className={`flex-1 rounded-full ${i === at && peak ? 'bg-coal [[data-theme=dark]_&]:bg-lime' : 'bg-line'}`} style={{ height: `${peak ? Math.max(6, (100 * v) / peak) : 6}%` }} />
          ))}
        </div>
      </div>
    </Card>
  );
}

function AgentsCard({ events, now, go }: { events: Ev[]; now: number; go: Go }) {
  const top = useMemo(() => {
    const m = new Map<string, { agent: string; human: string; n: number }>();
    for (const e of events) {
      if (e.kind !== 'request' || !e.agent || now - e.ts > 3600) continue;
      const x = m.get(e.agent) || { agent: e.agent, human: e.human, n: 0 };
      x.n++;
      m.set(e.agent, x);
    }
    return [...m.values()].sort((a, b) => b.n - a.n);
  }, [events, now]);
  const people = new Set(top.map((t) => t.human)).size;
  const max = Math.max(1, ...top.map((t) => t.n));
  return (
    <Card className="flex flex-col">
      <CardHead title="Agents" sub="Busiest in the last hour" right={<Button onClick={() => go('agents')}>All agents</Button>} />
      <p className="flex flex-wrap items-center gap-3">
        <span className="num font-display text-[2.6rem] leading-none font-medium">
          <CountUp value={top.length} />
        </span>
        <span className="rounded-full bg-lime-soft px-3 py-1 text-sm text-tether">
          for {people} {people === 1 ? 'person' : 'people'}
        </span>
      </p>
      <ul className="mt-5 space-y-2.5">
        {top.slice(0, 4).map((t, i) => (
          <li key={t.agent}>
            <button onClick={() => go('agents', t.agent)} className="flex w-full items-center gap-3 text-left">
              <span className="relative h-9 flex-1 overflow-hidden rounded-full bg-ink-3/70">
                <span className={`absolute inset-y-0 left-0 rounded-full ${i === 0 ? 'bg-lime' : 'bg-lime-soft'}`} style={{ width: `${Math.max(18, (100 * t.n) / max)}%`, transition: 'width 600ms cubic-bezier(.2,.8,.2,1)' }} />
                <span className="relative flex h-full items-center px-4 text-sm font-medium text-coal [[data-theme=dark]_&]:text-paper">
                  {shortAgent(t.agent)}
                  <span className="ml-2 font-normal opacity-60">for {shortHuman(t.human)}</span>
                </span>
              </span>
              <span className="num w-12 text-right text-sm text-quiet">{t.n}</span>
            </button>
          </li>
        ))}
        {top.length === 0 && <li className="text-sm text-quiet">No agent has made a request in the last hour.</li>}
      </ul>
    </Card>
  );
}

function AttackCard({ me, data, go }: { me: Me; data: OverviewData | null; go: (s: ScreenId) => void }) {
  const now = useNow(10000);
  const runs = usePoll(() => (me.attack ? api<{ runs: any[] }>('GET', '/api/attack/v1/runs') : Promise.resolve({ runs: [] })), [me.attack], 15000, () => {});
  const [busy, setBusy] = useState(false);
  const h = data?.attack?.status === 200 ? data.attack.body : null;
  const last = h?.last;
  const recent = (runs.data?.runs || []).slice(0, 10).reverse();
  const run = async () => {
    setBusy(true);
    try {
      await api('POST', '/api/attack/v1/run');
      runs.reload();
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card tone="dark" className="flex min-h-[330px] flex-col">
      <CardHead dark title="Attack runner" sub={h ? `Synthetic attacks on ${h.target}` : 'Forged, replayed and stolen passes, tried on a schedule'} right={me.attack && me.role === 'admin' && (
        <button onClick={run} disabled={busy || h?.running} className="rounded-full bg-lime px-4 py-1.5 text-sm font-medium text-coal disabled:opacity-50">
          {busy || h?.running ? 'Running…' : 'Run a round'}
        </button>
      )} />
      {!me.attack ? (
        <p className="mt-auto text-snow/60">Not connected. Run aineb-attack with --serve and name it in CONSOLE_ATTACK.</p>
      ) : (
        <div className="mt-auto flex flex-wrap items-end justify-between gap-6">
          <div className="w-[230px] rounded-2xl bg-snow p-4 text-coal shadow-xl">
            <p className="text-sm opacity-60">Last round{last ? `, ${ago(last.started, now)}` : ''}</p>
            <p className="font-display text-xl font-medium">{!last ? 'None yet' : !last.control_ok ? 'Normal request failed' : last.alerts.length ? `${last.alerts.length} got through` : `All ${last.denied} refused`}</p>
            {last && <p className="text-sm opacity-70">{last.attacks} attacks in {last.ms} ms</p>}
          </div>
          <div className="flex items-end gap-2" aria-label="Recent rounds">
            {recent.map((r: any) => {
              const clean = r.control_ok && !r.alerts.length;
              return <span key={r.id} title={`#${r.id}: ${clean ? 'all refused' : 'needs a look'}`} className={`h-11 w-11 rounded-full ${clean ? 'bg-lime' : 'bg-deny'} ring-4 ring-coal`} />;
            })}
            <button onClick={() => go('attacks')} aria-label="All rounds" className="grid h-11 w-11 place-items-center rounded-full bg-white/10 text-snow hover:bg-white/20">
              <Crosshair size={18} />
            </button>
          </div>
        </div>
      )}
    </Card>
  );
}

interface Rec {
  tone: 'bad' | 'warn' | 'ok';
  text: string;
  fix?: [string, string]; // label, address
}
/** What to look at next, from what every service reports (the way security dashboards list recommendations). */
function recommendations(me: Me, d: OverviewData | null): Rec[] {
  if (!d) return [];
  const r: Rec[] = [];
  for (const g of d.gateways) {
    if (g.status !== 200) {
      r.push({ tone: 'bad', text: `Gateway ${g.name} is not answering.`, fix: ['Health', '#/health'] });
      continue;
    }
    const h = g.body;
    if (h.status === 'fenced') r.push({ tone: 'bad', text: `Gateway ${g.name} is cut off from the revocation authority and refuses everything.`, fix: ['Health', '#/health'] });
    if (!h.revocation?.configured) r.push({ tone: 'warn', text: `Gateway ${g.name} has no revocation authority: cancelling an agent or a person cannot reach it.`, fix: ['Setup', '#/setup'] });
    if (h.nonce_store?.kind === 'memory' && d.gateways.length > 1) r.push({ tone: 'warn', text: `Gateway ${g.name} remembers used requests only in memory: a request could be replayed to another gateway.`, fix: ['Setup', '#/setup'] });
    if (!h.waf?.configured) r.push({ tone: 'warn', text: `Gateway ${g.name} has no web firewall in front of the protected services.`, fix: ['Setup', '#/setup'] });
    else if (h.waf.errors_total > 0) r.push({ tone: 'warn', text: `The web firewall on ${g.name} failed ${h.waf.errors_total} times.`, fix: ['Health', '#/health'] });
  }
  if (!me.idsvc) r.push({ tone: 'warn', text: 'No identity service connected: people cannot sign agents in with Entra ID or Okta, and there are no grants.', fix: ['Setup', '#/setup'] });
  if (!me.sso) r.push({ tone: 'warn', text: 'People sign in to this console with a shared password. Move sign-in to your organisation accounts.', fix: ['Setup', '#/setup'] });
  if (!me.attack) r.push({ tone: 'warn', text: 'No attack runner: nothing checks, again and again, that forged or stolen passes are refused.', fix: ['Attacks', '#/attacks'] });
  else if (d.attack?.status === 200 && d.attack.body.last && (!d.attack.body.last.control_ok || d.attack.body.last.alerts?.length)) r.push({ tone: 'bad', text: 'The last attack round found a problem.', fix: ['Attacks', '#/attacks'] });
  if (!me.hosts.length) r.push({ tone: 'warn', text: 'No host agent: agents on people’s machines could reach model APIs without the gateway, unseen.', fix: ['Hosts', '#/hosts'] });
  for (const h of d.hosts || [])
    if (h.status === 200 && (h.body.counts?.bypass || h.body.counts?.unconfined)) r.push({ tone: h.body.counts.bypass ? 'bad' : 'warn', text: `${h.name}: ${h.body.counts.unconfined} agents not confined${h.body.counts.bypass ? `, ${h.body.counts.bypass} connections around the gateway` : ''}.`, fix: ['Hosts', '#/hosts'] });
  if (!me.grafana) r.push({ tone: 'ok', text: 'Link a Grafana traffic dashboard with CONSOLE_GRAFANA_URL to watch traffic over weeks.', fix: ['Traffic', '#/traffic'] });
  return r.sort((a, b) => ['bad', 'warn', 'ok'].indexOf(a.tone) - ['bad', 'warn', 'ok'].indexOf(b.tone));
}

function Recommendations({ me, data }: { me: Me; data: OverviewData | null }) {
  const recs = recommendations(me, data);
  const [all, setAll] = useState(false);
  const shown = all ? recs : recs.slice(0, 5);
  return (
    <Card className="mt-4">
      <CardHead title="Recommendations" sub={recs.length ? `${recs.filter((x) => x.tone !== 'ok').length} things to look at, most urgent first` : 'Nothing to fix right now'} right={recs.length > 5 && <Button onClick={() => setAll(!all)}>{all ? 'Fewer' : `All ${recs.length}`}</Button>} />
      {recs.length === 0 ? (
        <p className="text-quiet">Every gateway answers, is linked to the revocation authority, and the latest checks are clean.</p>
      ) : (
        <ul className="divide-y divide-line/70">
          {shown.map((x, i) => (
            <li key={i} className="flex flex-wrap items-center gap-4 py-3">
              <span aria-hidden className={`h-2.5 w-2.5 shrink-0 rounded-full ${x.tone === 'bad' ? 'bg-deny' : x.tone === 'warn' ? 'bg-orange' : 'bg-olive'}`} />
              <span className="min-w-0 flex-1">{x.text}</span>
              {x.fix && (
                <a href={x.fix[1]} className="rounded-full px-4 py-1.5 text-sm ring-1 ring-line hover:ring-paper/30">
                  Open {x.fix[0]}
                </a>
              )}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/** A half-sun of rays: lime for confined agents, grey for the rest. */
function Rays({ share }: { share: number }) {
  const n = 41;
  return (
    <svg viewBox="0 0 200 104" className="mx-auto mt-auto w-full max-w-[260px]" aria-hidden>
      {Array.from({ length: n }, (_, i) => {
        const a = Math.PI - (i / (n - 1)) * Math.PI;
        const on = i / (n - 1) <= share;
        const [r1, r2] = [52, i % 2 ? 92 : 98];
        return <line key={i} x1={100 + r1 * Math.cos(a)} y1={100 - r1 * Math.sin(a)} x2={100 + r2 * Math.cos(a)} y2={100 - r2 * Math.sin(a)} strokeWidth="3.2" strokeLinecap="round" className={on ? 'stroke-lime' : 'stroke-line'} />;
      })}
    </svg>
  );
}

function HostsCard({ data, me, go }: { data: OverviewData | null; me: Me; go: (s: ScreenId) => void }) {
  const hs = (data?.hosts || []).filter((h) => h.status === 200 && h.body.counts);
  const c = hs.reduce((a, h) => ({ agents: a.agents + h.body.counts.agents, confined: a.confined + h.body.counts.confined, bypass: a.bypass + h.body.counts.bypass }), { agents: 0, confined: 0, bypass: 0 });
  return (
    <Card className="flex min-h-[330px] flex-col">
      <CardHead title="Confinement" sub="Agents on people's machines" right={<Button onClick={() => go('hosts')}>Details</Button>} />
      {!me.hosts.length ? (
        <p className="text-quiet">No host agent connected yet.</p>
      ) : (
        <>
          <p className="flex flex-wrap items-baseline gap-2">
            <span className="num font-display text-[2.4rem] leading-none font-medium">{c.agents ? Math.round((100 * c.confined) / c.agents) : 100}%</span>
            <span className="text-quiet">
              confined, {c.agents - c.confined} not{c.bypass ? `, ${c.bypass} around the gateway` : ''}
            </span>
          </p>
          <Rays share={c.agents ? c.confined / c.agents : 1} />
        </>
      )}
    </Card>
  );
}

export default function Overview({ me, feed, waiting, overview, go }: { me: Me; feed: Feed; waiting: Pending[]; overview: OverviewData | null; go: Go }) {
  const now = useNow(5000);
  const hour = feed.events.filter((e) => e.kind === 'request' && now - e.ts <= 3600);
  const refused = hour.filter((e) => REFUSED.has(e.decision)).length;
  const agents = new Set(hour.map((e) => e.agent)).size;
  const date = new Date().toLocaleDateString([], { weekday: 'long', month: 'long', day: 'numeric' });
  return (
    <>
      <Title
        sub={`${date}. ${hour.length} decisions in the last hour, ${refused} refused, ${agents} agent${agents === 1 ? '' : 's'} active.`}
        right={
          <>
            {waiting.length > 0 && (
              <Button size="lg" onClick={() => go('approvals')}>
                <Inbox size={17} aria-hidden /> Review {waiting.length} held
              </Button>
            )}
            <Button kind="go" size="lg" onClick={() => go('live')}>
              <Activity size={17} aria-hidden /> Open the live feed
            </Button>
          </>
        }
      >
        {greeting(me.user)}
      </Title>
      <div className="stagger grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,2.15fr)_minmax(0,1fr)_minmax(0,1.1fr)]">
        <DecisionChart events={feed.events} now={now} />
        <GatewaysCard data={overview} feed={feed} me={me} go={go} />
        <div className="grid gap-4">
          <WaitingCard waiting={waiting} events={feed.events} now={now} go={go} />
          <LoadCard events={feed.events} now={now} />
        </div>
      </div>
      <div className="stagger mt-4 grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.25fr)_minmax(0,1.6fr)_minmax(0,1fr)]">
        <AgentsCard events={feed.events} now={now} go={go} />
        <AttackCard me={me} data={overview} go={go} />
        <HostsCard data={overview} me={me} go={go} />
      </div>
      <Recommendations me={me} data={overview} />
    </>
  );
}
