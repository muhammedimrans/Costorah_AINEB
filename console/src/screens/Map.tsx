import { useMemo, useState } from 'react';
import { Me } from '../api.ts';
import type { Feed, Go } from '../App.tsx';
import { Card, Chips, Empty, Segmented, shortAgent, shortHuman, Title, useNow } from '../ui.tsx';

type Node = { id: string; label: string; n: number; refused: number };
type Edge = { a: string; b: string; n: number; refused: number };
const REFUSED = new Set(['deny', 'blocked', 'unauthenticated', 'sink', 'error', 'rate_limited', 'approval_required']);
const MAXN = 14;

/** Who works through which agent, and where those agents go: people → agents → destinations, from what the gateways saw. */
export default function MapScreen({ me, feed, go }: { me: Me; feed: Feed; go: Go }) {
  const now = useNow(10000);
  const [win, setWin] = useState<'900' | '3600' | 'all'>('3600');
  const [show, setShow] = useState<'all' | 'refused'>('all');
  const [focus, setFocus] = useState<string | null>(null);
  const g = useMemo(() => {
    const people = new Map<string, Node>();
    const agents = new Map<string, Node>();
    const routes = new Map<string, Node>();
    const e1 = new Map<string, Edge>();
    const e2 = new Map<string, Edge>();
    const bump = (m: Map<string, Node>, id: string, label: string, bad: boolean) => {
      const x = m.get(id) || { id, label, n: 0, refused: 0 };
      x.n++;
      x.refused += bad ? 1 : 0;
      m.set(id, x);
    };
    const edge = (m: Map<string, Edge>, a: string, b: string, bad: boolean) => {
      const k = `${a}\u0000${b}`;
      const x = m.get(k) || { a, b, n: 0, refused: 0 };
      x.n++;
      x.refused += bad ? 1 : 0;
      m.set(k, x);
    };
    for (const e of feed.events) {
      if (e.kind !== 'request' || !e.agent) continue;
      if (win !== 'all' && now - e.ts > Number(win)) continue;
      const bad = REFUSED.has(e.decision);
      if (show === 'refused' && !bad) continue;
      const p = `p:${e.human || '(nobody)'}`;
      const a = `a:${e.agent}`;
      const r = `r:${e.route || '(no route)'}`;
      bump(people, p, shortHuman(e.human), bad);
      bump(agents, a, shortAgent(e.agent), bad);
      bump(routes, r, e.route || 'no route', bad);
      edge(e1, p, a, bad);
      edge(e2, a, r, bad);
    }
    const top = (m: Map<string, Node>) => [...m.values()].sort((x, y) => y.n - x.n).slice(0, MAXN);
    const cols = [top(people), top(agents), top(routes)];
    const keep = new Set(cols.flat().map((x) => x.id));
    const edges = [...e1.values(), ...e2.values()].filter((x) => keep.has(x.a) && keep.has(x.b));
    return { cols, edges, hidden: people.size + agents.size + routes.size - keep.size };
  }, [feed.events, now, win, show]);

  const W = 1100;
  const rowH = 46;
  const H = Math.max(260, Math.max(...g.cols.map((c) => c.length)) * rowH + 40);
  const X = [150, 550, 950];
  const pos = new Map<string, { x: number; y: number }>();
  g.cols.forEach((c, ci) => c.forEach((n, i) => pos.set(n.id, { x: X[ci], y: 30 + i * rowH + ((H - 40 - c.length * rowH) / 2 + rowH / 2) })));
  const maxE = Math.max(1, ...g.edges.map((e) => e.n));
  const near = new Set<string>();
  if (focus) {
    near.add(focus);
    for (const e of g.edges) {
      if (e.a === focus) near.add(e.b);
      if (e.b === focus) near.add(e.a);
    }
    // carry on one more step for an agent's person and destinations
    for (const e of g.edges) if (focus.startsWith('p:') && near.has(e.a) && e.a.startsWith('a:')) near.add(e.b);
    for (const e of g.edges) if (focus.startsWith('r:') && near.has(e.b) && e.b.startsWith('a:')) near.add(e.a);
  }
  const on = (id: string) => !focus || near.has(id);
  const open = (id: string) => (id.startsWith('p:') ? go('people', id.slice(2)) : id.startsWith('a:') ? go('agents', id.slice(2)) : go('live', { q: id.slice(2) === '(no route)' ? '' : id.slice(2) }));

  return (
    <>
      <Title sub="Who hands work to which agent, and where each agent goes, from what the gateways decided. Thicker lines carry more requests; red lines include refused or held requests. Point at a name to follow its links; click to open it.">Map</Title>
      <div className="mb-5 flex flex-wrap items-center gap-3">
        <Segmented
          label="Time window"
          items={[
            { id: '900', label: '15 min' },
            { id: '3600', label: '1 hour' },
            { id: 'all', label: 'Everything in the feed' },
          ]}
          value={win}
          onChange={setWin}
        />
        <Chips
          label="Show"
          items={[
            { id: 'all', label: 'All requests' },
            { id: 'refused', label: 'Refused or held only' },
          ]}
          value={show}
          onChange={setShow}
        />
      </div>
      {g.cols[1].length === 0 ? (
        <Empty title="Nothing to draw yet">The map fills in as agents make requests through the gateways.</Empty>
      ) : (
        <Card className="overflow-x-auto">
          <div className="mb-2 grid min-w-[900px] grid-cols-3 text-center text-sm text-quiet">
            <span>People</span>
            <span>Agents</span>
            <span>Destinations</span>
          </div>
          <svg viewBox={`0 0 ${W} ${H}`} className="min-w-[900px]" style={{ width: '100%', height: H }} role="img" aria-label="People, agents and destinations">
            {g.edges.map((e) => {
              const a = pos.get(e.a)!;
              const b = pos.get(e.b)!;
              const x1 = a.x + 120;
              const x2 = b.x - 120;
              const mid = (x1 + x2) / 2;
              const lit = !focus || (near.has(e.a) && near.has(e.b));
              return (
                <path
                  key={`${e.a}-${e.b}`}
                  d={`M${x1},${a.y} C${mid},${a.y} ${mid},${b.y} ${x2},${b.y}`}
                  fill="none"
                  strokeWidth={1.5 + (8 * e.n) / maxE}
                  strokeLinecap="round"
                  className={e.refused ? 'stroke-deny' : 'stroke-olive'}
                  style={{ opacity: lit ? (e.refused ? 0.75 : 0.5) : 0.06, transition: 'opacity 200ms' }}
                >
                  <title>{`${e.n} requests${e.refused ? `, ${e.refused} refused or held` : ''}`}</title>
                </path>
              );
            })}
            {g.cols.flat().map((n) => {
              const p = pos.get(n.id)!;
              const kind = n.id[0];
              return (
                <g key={n.id} transform={`translate(${p.x - 120},${p.y - 17})`} style={{ opacity: on(n.id) ? 1 : 0.25, transition: 'opacity 200ms', cursor: 'pointer' }} onMouseEnter={() => setFocus(n.id)} onMouseLeave={() => setFocus(null)} onClick={() => open(n.id)} role="button" tabIndex={0} aria-label={`${n.label}: ${n.n} requests`} onKeyDown={(e) => e.key === 'Enter' && open(n.id)} onFocus={() => setFocus(n.id)} onBlur={() => setFocus(null)}>
                  <rect width="240" height="34" rx="17" className={kind === 'a' ? 'fill-coal' : 'fill-ink-2 stroke-line'} strokeWidth="1" />
                  <circle cx="17" cy="17" r="5" className={n.refused ? 'fill-deny' : 'fill-lime'} />
                  <text x="30" y="22" className={kind === 'a' ? 'fill-snow' : 'fill-paper'} style={{ fontSize: 14, fontFamily: kind === 'r' ? 'var(--font-mono)' : 'var(--font-sans)' }}>
                    {n.label.length > 22 ? `${n.label.slice(0, 21)}…` : n.label}
                  </text>
                  <text x="228" y="22" textAnchor="end" className={kind === 'a' ? 'fill-snow/60' : 'fill-dim'} style={{ fontSize: 12 }}>
                    {n.n}
                  </text>
                </g>
              );
            })}
          </svg>
          {g.hidden > 0 && <p className="mt-2 text-sm text-quiet">{g.hidden} less busy names are left out; narrow the time window or open Agents to see them all.</p>}
          <p className="mt-2 text-sm text-quiet">Drawn from the last {feed.events.length} decisions this console holds{me.gateways.length > 1 ? ` across ${me.gateways.length} gateways` : ''}.</p>
        </Card>
      )}
    </>
  );
}
