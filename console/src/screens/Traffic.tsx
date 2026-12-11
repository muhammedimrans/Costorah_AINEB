import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowDownToLine, ArrowUpFromLine, ExternalLink, Gauge, Server } from 'lucide-react';
import { api, gw, Me } from '../api.ts';
import type { Feed, Go } from '../App.tsx';
import { usePoll } from '../hooks.ts';
import { Avatar, buttonCls, bytes, Card, CardHead, Chips, CountUp, DecisionBar, Empty, Export, IconDot, Problem, SearchBox, Segmented, shortAgent, shortHuman, SortBy, Title, Updated, useNow } from '../ui.tsx';

interface Tally {
  requests: number;
  bytes_in: number;
  bytes_out: number;
  refused: number;
}
interface TrafficResp {
  gw_id: string;
  requests: number;
  bytes_in: number;
  bytes_out: number;
  upstream_sent: number;
  upstream_received: number;
  open_connections: number;
  decisions: Record<string, number>;
  routes: Array<Tally & { route: string }>;
  agents: Array<Tally & { agent: string; human: string }>;
  agents_tracked: number;
  other_agents: Tally;
  latency_ms: { p50: number | null; p95: number | null; p99: number | null; mean: number | null; count: number; buckets: Array<{ le_ms: number; count: number }> };
}

const add = (a: Tally, b: Tally): Tally => ({ requests: a.requests + b.requests, bytes_in: a.bytes_in + b.bytes_in, bytes_out: a.bytes_out + b.bytes_out, refused: a.refused + b.refused });
const zero: Tally = { requests: 0, bytes_in: 0, bytes_out: 0, refused: 0 };

/** Per-minute traffic over the last hour, from the live feed (each request carries its size). */
function History({ feed, now, gwSel }: { feed: Feed; now: number; gwSel: string }) {
  const [win, setWin] = useState<'15' | '60'>('60');
  const n = Number(win);
  const mins = useMemo(() => {
    const m = Array.from({ length: n }, () => ({ in: 0, out: 0, req: 0 }));
    for (const e of feed.events) {
      if (e.kind !== 'request' || (gwSel !== 'all' && e.gw !== gwSel)) continue;
      const i = n - 1 - Math.floor((now - e.ts) / 60);
      if (i < 0 || i >= n) continue;
      m[i].in += e.bytes_in || 0;
      m[i].out += e.bytes_out || 0;
      m[i].req++;
    }
    return m;
  }, [feed.events, now, n, gwSel]);
  const max = Math.max(1, ...mins.map((x) => Math.max(x.in, x.out)));
  const [hover, setHover] = useState<number | null>(null);
  const h = hover ?? n - 1;
  const at = (i: number) => new Date((now - (n - 1 - i) * 60) * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  const path = (k: 'in' | 'out') => mins.map((x, i) => `${i === 0 ? 'M' : 'L'}${(i / (n - 1)) * 1000},${200 - (x[k] / max) * 190}`).join(' ');
  return (
    <Card className="xl:col-span-2">
      <CardHead
        title="Inbound and outbound"
        sub="Bytes per minute between agents and the gateway, from the live feed"
        right={<Segmented label="Window" items={[{ id: '15', label: '15 min' }, { id: '60', label: '1 hour' }]} value={win} onChange={setWin} />}
      />
      <div className="mb-3 flex flex-wrap gap-5 text-sm">
        <span className="flex items-center gap-2">
          <span className="h-2.5 w-2.5 rounded-full bg-coal [[data-theme=dark]_&]:bg-snow" aria-hidden /> Inbound (agents to gateway) <b className="num">{bytes(mins[h].in)}</b>
        </span>
        <span className="flex items-center gap-2">
          <span className="h-2.5 w-2.5 rounded-full bg-olive" aria-hidden /> Outbound (gateway to agents) <b className="num">{bytes(mins[h].out)}</b>
        </span>
        <span className="text-quiet">
          {at(h)}, {mins[h].req} requests
        </span>
      </div>
      <div className="relative">
        <svg viewBox="0 0 1000 200" preserveAspectRatio="none" className="h-[220px] w-full" role="img" aria-label={`Bytes per minute, last ${n} minutes`} onMouseLeave={() => setHover(null)}>
          {[0.25, 0.5, 0.75].map((y) => (
            <line key={y} x1="0" x2="1000" y1={200 - y * 190} y2={200 - y * 190} className="stroke-line" strokeDasharray="4 6" vectorEffect="non-scaling-stroke" />
          ))}
          <path d={`${path('out')} L1000,200 L0,200 Z`} className="fill-lime/45" />
          <path d={path('out')} className="fill-none stroke-olive" strokeWidth="2.5" vectorEffect="non-scaling-stroke" />
          <path d={path('in')} className="fill-none stroke-coal [[data-theme=dark]_&]:stroke-snow" strokeWidth="2.5" vectorEffect="non-scaling-stroke" />
          <line x1={(h / (n - 1)) * 1000} x2={(h / (n - 1)) * 1000} y1="0" y2="200" className="stroke-quiet" vectorEffect="non-scaling-stroke" />
          {mins.map((_, i) => (
            <rect key={i} x={((i - 0.5) / (n - 1)) * 1000} y="0" width={1000 / (n - 1)} height="200" fill="transparent" onMouseEnter={() => setHover(i)} />
          ))}
        </svg>
        <div className="mt-1 flex justify-between text-xs text-quiet">
          <span>{at(0)}</span>
          <span>{at(Math.floor(n / 2))}</span>
          <span>now</span>
        </div>
      </div>
    </Card>
  );
}

type Sort = 'total' | 'in' | 'out' | 'requests' | 'refused';
const sorter = (k: Sort) => (a: Tally, b: Tally) => (k === 'in' ? b.bytes_in - a.bytes_in : k === 'out' ? b.bytes_out - a.bytes_out : k === 'requests' ? b.requests - a.requests : k === 'refused' ? b.refused - a.refused : b.bytes_in + b.bytes_out - (a.bytes_in + a.bytes_out));

function Bars({ rows, label, render, sort }: { rows: Array<Tally & { key: string }>; label: string; render: (r: Tally & { key: string }) => React.ReactNode; sort: Sort }) {
  const sorted = [...rows].sort(sorter(sort));
  const max = Math.max(1, ...sorted.map((r) => r.bytes_in + r.bytes_out));
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[640px] text-sm">
        <thead className="text-left text-quiet">
          <tr>
            <th className="py-2.5 pr-3 font-normal">{label}</th>
            <th className="py-2.5 pr-3 text-right font-normal">Requests</th>
            <th className="py-2.5 pr-3 text-right font-normal">Refused</th>
            <th className="py-2.5 pr-3 text-right font-normal">Inbound</th>
            <th className="py-2.5 pr-3 text-right font-normal">Outbound</th>
            <th className="w-[26%] py-2.5 font-normal">Share of traffic</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((r) => (
            <tr key={r.key} className="border-t border-line/70">
              <td className="py-2.5 pr-3">{render(r)}</td>
              <td className="num py-2.5 pr-3 text-right">{r.requests.toLocaleString()}</td>
              <td className={`num py-2.5 pr-3 text-right ${r.refused ? 'text-deny' : 'text-quiet'}`}>{r.refused.toLocaleString()}</td>
              <td className="num py-2.5 pr-3 text-right">{bytes(r.bytes_in)}</td>
              <td className="num py-2.5 pr-3 text-right">{bytes(r.bytes_out)}</td>
              <td className="py-2.5">
                <div className="flex h-2.5 overflow-hidden rounded-full bg-ink-3" aria-hidden>
                  <span className="bg-coal [[data-theme=dark]_&]:bg-snow" style={{ width: `${(100 * r.bytes_in) / max}%` }} />
                  <span className="bg-lime" style={{ width: `${(100 * r.bytes_out) / max}%` }} />
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function Traffic({ me, onSignedOut, feed, go }: { me: Me; onSignedOut: () => void; feed: Feed; go: Go }) {
  const now = useNow(5000);
  const [gwSel, setGwSel] = useState('all');
  const [view, setView] = useState<'agents' | 'people' | 'routes'>('agents');
  const [sort, setSort] = useState<Sort>('total');
  const [q, setQ] = useState('');
  const prev = useRef<{ t: number; in: number; out: number; req: number; g: string } | null>(null);
  const [rate, setRate] = useState<{ in: number; out: number; req: number } | null>(null);
  const { data, error, reload, at } = usePoll(
    async () => {
      const rs = await Promise.all(me.gateways.map((g) => api<TrafficResp>('GET', gw(g, '/v1/traffic?top=200')).then((r) => ({ ...r, gw: g }))));
      return rs;
    },
    [me.gateways.join('|')],
    5000,
    onSignedOut,
  );
  const sel = (data || []).filter((r) => gwSel === 'all' || r.gw === gwSel);
  const tot = sel.reduce((a, r) => ({ requests: a.requests + r.requests, bytes_in: a.bytes_in + r.bytes_in, bytes_out: a.bytes_out + r.bytes_out, up_s: a.up_s + r.upstream_sent, up_r: a.up_r + r.upstream_received, conns: a.conns + r.open_connections }), { requests: 0, bytes_in: 0, bytes_out: 0, up_s: 0, up_r: 0, conns: 0 });
  // rates from two successive samples
  useEffect(() => {
    if (!at) return;
    const p = prev.current;
    if (p && p.g === gwSel && at > p.t) {
      const dt = (at - p.t) / 1000;
      setRate({ in: Math.max(0, (tot.bytes_in - p.in) / dt), out: Math.max(0, (tot.bytes_out - p.out) / dt), req: Math.max(0, (tot.requests - p.req) / dt) });
    }
    if (p && p.g !== gwSel) setRate(null);
    prev.current = { t: at, in: tot.bytes_in, out: tot.bytes_out, req: tot.requests, g: gwSel };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [at, gwSel]);
  const decisions: Record<string, number> = {};
  for (const r of sel) for (const [k, v] of Object.entries(r.decisions)) decisions[k] = (decisions[k] || 0) + v;
  const lat = sel[0]?.latency_ms;
  const agents = new Map<string, Tally & { key: string; human: string }>();
  for (const r of sel) for (const a of r.agents) agents.set(a.agent, { ...add(agents.get(a.agent) || zero, a), key: a.agent, human: a.human });
  const people = new Map<string, Tally & { key: string; agents: Set<string> }>();
  for (const a of agents.values()) {
    const p = people.get(a.human) || { ...zero, key: a.human, agents: new Set<string>() };
    people.set(a.human, { ...add(p, a), key: a.human, agents: p.agents.add(a.key) });
  }
  const routes = new Map<string, Tally & { key: string }>();
  for (const r of sel) for (const x of r.routes) routes.set(x.route, { ...add(routes.get(x.route) || zero, x), key: x.route });
  const match = (s: string) => !q || s.toLowerCase().includes(q.toLowerCase());
  const rows = view === 'agents' ? [...agents.values()].filter((a) => match(`${a.key} ${a.human}`)) : view === 'people' ? [...people.values()].filter((p) => match(p.key)) : [...routes.values()].filter((r) => match(r.key));

  return (
    <>
      <Title
        sub="How much goes through the gateways: bytes in from agents, bytes out to them, what the gateway exchanges with the protected services, per agent, person and route. Counted since each gateway started."
        right={
          <>
            <Updated at={at} onRefresh={reload} />
            {me.grafana && (
              <a href={me.grafana} target="_blank" rel="noreferrer noopener" className={buttonCls('plain', 'lg')}>
                <ExternalLink size={16} aria-hidden /> Open in Grafana
              </a>
            )}
            <Export name={`aineb-traffic-${view}`} rows={() => rows.map((r: any) => ({ [view === 'routes' ? 'route' : view === 'people' ? 'person' : 'agent']: r.key, ...(view === 'agents' ? { person: r.human } : {}), requests: r.requests, refused: r.refused, bytes_in: r.bytes_in, bytes_out: r.bytes_out }))} />
          </>
        }
      >
        Traffic
      </Title>
      <Problem error={error} />
      {me.gateways.length > 1 && (
        <div className="mb-5">
          <Chips label="Gateway" items={[{ id: 'all', label: 'All gateways' }, ...me.gateways.map((g) => ({ id: g, label: g }))]} value={gwSel} onChange={setGwSel} />
        </div>
      )}
      <section className="stagger mb-4 grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Card tone="dark">
          <div className="flex items-start justify-between">
            <p className="text-snow/60">Inbound, from agents</p>
            <IconDot tone="lime" size={40}>
              <ArrowDownToLine size={18} />
            </IconDot>
          </div>
          <p className="num mt-3 font-display text-[2.2rem] leading-none font-medium">{bytes(tot.bytes_in)}</p>
          <p className="mt-2 text-sm text-snow/60">{rate ? `${bytes(rate.in)}/s now` : 'rate after the next update'}</p>
        </Card>
        <Card>
          <div className="flex items-start justify-between">
            <p className="text-quiet">Outbound, to agents</p>
            <IconDot tone="light" size={40}>
              <ArrowUpFromLine size={18} />
            </IconDot>
          </div>
          <p className="num mt-3 font-display text-[2.2rem] leading-none font-medium">{bytes(tot.bytes_out)}</p>
          <p className="mt-2 text-sm text-quiet">{rate ? `${bytes(rate.out)}/s now` : 'rate after the next update'}</p>
        </Card>
        <Card>
          <div className="flex items-start justify-between">
            <p className="text-quiet">With protected services</p>
            <IconDot tone="light" size={40}>
              <Server size={18} />
            </IconDot>
          </div>
          <p className="num mt-3 font-display text-[1.6rem] leading-tight font-medium">
            {bytes(tot.up_s)} <span className="text-quiet">sent</span>
          </p>
          <p className="num font-display text-[1.6rem] leading-tight font-medium">
            {bytes(tot.up_r)} <span className="text-quiet">received</span>
          </p>
        </Card>
        <Card tone="lime">
          <div className="flex items-start justify-between">
            <p className="opacity-70">Requests</p>
            <span className="grid h-10 w-10 place-items-center rounded-full bg-white/70">
              <Gauge size={18} />
            </span>
          </div>
          <p className="num mt-3 font-display text-[2.2rem] leading-none font-medium">
            <CountUp value={tot.requests} />
          </p>
          <p className="mt-2 text-sm opacity-70">
            {rate ? `${rate.req.toFixed(1)}/s now, ` : ''}
            {tot.conns} open connections
          </p>
        </Card>
      </section>
      <div className="stagger mb-4 grid grid-cols-1 gap-4 xl:grid-cols-3">
        <History feed={feed} now={now} gwSel={gwSel} />
        <Card>
          <CardHead title="Time to answer" sub={me.gateways.length > 1 && gwSel === 'all' ? `${sel[0]?.gw ?? ''}; pick a gateway to see another` : 'From request read to answer written'} />
          {!lat || !lat.count ? (
            <p className="text-quiet">No requests yet.</p>
          ) : (
            <>
              <div className="grid grid-cols-3 gap-3">
                {(['p50', 'p95', 'p99'] as const).map((k) => (
                  <div key={k} className="rounded-2xl bg-ink-3/70 p-3">
                    <p className="text-sm text-quiet">{k}</p>
                    <p className="num font-display text-xl font-medium">≤ {lat[k]} ms</p>
                  </div>
                ))}
              </div>
              <div className="mt-5 flex h-28 items-stretch gap-1" role="img" aria-label="Requests by time to answer">
                {lat.buckets.map((b, i) => {
                  const c = b.count - (i ? lat.buckets[i - 1].count : 0);
                  const m = Math.max(1, ...lat.buckets.map((x, j) => x.count - (j ? lat.buckets[j - 1].count : 0)));
                  return (
                    <span key={b.le_ms} title={`≤ ${b.le_ms} ms: ${c}`} className="flex h-full flex-1 flex-col justify-end">
                      <span className={`bar-in w-full rounded-full ${c ? 'bg-lime' : 'bg-ink-3'}`} style={{ height: `${Math.max(4, (100 * c) / m)}%` }} />
                    </span>
                  );
                })}
              </div>
              <div className="mt-1 flex justify-between text-xs text-quiet">
                <span>1 ms</span>
                <span>5 s</span>
              </div>
              <p className="mt-4 mb-2 text-sm text-quiet">Decisions</p>
              <DecisionBar counts={decisions} />
            </>
          )}
        </Card>
      </div>
      <Card>
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <Segmented
            label="Group by"
            items={[
              { id: 'agents', label: `Agents (${agents.size})` },
              { id: 'people', label: `People (${people.size})` },
              { id: 'routes', label: `Routes (${routes.size})` },
            ]}
            value={view}
            onChange={setView}
          />
          <SearchBox value={q} onChange={setQ} placeholder={`Find ${view === 'routes' ? 'a route' : view === 'people' ? 'a person' : 'an agent or person'}`} />
          <SortBy
            value={sort}
            onChange={setSort}
            items={[
              { id: 'total', label: 'Most traffic' },
              { id: 'in', label: 'Most inbound' },
              { id: 'out', label: 'Most outbound' },
              { id: 'requests', label: 'Most requests' },
              { id: 'refused', label: 'Most refused' },
            ]}
          />
        </div>
        {data && rows.length === 0 ? (
          q ? <Empty title="Nothing matches">No {view === 'routes' ? 'route' : view === 'people' ? 'person' : 'agent'} has “{q}” in it.</Empty> : <Empty title="Nothing yet">Traffic appears here as soon as agents make requests.</Empty>
        ) : (
          <Bars
            rows={rows}
            sort={sort}
            label={view === 'agents' ? 'Agent' : view === 'people' ? 'Person' : 'Route'}
            render={(r: any) =>
              view === 'routes' ? (
                <button className="mono hover:underline" onClick={() => go('live', { q: r.key === '(no route)' ? '' : r.key })}>
                  {r.key}
                </button>
              ) : view === 'people' ? (
                <button className="flex items-center gap-2.5 text-left hover:underline" onClick={() => go('people', r.key)}>
                  <Avatar name={r.key} size={28} />
                  <span>
                    {shortHuman(r.key)} <span className="text-quiet">({r.agents.size} agents)</span>
                  </span>
                </button>
              ) : (
                <button className="flex items-center gap-2.5 text-left hover:underline" onClick={() => go('agents', r.key)}>
                  <Avatar name={r.human || r.key} size={28} />
                  <span>
                    <span className="font-medium">{shortAgent(r.key)}</span> <span className="text-quiet">for {shortHuman(r.human)}</span>
                  </span>
                </button>
              )
            }
          />
        )}
        {sel.some((r) => r.other_agents.requests > 0) && <p className="mt-3 text-sm text-quiet">More than 500 agents seen: the rest are counted together on each gateway.</p>}
      </Card>
    </>
  );
}
