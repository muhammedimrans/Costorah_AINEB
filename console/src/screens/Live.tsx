import { useMemo, useState } from 'react';
import { api, Ev, Me, Pending } from '../api.ts';
import { Ban, Check, Inbox, Pause, Play } from 'lucide-react';
import { Avatar, Button, bytes, Card, CardHead, Chips, clock, CopyButton, CountUp, decisionOf, DecisionBar, Drawer, Empty, Export, IconDot, Mark, Problem, reasonText, SearchBox, shortAgent, shortHuman, Status, Title, useNow } from '../ui.tsx';
import type { Conn, Go, Params } from '../App.tsx';

const FILTERS: Array<{ id: string; label: string; match: (e: Ev) => boolean }> = [
  { id: 'all', label: 'Everything', match: () => true },
  { id: 'refused', label: 'Refused', match: (e) => ['deny', 'blocked', 'unauthenticated', 'sink', 'error'].includes(e.decision) },
  { id: 'held', label: 'Held', match: (e) => e.decision === 'approval_required' },
  { id: 'watch', label: 'Watch-only', match: (e) => e.decision.startsWith('would_') },
  { id: 'admin', label: 'Admin actions', match: (e) => e.kind === 'admin' },
];

export default function Live({ me, feed, go, waiting, params = {} }: { me: Me; feed: { events: Ev[]; conn: Record<string, Conn>; paused: boolean; pause: (p: boolean) => void }; go: Go; waiting: Pending[]; params?: Params }) {
  const now = useNow(5000);
  const [filter, setFilter] = useState(FILTERS.some((x) => x.id === params.filter) ? params.filter : 'all');
  const [q, setQ] = useState(params.q || '');
  const [gwSel, setGwSel] = useState('all');
  const [open, setOpen] = useState<Ev | null>(null);
  const f = FILTERS.find((x) => x.id === filter)!;
  const text = (e: Ev) => `${e.agent} ${e.human} ${e.method} ${e.path} ${e.route} ${e.reason} ${e.peer} ${e.actor || ''}`.toLowerCase();
  const matching = useMemo(() => feed.events.filter(f.match).filter((e) => gwSel === 'all' || e.gw === gwSel).filter((e) => !q || text(e).includes(q.toLowerCase())), [feed.events, f, q, gwSel]);
  const shown = matching.slice(0, 250);
  const recent = useMemo(() => {
    const c: Record<string, number> = {};
    for (const e of feed.events) if (e.kind === 'request' && now - e.ts <= 900) c[e.decision] = (c[e.decision] || 0) + 1;
    return c;
  }, [feed.events, now]);

  const total = Object.values(recent).reduce((x, y) => x + y, 0);
  const refused = (recent.deny || 0) + (recent.blocked || 0) + (recent.unauthenticated || 0) + (recent.sink || 0);
  const counts = (id: string) => feed.events.filter(FILTERS.find((x) => x.id === id)!.match).length;

  return (
    <>
      <Title
        sub="Every request an agent makes through a gateway, as the gateway decides it."
        right={
          <Button size="lg" onClick={() => feed.pause(!feed.paused)}>
            {feed.paused ? <Play size={16} aria-hidden /> : <Pause size={16} aria-hidden />}
            {feed.paused ? 'Resume the feed' : 'Pause the feed'}
          </Button>
        }
      >
        Live
      </Title>

      <section aria-label="Last 15 minutes" className="stagger mb-6 grid grid-cols-1 gap-4 md:grid-cols-3">
        <Card tone="dark" className="min-h-[150px]">
          <div className="flex items-start justify-between">
            <p className="text-snow/60">Allowed, last 15 minutes</p>
            <IconDot tone="lime" size={40}>
              <Check size={18} />
            </IconDot>
          </div>
          <p className="num mt-3 font-display text-[2.4rem] leading-none font-medium">
            <CountUp value={recent.allow || 0} />
          </p>
          <p className="mt-2 text-sm text-snow/60">of {total} decisions</p>
        </Card>
        <Card className="min-h-[150px]">
          <div className="flex items-start justify-between">
            <p className="text-quiet">Refused or blocked</p>
            <IconDot tone="light" size={40}>
              <Ban size={18} />
            </IconDot>
          </div>
          <p className="num mt-3 font-display text-[2.4rem] leading-none font-medium">
            <CountUp value={refused} />
          </p>
          <p className="mt-2 text-sm text-quiet">{recent.unauthenticated || 0} without a valid pass</p>
        </Card>
        <Card tone="lime" onClick={() => go('approvals')} label="Open approvals" className="min-h-[150px]">
          <div className="flex items-start justify-between">
            <p className="opacity-70">Held for a person</p>
            <span className="grid h-10 w-10 place-items-center rounded-full bg-white/70">
              <Inbox size={18} />
            </span>
          </div>
          <p className="num mt-3 font-display text-[2.4rem] leading-none font-medium">{waiting.length}</p>
          <p className="mt-2 text-sm opacity-70">{waiting.length ? 'waiting now, open approvals' : 'nothing waiting'}</p>
        </Card>
      </section>
      <div className="mb-6">
        <DecisionBar counts={recent} />
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-[1fr_320px]">
        <section aria-label="Decisions">
          <div className="mb-4 flex flex-wrap items-center gap-3">
            <SearchBox value={q} onChange={setQ} placeholder="Find an agent, person, path or reason" />
            <Export name="aineb-decisions" rows={() => matching.map((e) => ({ time: new Date(e.ts * 1000).toISOString(), gateway: e.gw, decision: e.decision, reason: e.reason, status: e.status, agent: e.agent, person: e.human, method: e.method, path: e.path, route: e.route, from: e.peer, bytes_in: e.bytes_in ?? '', bytes_out: e.bytes_out ?? '', ms: e.ms ?? '' }))} />
          </div>
          <div className="mb-4 flex flex-wrap items-center gap-3">
            <Chips label="Show" items={FILTERS.map((x) => ({ id: x.id, label: x.label, count: counts(x.id) }))} value={filter} onChange={setFilter} />
            {me.gateways.length > 1 && <Chips label="Gateway" items={[{ id: 'all', label: 'All gateways' }, ...me.gateways.map((g) => ({ id: g, label: g }))]} value={gwSel} onChange={setGwSel} />}
          </div>
          {(q || filter !== 'all') && <p className="mb-3 text-sm text-quiet">{matching.length} of {feed.events.length} decisions match{matching.length > 250 ? '; showing the newest 250, export for all' : ''}.</p>}
          {feed.paused && <p className="mb-3 rounded-2xl bg-orange/15 px-4 py-2.5 text-sm text-signal">Paused. New decisions are kept and appear when you resume.</p>}
          {shown.length === 0 ? (
            <Empty title="Nothing yet">Decisions appear here the moment a gateway makes them.</Empty>
          ) : (
            <ol className="panel divide-y divide-line/60 overflow-hidden">
              {shown.map((e) => (
                <li key={`${e.gw}-${e.seq}`} className="arrive">
                  <button onClick={() => setOpen(e)} className="grid w-full grid-cols-[4.6rem_1fr] items-center gap-x-4 gap-y-1 px-5 py-3 text-left hover:bg-ink-3/60 sm:grid-cols-[4.6rem_11.5rem_1fr]">
                    <span className="mono text-sm text-dim">{clock(e.ts)}</span>
                    <span className="text-sm">
                      <Mark d={e.decision} />
                    </span>
                    <span className="col-span-2 flex min-w-0 items-center gap-3 sm:col-span-1">
                      {e.kind === 'admin' ? (
                        <span className="text-sm">
                          <span className="text-quiet">by {e.actor || 'an administrator'}: </span>
                          <span className="mono break-words">{e.agent}</span>
                          {e.reason && <span className="text-quiet">, {e.reason}</span>}
                        </span>
                      ) : (
                        <>
                          <Avatar name={e.human || e.agent || '?'} size={28} />
                          <span className="block min-w-0 text-sm">
                            <span className="font-medium">{shortAgent(e.agent)}</span>
                            {e.human && <span className="text-quiet"> for {shortHuman(e.human)}</span>}
                            <span className="mono text-quiet"> {e.method} </span>
                            <span className="mono break-all">{e.path}</span>
                            {e.decision !== 'allow' && <span className="text-quiet">, {reasonText(e.reason)}</span>}
                          </span>
                        </>
                      )}
                    </span>
                  </button>
                </li>
              ))}
            </ol>
          )}
        </section>

        <aside className="space-y-4">
          <Card>
            <CardHead title="Waiting for a person" right={waiting.length > 0 && <Status tone="warn">{waiting.length}</Status>} />
            {waiting.length === 0 ? (
              <p className="text-sm text-quiet">No request is held right now.</p>
            ) : (
              <>
                <ul className="space-y-3 text-sm">
                  {waiting.slice(0, 4).map((p) => (
                    <li key={p.id} className="flex items-start gap-3">
                      <Avatar name={p.human} size={30} />
                      <span className="min-w-0">
                        <span className="font-medium">{shortAgent(p.agent)}</span> <span className="text-quiet">for {shortHuman(p.human)}</span>
                        <span className="mono block truncate text-quiet" title={`${p.method} ${p.path}`}>
                          {p.method} {p.path}
                        </span>
                      </span>
                    </li>
                  ))}
                </ul>
                {waiting.length > 4 && <p className="mt-2 text-sm text-quiet">and {waiting.length - 4} more</p>}
                <div className="mt-4">
                  <Button kind="go" onClick={() => go('approvals')}>
                    Open approvals
                  </Button>
                </div>
              </>
            )}
          </Card>
          <Card>
            <CardHead title="Gateways" />
            <ul className="space-y-2.5 text-sm">
              {me.gateways.map((g) => (
                <li key={g} className="flex items-center justify-between gap-3">
                  <span className="mono">{g}</span>
                  <Status tone={feed.conn[g] === 'live' ? 'good' : 'warn'}>{feed.conn[g] === 'live' ? 'live' : feed.conn[g] === 'retrying' ? 'reconnecting' : 'connecting'}</Status>
                </li>
              ))}
            </ul>
          </Card>
        </aside>
      </div>

      <EventDrawer ev={open} onClose={() => setOpen(null)} me={me} go={go} onFind={(x) => { setQ(x); setOpen(null); }} />
    </>
  );
}

function EventDrawer({ ev, onClose, me, go, onFind }: { ev: Ev | null; onClose: () => void; me: Me; go: Go; onFind: (q: string) => void }) {
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);
  if (!ev) return null;
  const block = async () => {
    setErr(null);
    try {
      await api('POST', '/api/blocks', { kind: 'agent', subject: ev.agent, reason: `from the live feed: ${ev.method} ${ev.path}`, ttl_secs: 3600 });
      setMsg('Blocked on every gateway for one hour. Unblock it from Agents.');
    } catch (e) {
      setErr(e);
    }
  };
  const rows: Array<[string, string]> = [
    ['When', new Date(ev.ts * 1000).toLocaleString()],
    ['Gateway', ev.gw || ''],
    ['Decision', `${decisionOf(ev.decision).label} (${ev.status || '-'})`],
    ['Why', reasonText(ev.reason)],
    ['Agent', ev.agent],
    ['For', ev.human],
    ['Request', `${ev.method} ${ev.path}`],
    ['Route', ev.route],
    ['From', ev.peer],
    ['Size', ev.bytes_in || ev.bytes_out ? `${bytes(ev.bytes_in)} in, ${bytes(ev.bytes_out)} out` : ''],
    ['Took', ev.ms !== undefined ? `${ev.ms} ms` : ''],
  ];
  if (ev.approval_id) rows.push(['Approval', ev.approval_id]);
  return (
    <Drawer open onClose={() => { setMsg(null); onClose(); }} title={ev.kind === 'admin' ? 'Administrator action' : shortAgent(ev.agent)}>
      <dl className="grid grid-cols-[6.5rem_1fr] gap-x-4 gap-y-2 text-sm">
        {rows.filter(([, v]) => v).map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-quiet">{k}</dt>
            <dd className={['Agent', 'For', 'Request', 'Route', 'From', 'Approval', 'Gateway'].includes(k) ? 'mono break-all' : ''}>{v}</dd>
          </div>
        ))}
      </dl>
      {ev.kind === 'request' && ev.agent && (
        <div className="mt-6 flex flex-wrap gap-2.5">
          <Button onClick={() => onFind(ev.agent)}>Every request by this agent</Button>
          <Button onClick={() => go('agents', ev.agent)}>Open the agent</Button>
          {ev.human && <Button onClick={() => go('people', ev.human)}>Open the person</Button>}
        </div>
      )}
      <details className="mt-6">
        <summary className="cursor-pointer text-sm text-quiet hover:text-paper">The event as recorded</summary>
        <div className="mt-2 flex justify-end">
          <CopyButton text={JSON.stringify(ev, null, 2)} label="Copy JSON" />
        </div>
        <pre className="mono mt-2 max-h-[40vh] overflow-auto rounded-2xl bg-ink-3 p-4 text-xs">{JSON.stringify(ev, null, 2)}</pre>
      </details>
      {me.role === 'admin' && ev.kind === 'request' && ev.agent && (
        <div className="mt-6 space-y-3 border-t border-line pt-5">
          <p className="text-sm text-quiet">Stop this agent at once. A block can be undone; it lasts one hour from here.</p>
          <Button kind="stop" onClick={block}>
            Block this agent
          </Button>
          {msg && <p className="text-sm text-tether">{msg}</p>}
          <Problem error={err} />
        </div>
      )}
    </Drawer>
  );
}
