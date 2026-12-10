import { useMemo, useState } from 'react';
import { api, Ev, Me, Pending } from '../api.ts';
import { Button, clock, decisionOf, DecisionBar, Drawer, Mark, Problem, reasonText, shortAgent, shortHuman, Title, useNow } from '../ui.tsx';
import type { Conn } from '../App.tsx';

const FILTERS: Array<{ id: string; label: string; match: (e: Ev) => boolean }> = [
  { id: 'all', label: 'Everything', match: () => true },
  { id: 'refused', label: 'Refused and blocked', match: (e) => ['deny', 'blocked', 'unauthenticated', 'sink', 'error'].includes(e.decision) },
  { id: 'held', label: 'Held for approval', match: (e) => e.decision === 'approval_required' },
  { id: 'watch', label: 'Would be refused (watch-only)', match: (e) => e.decision.startsWith('would_') },
  { id: 'admin', label: 'Administrator actions', match: (e) => e.kind === 'admin' },
];

export default function Live({ me, feed, go, waiting }: { me: Me; feed: { events: Ev[]; conn: Record<string, Conn>; paused: boolean; pause: (p: boolean) => void }; go: (s: 'approvals' | 'agents') => void; waiting: Pending[] }) {
  const now = useNow(5000);
  const [filter, setFilter] = useState('all');
  const [open, setOpen] = useState<Ev | null>(null);
  const f = FILTERS.find((x) => x.id === filter)!;
  const shown = useMemo(() => feed.events.filter(f.match).slice(0, 250), [feed.events, f]);
  const recent = useMemo(() => {
    const c: Record<string, number> = {};
    for (const e of feed.events) if (e.kind === 'request' && now - e.ts <= 900) c[e.decision] = (c[e.decision] || 0) + 1;
    return c;
  }, [feed.events, now]);
  const tally = [
    ['allow', 'allowed'],
    ['approval_required', 'held'],
    ['deny', 'refused'],
    ['blocked', 'blocked'],
    ['unauthenticated', 'without a valid pass'],
  ] as const;

  return (
    <>
      <Title sub="Every request an agent makes through a gateway, as the gateway decides it." right={<Button onClick={() => feed.pause(!feed.paused)}>{feed.paused ? 'Resume the feed' : 'Pause the feed'}</Button>}>
        Live
      </Title>

      <section aria-label="Last 15 minutes" className="mb-6 rounded-lg border border-line bg-ink-2 px-5 py-4">
        <div className="mb-3 flex flex-wrap items-baseline gap-x-6 gap-y-1">
          <span className="text-sm text-quiet">Last 15 minutes</span>
          {tally.map(([k, w]) => (
            <span key={k} className="text-sm">
              <span className={`font-display text-xl font-semibold ${decisionOf(k).tone}`}>{recent[k] || 0}</span> <span className="text-quiet">{w}</span>
            </span>
          ))}
        </div>
        <DecisionBar counts={recent} />
      </section>

      <div className="grid gap-8 xl:grid-cols-[1fr_300px]">
        <section aria-label="Decisions">
          <div role="group" aria-label="Show" className="mb-3 flex flex-wrap gap-2">
            {FILTERS.map((x) => (
              <button key={x.id} aria-pressed={filter === x.id} onClick={() => setFilter(x.id)} className={`rounded-full border px-3 py-1 text-sm ${filter === x.id ? 'border-seal bg-seal/15 text-paper' : 'border-line text-quiet hover:text-paper'}`}>
                {x.label}
              </button>
            ))}
          </div>
          {feed.paused && <p className="mb-2 text-sm text-signal">Paused. New decisions are kept and appear when you resume.</p>}
          {shown.length === 0 ? (
            <p className="rounded-lg border border-dashed border-line px-5 py-8 text-quiet">Nothing yet. Decisions appear here the moment a gateway makes them.</p>
          ) : (
            <ol className="divide-y divide-line/70 overflow-hidden rounded-lg border border-line bg-ink-2">
              {shown.map((e) => (
                <li key={`${e.gw}-${e.seq}`} className="arrive">
                  <button onClick={() => setOpen(e)} className="grid w-full grid-cols-[4.6rem_1fr] gap-x-4 gap-y-0.5 px-4 py-2.5 text-left hover:bg-ink-3 sm:grid-cols-[4.6rem_11rem_1fr]">
                    <span className="mono text-sm text-dim">{clock(e.ts)}</span>
                    <span className="text-sm">
                      <Mark d={e.decision} />
                    </span>
                    <span className="col-span-2 min-w-0 sm:col-span-1">
                      {e.kind === 'admin' ? (
                        <span className="text-sm">
                          <span className="text-quiet">by {e.actor || 'an administrator'}: </span>
                          <span className="mono break-words">{e.agent}</span>
                          {e.reason && <span className="text-quiet">, {e.reason}</span>}
                        </span>
                      ) : (
                        <span className="block text-sm">
                          <span className="font-medium">{shortAgent(e.agent)}</span>
                          {e.human && <span className="text-quiet"> for {shortHuman(e.human)}</span>}
                          <span className="mono text-quiet"> {e.method} </span>
                          <span className="mono break-all">{e.path}</span>
                          {e.decision !== 'allow' && <span className="text-quiet">, {reasonText(e.reason)}</span>}
                        </span>
                      )}
                    </span>
                  </button>
                </li>
              ))}
            </ol>
          )}
        </section>

        <aside className="space-y-6">
          <section className="rounded-lg border border-signal/40 bg-signal/5 p-4">
            <h2 className="font-display text-lg font-semibold">Waiting for a person</h2>
            {waiting.length === 0 ? (
              <p className="mt-1 text-sm text-quiet">No request is held right now.</p>
            ) : (
              <>
                <ul className="mt-2 space-y-2 text-sm">
                  {waiting.slice(0, 4).map((p) => (
                    <li key={p.id}>
                      <span className="font-medium">{shortAgent(p.agent)}</span> <span className="text-quiet">for {shortHuman(p.human)}</span>
                      <span className="mono block truncate text-quiet" title={`${p.method} ${p.path}`}>
                        {p.method} {p.path}
                      </span>
                    </li>
                  ))}
                </ul>
                {waiting.length > 4 && <p className="mt-2 text-sm text-quiet">and {waiting.length - 4} more</p>}
                <div className="mt-3">
                  <Button onClick={() => go('approvals')}>Open approvals</Button>
                </div>
              </>
            )}
          </section>
          <section>
            <h2 className="mb-2 font-display text-lg font-semibold">Gateways</h2>
            <ul className="space-y-1 text-sm">
              {me.gateways.map((g) => (
                <li key={g} className="flex items-center justify-between gap-3">
                  <span className="mono">{g}</span>
                  <span className={feed.conn[g] === 'live' ? 'text-tether' : 'text-signal'}>{feed.conn[g] === 'live' ? 'live' : feed.conn[g] === 'retrying' ? 'reconnecting' : 'connecting'}</span>
                </li>
              ))}
            </ul>
          </section>
        </aside>
      </div>

      <EventDrawer ev={open} onClose={() => setOpen(null)} me={me} />
    </>
  );
}

function EventDrawer({ ev, onClose, me }: { ev: Ev | null; onClose: () => void; me: Me }) {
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
