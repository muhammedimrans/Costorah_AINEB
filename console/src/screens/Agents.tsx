import { useMemo, useState } from 'react';
import { Agent, api, Ev, gw, Me } from '../api.ts';
import type { Go } from '../App.tsx';
import { StopPanel } from '../actions.tsx';
import { usePoll } from '../hooks.ts';
import { Bot, Pause, Play } from 'lucide-react';
import { ago, Avatar, Button, Card, Chips, CopyButton, DecisionBar, Drawer, Empty, Export, IconDot, Mark, Problem, SearchBox, Segmented, shortAgent, shortHuman, SortBy, Stat, Status, Tabs, Tag, Title, Updated, useNow } from '../ui.tsx';

/** One row per agent, merged across gateways. */
export function mergeAgents(lists: Agent[][]): Agent[] {
  const m = new Map<string, Agent & { gws: string[] }>();
  for (const a of lists.flat()) {
    const cur = m.get(a.agent);
    if (!cur) {
      m.set(a.agent, { ...a, decisions: { ...a.decisions }, gws: [a.gw] });
      continue;
    }
    cur.requests += a.requests;
    for (const [k, n] of Object.entries(a.decisions)) cur.decisions[k] = (cur.decisions[k] || 0) + n;
    cur.gws.push(a.gw);
    if (a.last_seen > cur.last_seen) Object.assign(cur, { last_seen: a.last_seen, last_decision: a.last_decision, last_route: a.last_route, session: a.session, session_state: a.session_state, gw: a.gw });
    cur.first_seen = Math.min(cur.first_seen, a.first_seen);
    cur.blocked = cur.blocked || a.blocked;
  }
  return [...m.values()].sort((a, b) => b.last_seen - a.last_seen);
}

export function sessionWords(s: Agent['session_state']): [string, string] {
  if (s.mode === 'quarantine') return ['Quarantined', 'text-deny'];
  if (s.mode === 'closed') return ['Closed off', 'text-deny'];
  if (s.mode === 'narrow') return ['Narrowed', 'text-signal'];
  if (s.untrusted_seen && s.sensitive_seen) return ['Read outside content and sensitive data', 'text-signal'];
  if (s.untrusted_seen) return ['Read outside content', 'text-signal'];
  if (s.sensitive_seen) return ['Read sensitive data', 'text-quiet'];
  return ['Clean', 'text-tether'];
}

type Tab = 'fleet' | 'blocked' | 'attention';
type Filt = 'all' | 'active' | 'idle' | 'restricted';
const ACTIVE_SECS = 900;
const REFUSED = ['deny', 'blocked', 'unauthenticated', 'sink', 'error'];

export default function Agents({ me, onSignedOut, initialQuery = '', go }: { me: Me; onSignedOut: () => void; initialQuery?: string; go: Go }) {
  const now = useNow(10000);
  const [q, setQ] = useState(initialQuery);
  const [tab, setTab] = useState<Tab>('fleet');
  const [filt, setFilt] = useState<Filt>('all');
  const [sel, setSel] = useState<string | null>(null);
  const [sort, setSort] = useState<'recent' | 'requests' | 'refused' | 'name'>('recent');
  const [layout, setLayout] = useState<'cards' | 'table'>(() => {
    try {
      return (localStorage.getItem('aineb-agents-layout') as 'cards' | 'table') || 'cards';
    } catch {
      return 'cards';
    }
  });
  const pickLayout = (l: 'cards' | 'table') => {
    setLayout(l);
    try {
      localStorage.setItem('aineb-agents-layout', l);
    } catch {
      /* storage not available */
    }
  };
  const { data, error, reload, at } = usePoll(
    () => Promise.all(me.gateways.map((g) => api<{ agents: Agent[] }>('GET', gw(g, '/v1/agents')).then((r) => r.agents.map((a) => ({ ...a, gw: g }))))).then(mergeAgents),
    [me.gateways.join('|')],
    5000,
    onSignedOut,
  );
  const all = data || [];
  const tainted = (a: Agent) => a.session_state.mode !== 'open' || a.session_state.untrusted_seen;
  const inTab = all.filter((a) => (tab === 'blocked' ? !!a.blocked : tab === 'attention' ? tainted(a) : true));
  const active = (a: Agent) => now - a.last_seen <= ACTIVE_SECS;
  const count = (f: Filt) => inTab.filter((a) => (f === 'active' ? active(a) : f === 'idle' ? !active(a) : f === 'restricted' ? tainted(a) : true)).length;
  const refusedOf = (a: Agent) => REFUSED.reduce((n, k) => n + (a.decisions[k] || 0), 0);
  const rows = useMemo(
    () =>
      inTab
        .filter((a) => (filt === 'active' ? active(a) : filt === 'idle' ? !active(a) : filt === 'restricted' ? tainted(a) : true))
        .filter((a) => !q || `${a.agent} ${a.human}`.toLowerCase().includes(q.toLowerCase()))
        .sort((a, b) => (sort === 'requests' ? b.requests - a.requests : sort === 'refused' ? refusedOf(b) - refusedOf(a) : sort === 'name' ? shortAgent(a.agent).localeCompare(shortAgent(b.agent)) : b.last_seen - a.last_seen)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [inTab.length, data, q, filt, tab, now, sort],
  );
  const cur = data?.find((a) => a.agent === sel) || null;
  const [autoOpened, setAutoOpened] = useState(false);
  if (!autoOpened && data && initialQuery && data.some((a) => a.agent === initialQuery)) {
    setAutoOpened(true);
    setSel(initialQuery);
  }
  const live = all.filter(active).length;
  const blocked = all.filter((a) => a.blocked).length;

  return (
    <>
      <Title
        sub={`${live} active in the last 15 minutes, ${blocked} blocked, ${all.length} seen in all.`}
        right={
          <>
            <Updated at={at} onRefresh={reload} />
            <Export name="aineb-agents" rows={() => rows.map((a) => ({ agent: a.agent, person: a.human, signs_in_with: a.authn, requests: a.requests, refused: refusedOf(a), allowed: a.decisions.allow || 0, first_seen: new Date(a.first_seen * 1000).toISOString(), last_seen: new Date(a.last_seen * 1000).toISOString(), last_route: a.last_route, session: sessionWords(a.session_state)[0], blocked: a.blocked ? `${a.blocked.by}: ${a.blocked.reason}` : '', gateways: (a as any).gws?.join(' ') || a.gw }))} />
          </>
        }
      >
        Agents
      </Title>
      <Tabs
        tabs={[
          { id: 'fleet', label: 'Fleet', count: all.length },
          { id: 'blocked', label: 'Blocked', count: blocked },
          { id: 'attention', label: 'Restricted sessions', count: all.filter(tainted).length },
        ]}
        value={tab}
        onChange={setTab}
      />
      <div className="mb-5 flex flex-wrap items-center gap-3">
        <SearchBox value={q} onChange={setQ} placeholder="Find an agent or person" />
        <Chips
          label="Show"
          items={[
            { id: 'all', label: 'All', count: count('all') },
            { id: 'active', label: 'Active', count: count('active') },
            { id: 'idle', label: 'Idle', count: count('idle') },
            { id: 'restricted', label: 'Restricted', count: count('restricted') },
          ]}
          value={filt}
          onChange={setFilt}
        />
        <SortBy
          value={sort}
          onChange={setSort}
          items={[
            { id: 'recent', label: 'Last seen' },
            { id: 'requests', label: 'Most requests' },
            { id: 'refused', label: 'Most refused' },
            { id: 'name', label: 'Name' },
          ]}
        />
        <Segmented
          label="Layout"
          items={[
            { id: 'cards', label: 'Cards' },
            { id: 'table', label: 'Table' },
          ]}
          value={layout}
          onChange={pickLayout}
        />
      </div>
      <Problem error={error} />
      {data && rows.length === 0 ? (
        <Empty title={q ? 'No agent matches' : tab === 'blocked' ? 'No agent is blocked' : 'No agent here yet'}>Agents appear here after their first request through a gateway.</Empty>
      ) : layout === 'table' ? (
        <div className="panel overflow-x-auto px-2">
          <table className="w-full min-w-[860px] text-sm">
            <thead className="text-left text-quiet">
              <tr>
                <th className="px-4 py-3.5 font-normal">Agent</th>
                <th className="px-4 py-3.5 font-normal">Works for</th>
                <th className="px-4 py-3.5 font-normal">Last request</th>
                <th className="px-4 py-3.5 text-right font-normal">Requests</th>
                <th className="px-4 py-3.5 text-right font-normal">Refused</th>
                <th className="w-40 px-4 py-3.5 font-normal">Decisions</th>
                <th className="px-4 py-3.5 font-normal">State</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => {
                const [sw, st] = sessionWords(a.session_state);
                return (
                  <tr key={a.agent} className="cursor-pointer border-t border-line/70 hover:bg-ink-3/50" onClick={() => setSel(a.agent)}>
                    <td className="px-4 py-3">
                      <button className="text-left font-medium hover:underline" onClick={() => setSel(a.agent)}>
                        {shortAgent(a.agent)}
                      </button>
                      <span className="mono block max-w-[28ch] truncate text-xs text-quiet">{a.agent}</span>
                    </td>
                    <td className="px-4 py-3">{shortHuman(a.human)}</td>
                    <td className="px-4 py-3">
                      <Mark d={a.last_decision || 'allow'} />
                      <span className="block text-xs text-quiet">{ago(a.last_seen, now)}</span>
                    </td>
                    <td className="num px-4 py-3 text-right">{a.requests.toLocaleString()}</td>
                    <td className={`num px-4 py-3 text-right ${refusedOf(a) ? 'text-deny' : 'text-quiet'}`}>{refusedOf(a)}</td>
                    <td className="px-4 py-3">
                      <DecisionBar counts={a.decisions} />
                    </td>
                    <td className="px-4 py-3">{a.blocked ? <Status tone="bad">Blocked</Status> : <span className={st}>{sw}</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <ul className="stagger grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {rows.map((a) => {
            const [sw] = sessionWords(a.session_state);
            const refused = REFUSED.reduce((n, k) => n + (a.decisions[k] || 0), 0);
            const ok = a.requests ? Math.round((100 * (a.decisions.allow || 0)) / a.requests) : 0;
            const status = a.blocked ? (['bad', 'Blocked'] as const) : a.session_state.mode === 'quarantine' ? (['bad', 'Quarantined'] as const) : active(a) ? (['good', 'Active'] as const) : (['idle', 'Idle'] as const);
            return (
              <li key={a.agent}>
                <Card className="flex h-full flex-col">
                  <div className="flex items-start gap-4">
                    <IconDot>
                      <Bot size={22} />
                    </IconDot>
                    <div className="min-w-0 flex-1">
                      <button onClick={() => setSel(a.agent)} className="block max-w-full truncate text-left font-display text-[1.25rem] font-medium hover:underline">
                        {shortAgent(a.agent)}
                      </button>
                      <p className="mono truncate text-xs text-quiet" title={a.agent}>
                        {a.agent}
                      </p>
                    </div>
                    <Status tone={status[0]}>{status[1]}</Status>
                  </div>
                  <div className="mt-4 flex flex-wrap gap-2">
                    <Tag soft>{a.authn}</Tag>
                    {a.last_route && <Tag>{a.last_route}</Tag>}
                    {tainted(a) && <Tag>{sw}</Tag>}
                  </div>
                  <div className="mt-5 grid grid-cols-3 gap-3">
                    <Stat label="Requests" value={a.requests.toLocaleString()} />
                    <Stat label="Refused" value={refused.toLocaleString()} tone={refused ? 'text-deny' : ''} />
                    <Stat label="Allowed" value={`${ok}%`} />
                  </div>
                  <div className="mt-4">
                    <DecisionBar counts={a.decisions} />
                  </div>
                  <div className="mt-auto flex items-center justify-between gap-3 pt-5">
                    <span className="flex min-w-0 items-center gap-2.5">
                      <Avatar name={a.human} size={34} />
                      <span className="min-w-0">
                        <span className="block truncate">{shortHuman(a.human)}</span>
                        <span className="block text-xs text-quiet">{ago(a.last_seen, now)}</span>
                      </span>
                    </span>
                    <Button onClick={() => setSel(a.agent)}>
                      {me.role === 'admin' ? (a.blocked ? <><Play size={14} aria-hidden /> Unblock</> : <><Pause size={14} aria-hidden /> Block</>) : 'Details'}
                    </Button>
                  </div>
                </Card>
              </li>
            );
          })}
        </ul>
      )}
      <Drawer open={!!cur} onClose={() => setSel(null)} title={cur ? shortAgent(cur.agent) : ''}>
        {cur && <AgentDetail me={me} a={cur} onChange={reload} now={now} go={go} />}
      </Drawer>
    </>
  );
}

/** The agent's most recent decisions, straight from the gateways' event buffers. */
function Activity({ a, now, go }: { a: Agent; now: number; go: Go }) {
  const { data } = usePoll(
    async () => {
      // the buffer is read oldest first: page through it and keep the newest
      let since = 0;
      let keep: Ev[] = [];
      for (let i = 0; i < 10; i++) {
        const r = await api<{ events: Ev[]; cursor: number; last_seq: number }>('GET', gw(a.gw, `/v1/events?agent=${encodeURIComponent(a.agent)}&limit=500&since=${since}`));
        keep = [...keep, ...r.events].slice(-12);
        if (r.cursor >= r.last_seq || r.cursor === since) break;
        since = r.cursor;
      }
      return keep.reverse();
    },
    [a.agent, a.gw],
    10000,
    () => {},
  );
  return (
    <section>
      <div className="mb-2 flex items-center justify-between">
        <h3 className="font-display text-lg font-medium">Recent requests</h3>
        <Button kind="quiet" onClick={() => go('live', { q: a.agent })}>
          All in Live
        </Button>
      </div>
      {!data ? (
        <p className="text-sm text-quiet">Loading…</p>
      ) : data.length === 0 ? (
        <p className="text-sm text-quiet">None in the gateway's recent events.</p>
      ) : (
        <ol className="space-y-2 text-sm">
          {data.map((e) => (
            <li key={e.seq} className="grid grid-cols-[4.5rem_9.5rem_1fr] items-baseline gap-2">
              <span className="text-xs text-quiet">{ago(e.ts, now)}</span>
              <Mark d={e.decision} />
              <span className="mono truncate text-xs" title={`${e.method} ${e.path}`}>
                {e.method} {e.path}
              </span>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function AgentDetail({ me, a, onChange, now, go }: { me: Me; a: Agent & { gws?: string[] }; onChange: () => void; now: number; go: Go }) {
  const [sw, st] = sessionWords(a.session_state);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const tainted = a.session_state.mode !== 'open' || a.session_state.untrusted_seen || a.session_state.sensitive_seen;
  const reset = async () => {
    setErr(null);
    try {
      await api('POST', gw(a.gw, '/v1/sessions/reset'), { session: a.session });
      setMsg('Session cleared. Its next requests are judged as a fresh session.');
      onChange();
    } catch (e) {
      setErr(e);
    }
  };
  return (
    <div className="space-y-7">
      <dl className="grid grid-cols-[7rem_1fr] gap-x-4 gap-y-2 text-sm">
        <dt className="text-quiet">Agent</dt>
        <dd className="mono flex items-start gap-1 break-all">
          {a.agent} <CopyButton small text={a.agent} label="Copy the agent ID" />
        </dd>
        <dt className="text-quiet">Works for</dt>
        <dd className="mono break-all">{a.human}</dd>
        <dt className="text-quiet">Signs in with</dt>
        <dd>{a.authn}</dd>
        <dt className="text-quiet">Seen</dt>
        <dd>
          first {ago(a.first_seen, now)}, last {ago(a.last_seen, now)}
        </dd>
        <dt className="text-quiet">From</dt>
        <dd className="mono">{a.peers.join(', ')}</dd>
        <dt className="text-quiet">Gateways</dt>
        <dd className="mono">{(a.gws || [a.gw]).join(', ')}</dd>
        <dt className="text-quiet">Last request</dt>
        <dd>
          <Mark d={a.last_decision || 'allow'} /> <span className="mono text-quiet">{a.last_route}</span>
        </dd>
      </dl>
      <section>
        <h3 className="mb-2 font-display text-lg font-medium">What the gateways decided</h3>
        <DecisionBar counts={a.decisions} />
        <ul className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1 text-sm">
          {Object.entries(a.decisions)
            .sort((x, y) => y[1] - x[1])
            .map(([k, n]) => (
              <li key={k} className="flex justify-between gap-3">
                <Mark d={k} />
                <span className="mono">{n}</span>
              </li>
            ))}
        </ul>
      </section>
      <Activity a={a} now={now} go={go} />
      <section className="space-y-2">
        <h3 className="font-display text-lg font-medium">Session</h3>
        <p className={`text-sm ${st}`}>{sw}</p>
        <p className="text-sm text-quiet">
          {a.session_state.untrusted_seen
            ? 'Because it has read outside content, payments and irreversible changes need a person to approve them.'
            : 'Nothing it read so far restricts what it may do.'}
        </p>
        {me.role === 'admin' && tainted && (
          <>
            <Button onClick={reset}>Clear this session</Button>
            <p className="text-xs text-dim">Only when you know what it read was safe. This is recorded in the audit log.</p>
          </>
        )}
        {msg && <p className="text-sm text-tether">{msg}</p>}
        <Problem error={err} />
      </section>
      <div className="border-t border-line pt-6">
        <StopPanel me={me} kind="agent" subject={a.agent} blocked={a.blocked} onChange={onChange} noun="this agent" />
      </div>
    </div>
  );
}
