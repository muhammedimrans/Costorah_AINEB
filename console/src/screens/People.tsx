import { useMemo, useState } from 'react';
import { Agent, api, gw, Me } from '../api.ts';
import { StopPanel } from '../actions.tsx';
import { usePoll } from '../hooks.ts';
import type { Go } from '../App.tsx';
import { ago, Avatar, Button, Card, CopyButton, DecisionBar, Drawer, Empty, Export, Problem, SearchBox, shortAgent, shortHuman, SortBy, Stat, Status, Tag, Title, Updated, useNow } from '../ui.tsx';
import { mergeAgents } from './Agents.tsx';

interface Person {
  human: string;
  agents: Agent[];
  requests: number;
  last_seen: number;
  decisions: Record<string, number>;
  blocked: Agent['blocked'];
}

export default function People({ me, onSignedOut, initialQuery = '', go }: { me: Me; onSignedOut: () => void; initialQuery?: string; go: Go }) {
  const now = useNow(10000);
  const [q, setQ] = useState(initialQuery);
  const [sort, setSort] = useState<'recent' | 'requests' | 'agents' | 'name'>('recent');
  const [sel, setSel] = useState<string | null>(null);
  const { data, error, reload, at } = usePoll(
    async () => {
      const agents = mergeAgents(await Promise.all(me.gateways.map((g) => api<{ agents: Agent[] }>('GET', gw(g, '/v1/agents')).then((r) => r.agents.map((a) => ({ ...a, gw: g }))))));
      const blocks = (await Promise.all(me.gateways.map((g) => api<{ blocks: Agent['blocked'][] }>('GET', gw(g, '/v1/blocks')).then((r) => r.blocks)))).flat();
      const m = new Map<string, Person>();
      for (const a of agents) {
        const p = m.get(a.human) || { human: a.human, agents: [], requests: 0, last_seen: 0, decisions: {}, blocked: blocks.find((b) => b?.kind === 'human' && b.subject === a.human) || null };
        p.agents.push(a);
        p.requests += a.requests;
        p.last_seen = Math.max(p.last_seen, a.last_seen);
        for (const [k, n] of Object.entries(a.decisions)) p.decisions[k] = (p.decisions[k] || 0) + n;
        m.set(a.human, p);
      }
      return [...m.values()].sort((a, b) => b.last_seen - a.last_seen);
    },
    [me.gateways.join('|')],
    5000,
    onSignedOut,
  );
  const cur = useMemo(() => data?.find((p) => p.human === sel) || null, [data, sel]);
  const rows = (data || [])
    .filter((p) => !q || `${p.human} ${p.agents.map((x) => x.agent).join(' ')}`.toLowerCase().includes(q.toLowerCase()))
    .sort((a, b) => (sort === 'requests' ? b.requests - a.requests : sort === 'agents' ? b.agents.length - a.agents.length : sort === 'name' ? shortHuman(a.human).localeCompare(shortHuman(b.human)) : b.last_seen - a.last_seen));
  const [autoOpened, setAutoOpened] = useState(false);
  if (!autoOpened && data && initialQuery && data.some((p) => p.human === initialQuery)) {
    setAutoOpened(true);
    setSel(initialQuery);
  }
  const blocked = (data || []).filter((p) => p.blocked).length;
  return (
    <>
      <Title
        sub={`The people agents act for: ${data?.length ?? 0} in all, ${blocked} blocked. Blocking or cancelling a person stops every agent working for them.`}
        right={
          <>
            <Updated at={at} onRefresh={reload} />
            <Export name="aineb-people" rows={() => rows.map((p) => ({ person: p.human, agents: p.agents.map((a) => a.agent).join(' '), requests: p.requests, last_seen: new Date(p.last_seen * 1000).toISOString(), blocked: p.blocked ? `${p.blocked.by}: ${p.blocked.reason}` : '' }))} />
          </>
        }
      >
        People
      </Title>
      <div className="mb-5 flex flex-wrap items-center gap-3">
        <SearchBox value={q} onChange={setQ} placeholder="Find a person or one of their agents" />
        <SortBy
          value={sort}
          onChange={setSort}
          items={[
            { id: 'recent', label: 'Last seen' },
            { id: 'requests', label: 'Most requests' },
            { id: 'agents', label: 'Most agents' },
            { id: 'name', label: 'Name' },
          ]}
        />
      </div>
      <Problem error={error} />
      {data && rows.length === 0 ? (
        <Empty title={q ? 'Nobody matches' : 'Nobody yet'}>People appear here when an agent working for them makes its first request.</Empty>
      ) : (
        <ul className="stagger grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {rows.map((p) => (
            <li key={p.human}>
              <Card onClick={() => setSel(p.human)} label={shortHuman(p.human)} className="h-full">
                <div className="flex items-start gap-4">
                  <Avatar name={p.human} size={52} />
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-display text-[1.25rem] font-medium">{shortHuman(p.human)}</p>
                    <p className="mono truncate text-xs text-quiet">{p.human}</p>
                  </div>
                  {p.blocked ? <Status tone="bad">Blocked</Status> : now - p.last_seen < 900 ? <Status tone="good">Active</Status> : <Status tone="idle">Idle</Status>}
                </div>
                <div className="mt-4 flex flex-wrap gap-2">
                  {p.agents.slice(0, 4).map((a) => (
                    <Tag key={a.agent} soft>
                      {shortAgent(a.agent)}
                    </Tag>
                  ))}
                  {p.agents.length > 4 && <Tag>+{p.agents.length - 4}</Tag>}
                </div>
                <div className="mt-5 grid grid-cols-3 gap-3">
                  <Stat label="Agents" value={p.agents.length} />
                  <Stat label="Requests" value={p.requests.toLocaleString()} />
                  <Stat label="Last seen" value={<span className="text-[1.05rem]">{ago(p.last_seen, now)}</span>} />
                </div>
                <div className="mt-4">
                  <DecisionBar counts={p.decisions} />
                </div>
              </Card>
            </li>
          ))}
        </ul>
      )}
      <Drawer open={!!cur} onClose={() => setSel(null)} title={cur ? shortHuman(cur.human) : ''}>
        {cur && (
          <div className="space-y-7">
            <dl className="grid grid-cols-[7rem_1fr] gap-x-4 gap-y-2 text-sm">
              <dt className="text-quiet">Person</dt>
              <dd className="mono flex items-start gap-1 break-all">
                {cur.human} <CopyButton small text={cur.human} label="Copy the person's ID" />
              </dd>
              <dt className="text-quiet">Requests</dt>
              <dd>{cur.requests.toLocaleString()}, last {ago(cur.last_seen, now)}</dd>
            </dl>
            <section>
              <h3 className="mb-2 font-display text-lg font-medium">Their agents</h3>
              <ul className="space-y-2">
                {cur.agents.map((a) => (
                  <li key={a.agent} className="flex items-center justify-between gap-3 text-sm">
                    <button onClick={() => go('agents', a.agent)} className="min-w-0 text-left hover:underline">
                      <span className="font-medium">{shortAgent(a.agent)}</span>
                      <span className="mono block truncate text-xs text-quiet">{a.agent}</span>
                    </button>
                    <span className="flex items-center gap-3">
                      <span className="num text-quiet">{a.requests}</span>
                      {a.blocked && <Status tone="bad">Blocked</Status>}
                    </span>
                  </li>
                ))}
              </ul>
              <div className="mt-3">
                <Button onClick={() => go('live', { q: cur.human })}>Their requests in Live</Button>
              </div>
            </section>
            <div className="border-t border-line pt-6">
              <StopPanel me={me} kind="human" subject={cur.human} blocked={cur.blocked} onChange={reload} noun="this person" />
            </div>
          </div>
        )}
      </Drawer>
    </>
  );
}
