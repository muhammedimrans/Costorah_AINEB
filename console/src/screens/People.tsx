import { useMemo, useState } from 'react';
import { Agent, api, gw, Me } from '../api.ts';
import { StopPanel } from '../actions.tsx';
import { usePoll } from '../hooks.ts';
import { ago, Avatar, Card, DecisionBar, Drawer, Empty, Problem, SearchBox, shortAgent, shortHuman, Stat, Status, Tag, Title, useNow } from '../ui.tsx';
import { mergeAgents } from './Agents.tsx';

interface Person {
  human: string;
  agents: Agent[];
  requests: number;
  last_seen: number;
  decisions: Record<string, number>;
  blocked: Agent['blocked'];
}

export default function People({ me, onSignedOut, initialQuery = '' }: { me: Me; onSignedOut: () => void; initialQuery?: string }) {
  const now = useNow(10000);
  const [q, setQ] = useState(initialQuery);
  const [sel, setSel] = useState<string | null>(null);
  const { data, error, reload } = usePoll(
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
  const rows = (data || []).filter((p) => !q || `${p.human} ${p.agents.map((x) => x.agent).join(' ')}`.toLowerCase().includes(q.toLowerCase()));
  const blocked = (data || []).filter((p) => p.blocked).length;
  return (
    <>
      <Title sub={`The people agents act for: ${data?.length ?? 0} in all, ${blocked} blocked. Blocking or cancelling a person stops every agent working for them.`}>People</Title>
      <div className="mb-5 flex flex-wrap items-center gap-3">
        <SearchBox value={q} onChange={setQ} placeholder="Find a person or one of their agents" />
      </div>
      <Problem error={error} />
      {data && rows.length === 0 ? (
        <Empty title={q ? 'Nobody matches' : 'Nobody yet'}>People appear here when an agent working for them makes its first request.</Empty>
      ) : (
        <ul className="stagger grid gap-4 md:grid-cols-2 xl:grid-cols-3">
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
        {cur && <StopPanel me={me} kind="human" subject={cur.human} blocked={cur.blocked} onChange={reload} noun="this person" />}
      </Drawer>
    </>
  );
}
