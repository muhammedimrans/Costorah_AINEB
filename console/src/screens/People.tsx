import { useMemo, useState } from 'react';
import { Agent, api, gw, Me } from '../api.ts';
import { StopPanel } from '../actions.tsx';
import { usePoll } from '../hooks.ts';
import { ago, DecisionBar, Drawer, Empty, Problem, shortAgent, shortHuman, Title, useNow } from '../ui.tsx';
import { mergeAgents } from './Agents.tsx';

interface Person {
  human: string;
  agents: Agent[];
  requests: number;
  last_seen: number;
  decisions: Record<string, number>;
  blocked: Agent['blocked'];
}

export default function People({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const now = useNow(10000);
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
  return (
    <>
      <Title sub="The people agents act for. Blocking or cancelling a person stops every agent working for them.">People</Title>
      <Problem error={error} />
      {data && data.length === 0 ? (
        <Empty title="Nobody yet">People appear here when an agent working for them makes its first request.</Empty>
      ) : (
        <ul className="grid gap-3 md:grid-cols-2 2xl:grid-cols-3">
          {(data || []).map((p) => (
            <li key={p.human}>
              <button onClick={() => setSel(p.human)} className="w-full rounded-lg border border-line bg-ink-2 p-4 text-left hover:border-seal/60">
                <div className="flex items-baseline justify-between gap-3">
                  <span className="font-display text-lg font-semibold break-all">{shortHuman(p.human)}</span>
                  {p.blocked && <span className="rounded bg-deny/15 px-1.5 py-0.5 text-xs text-deny">blocked</span>}
                </div>
                <p className="mono text-xs text-dim break-all">{p.human}</p>
                <p className="mt-2 text-sm text-quiet">
                  {p.agents.length} agent{p.agents.length === 1 ? '' : 's'}: {p.agents.map((a) => shortAgent(a.agent)).join(', ')}
                </p>
                <p className="mt-1 text-sm text-quiet">
                  {p.requests} requests, last {ago(p.last_seen, now)}
                </p>
                <div className="mt-3">
                  <DecisionBar counts={p.decisions} />
                </div>
              </button>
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
