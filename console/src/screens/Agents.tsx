import { useMemo, useState } from 'react';
import { Agent, api, gw, Me } from '../api.ts';
import { StopPanel } from '../actions.tsx';
import { usePoll } from '../hooks.ts';
import { ago, Button, DecisionBar, Drawer, Empty, inputCls, Mark, Problem, shortAgent, shortHuman, Title, useNow } from '../ui.tsx';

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

export default function Agents({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const now = useNow(10000);
  const [q, setQ] = useState('');
  const [sel, setSel] = useState<string | null>(null);
  const { data, error, reload } = usePoll(
    () => Promise.all(me.gateways.map((g) => api<{ agents: Agent[] }>('GET', gw(g, '/v1/agents')).then((r) => r.agents.map((a) => ({ ...a, gw: g }))))).then(mergeAgents),
    [me.gateways.join('|')],
    5000,
    onSignedOut,
  );
  const rows = useMemo(() => (data || []).filter((a) => !q || `${a.agent} ${a.human}`.toLowerCase().includes(q.toLowerCase())), [data, q]);
  const cur = data?.find((a) => a.agent === sel) || null;

  return (
    <>
      <Title sub="Every agent the gateways have seen: who it works for, what it did, and the state of its session.">Agents</Title>
      <div className="mb-4 max-w-sm">
        <input className={inputCls} aria-label="Find an agent or person" placeholder="Find an agent or person" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      <Problem error={error} />
      {data && rows.length === 0 ? (
        <Empty title={q ? 'No agent matches' : 'No agent has made a request yet'}>Agents appear here after their first request through a gateway.</Empty>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line">
          <table className="w-full min-w-[760px] text-sm">
            <thead className="bg-ink-2 text-left text-quiet">
              <tr>
                <th className="px-4 py-2.5 font-normal">Agent</th>
                <th className="px-4 py-2.5 font-normal">Works for</th>
                <th className="px-4 py-2.5 font-normal">Last request</th>
                <th className="w-48 px-4 py-2.5 font-normal">Requests</th>
                <th className="px-4 py-2.5 font-normal">Session</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/70">
              {rows.map((a) => {
                const [sw, st] = sessionWords(a.session_state);
                return (
                  <tr key={a.agent} className="cursor-pointer hover:bg-ink-2" onClick={() => setSel(a.agent)}>
                    <td className="px-4 py-3">
                      <button className="text-left" onClick={() => setSel(a.agent)}>
                        <span className="font-medium">{shortAgent(a.agent)}</span>
                        {a.blocked && <span className="ml-2 rounded bg-deny/15 px-1.5 py-0.5 text-xs text-deny">blocked</span>}
                        <span className="mono block break-all text-xs text-dim">{a.agent}</span>
                      </button>
                    </td>
                    <td className="px-4 py-3">{shortHuman(a.human)}</td>
                    <td className="px-4 py-3">
                      <Mark d={a.last_decision || 'allow'} />
                      <span className="block text-xs text-dim">{ago(a.last_seen, now)}</span>
                    </td>
                    <td className="px-4 py-3">
                      <span className="mono">{a.requests}</span>
                      <div className="mt-1.5">
                        <DecisionBar counts={a.decisions} />
                      </div>
                    </td>
                    <td className={`px-4 py-3 ${st}`}>{sw}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <Drawer open={!!cur} onClose={() => setSel(null)} title={cur ? shortAgent(cur.agent) : ''}>
        {cur && <AgentDetail me={me} a={cur} onChange={reload} now={now} />}
      </Drawer>
    </>
  );
}

function AgentDetail({ me, a, onChange, now }: { me: Me; a: Agent & { gws?: string[] }; onChange: () => void; now: number }) {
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
        <dd className="mono break-all">{a.agent}</dd>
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
        <h3 className="mb-2 font-display font-semibold">What the gateways decided</h3>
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
      <section className="space-y-2">
        <h3 className="font-display font-semibold">Session</h3>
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
