import { useState } from 'react';
import { api, gw, Me, Pending } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Banknote, Inbox, KeyRound, Send } from 'lucide-react';
import { ago, Avatar, Button, Card, Drawer, Empty, Export, Field, IconDot, inputCls, Problem, SearchBox, shortAgent, shortHuman, Status, Tabs, Tag, Title, useNow } from '../ui.tsx';

const EFFECT: Record<string, string> = { money: 'moves money', write_irreversible: 'cannot be undone', write_reversible: 'changes data', read: 'reads data' };
const STATUS: Record<string, [string, string]> = {
  approved: ['Approved, waiting for the agent to retry', 'text-tether'],
  used: ['Approved and carried out', 'text-tether'],
  denied: ['Denied', 'text-deny'],
  expired: ['Expired without a decision', 'text-quiet'],
  rejected: ['Approval no longer valid when used', 'text-signal'],
};

export default function Approvals({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const now = useNow(5000);
  const [open, setOpen] = useState<Pending | null>(null);
  const [tab, setTab] = useState<'waiting' | 'decided'>('waiting');
  const [q, setQ] = useState('');
  const { data, error, reload } = usePoll(
    () =>
      Promise.all(
        me.gateways.map((g) =>
          api<{ approvals: Pending[]; approvers: string[] }>('GET', gw(g, '/v1/approvals')).then((r) => ({ items: r.approvals.map((p) => ({ ...p, gw: g })), approvers: r.approvers })),
        ),
      ).then((rs) => ({ items: rs.flatMap((r) => r.items).sort((a, b) => b.created - a.created), approvers: [...new Set(rs.flatMap((r) => r.approvers))] })),
    [me.gateways.join('|')],
    4000,
    onSignedOut,
  );
  const pending = data?.items.filter((p) => p.status === 'pending') || [];
  const decided = data?.items.filter((p) => p.status !== 'pending').slice(0, 30) || [];

  const approved = decided.filter((p) => p.status === 'approved' || p.status === 'used').length;
  const denied = decided.filter((p) => p.status === 'denied').length;
  return (
    <>
      <Title sub={`${pending.length} waiting, ${approved} approved and ${denied} denied lately. Only an approver's own key can approve; anyone here may deny.`}>Approvals</Title>
      <Tabs tabs={[{ id: 'waiting', label: 'Waiting', count: pending.length }, { id: 'decided', label: 'Decided', count: decided.length }]} value={tab} onChange={setTab} />
      <Problem error={error} />
      {tab === 'waiting' && (
        <>
          <section className="stagger mb-6 grid grid-cols-1 gap-4 md:grid-cols-3">
            <Card tone="dark">
              <div className="flex items-start justify-between">
                <p className="text-snow/60">Waiting now</p>
                <IconDot tone="lime" size={40}>
                  <Inbox size={18} />
                </IconDot>
              </div>
              <p className="num mt-3 font-display text-[2.4rem] leading-none font-medium">{pending.length}</p>
              <p className="mt-2 text-sm text-snow/60">{pending.length ? `oldest asked ${ago(Math.min(...pending.map((p) => p.created)), now)}` : 'nothing held'}</p>
            </Card>
            <Card>
              <div className="flex items-start justify-between">
                <p className="text-quiet">Moves money or cannot be undone</p>
                <IconDot tone="light" size={40}>
                  <Banknote size={18} />
                </IconDot>
              </div>
              <p className="num mt-3 font-display text-[2.4rem] leading-none font-medium">{pending.filter((p) => p.effect === 'money' || p.effect === 'write_irreversible').length}</p>
              <p className="mt-2 text-sm text-quiet">of the requests waiting</p>
            </Card>
            <Card tone="lime">
              <div className="flex items-start justify-between">
                <p className="opacity-70">Approvers enrolled</p>
                <span className="grid h-10 w-10 place-items-center rounded-full bg-white/70">
                  <KeyRound size={18} />
                </span>
              </div>
              <p className="num mt-3 font-display text-[2.4rem] leading-none font-medium">{data?.approvers.length ?? 0}</p>
              <p className="mt-2 truncate text-sm opacity-70">{data?.approvers.join(', ') || 'enroll one in Setup'}</p>
            </Card>
          </section>
          {data && pending.length === 0 ? (
            <Empty title="Nothing is waiting">When an agent's request needs a person, it appears here within seconds.</Empty>
          ) : (
            <ul className="stagger grid grid-cols-1 gap-4 lg:grid-cols-2">
              {pending.map((p) => {
                const left = Math.max(0, Math.ceil((p.expires - now) / 60));
                return (
                  <li key={p.id}>
                    <Card className="flex h-full flex-col">
                      <div className="flex items-start gap-4">
                        <IconDot>{p.effect === 'money' ? <Banknote size={21} /> : <Send size={20} />}</IconDot>
                        <div className="min-w-0 flex-1">
                          <p className="font-display text-[1.25rem] font-medium">
                            {shortAgent(p.agent)} <span className="text-quiet">wants to</span>
                          </p>
                          <p className="mono truncate text-sm">
                            {p.method} {p.path}
                          </p>
                        </div>
                        <Status tone={left < 3 ? 'bad' : 'warn'}>{left} min left</Status>
                      </div>
                      <div className="mt-4 flex flex-wrap gap-2">
                        <Tag soft>{EFFECT[p.effect] || p.effect}</Tag>
                        {p.tool && <Tag>MCP tool {p.tool}</Tag>}
                        <Tag>{p.gw}</Tag>
                      </div>
                      <pre className="mono mt-4 max-h-40 overflow-auto rounded-2xl bg-ink-3 p-4 text-sm whitespace-pre-wrap break-all text-paper">{p.body_preview || '(no body)'}</pre>
                      <div className="mt-auto flex items-center justify-between gap-3 pt-5">
                        <span className="flex min-w-0 items-center gap-2.5">
                          <Avatar name={p.human} size={34} />
                          <span className="min-w-0">
                            <span className="block truncate">for {shortHuman(p.human)}</span>
                            <span className="block text-xs text-quiet">asked {ago(p.created, now)}</span>
                          </span>
                        </span>
                        <Button kind="go" onClick={() => setOpen(p)}>
                          Review
                        </Button>
                      </div>
                    </Card>
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
      {tab === 'decided' && decided.length > 0 && (
        <div className="mb-5 flex flex-wrap items-center gap-3">
          <SearchBox value={q} onChange={setQ} placeholder="Find an agent, person, path or approver" />
          <Export name="aineb-approvals" rows={() => decided.map((p) => ({ id: p.id, status: p.status, agent: p.agent, person: p.human, method: p.method, path: p.path, effect: p.effect, asked: new Date(p.created * 1000).toISOString(), decided_by: p.decided_by || '', decided_at: p.decided_at ? new Date(p.decided_at * 1000).toISOString() : '', note: p.note || '', gateway: p.gw }))} />
        </div>
      )}
      {tab === 'decided' && (decided.length === 0 ? (
        <Empty title="Nothing decided yet">Approved, denied and expired requests appear here.</Empty>
      ) : (
          <ul className="panel divide-y divide-line/60 overflow-hidden text-sm">
            {decided.filter((p) => !q || `${p.agent} ${p.human} ${p.path} ${p.decided_by || ''} ${p.note || ''}`.toLowerCase().includes(q.toLowerCase())).map((p) => {
              const [w, t] = STATUS[p.status] || [p.status, 'text-quiet'];
              return (
                <li key={p.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5">
                  <span className="flex min-w-0 items-center gap-3">
                    <Avatar name={p.human} size={30} />
                    <span>
                      <span className="font-medium">{shortAgent(p.agent)}</span>{' '}
                      <span className="mono text-quiet">
                        {p.method} {p.path}
                      </span>
                    </span>
                  </span>
                  <span className={t}>
                    {w}
                    {p.decided_by && <span className="text-quiet"> by {p.decided_by}</span>}
                    {p.note && <span className="text-quiet"> (“{p.note}”)</span>}
                  </span>
                </li>
              );
            })}
          </ul>
      ))}
      <Drawer open={!!open} onClose={() => setOpen(null)} title="Review a held request">
        {open && <Review me={me} p={open} approvers={data?.approvers || []} done={() => { setOpen(null); reload(); }} />}
      </Drawer>
    </>
  );
}

function Review({ me, p, approvers, done }: { me: Me; p: Pending; approvers: string[]; done: () => void }) {
  const [signed, setSigned] = useState('');
  const [reason, setReason] = useState('');
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const cmd = `aineb-tool approve --sk <your approval key file> --approver ${approvers[0] || '<your approver name>'} --session ${p.session} --action-hash ${p.action_hash} --epoch ${p.taint_epoch} --ttl 300`;
  const act = async (f: () => Promise<unknown>) => {
    setBusy(true);
    setErr(null);
    try {
      await f();
      done();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-7 text-sm">
      <dl className="grid grid-cols-[6.5rem_1fr] gap-x-4 gap-y-2">
        <dt className="text-quiet">Agent</dt>
        <dd className="mono break-all">{p.agent}</dd>
        <dt className="text-quiet">For</dt>
        <dd className="mono break-all">{p.human}</dd>
        <dt className="text-quiet">Request</dt>
        <dd className="mono break-all">
          {p.method} {p.path}
        </dd>
        <dt className="text-quiet">Body</dt>
        <dd>
          {p.body_len} bytes, SHA-256 <span className="mono break-all text-xs">{p.body_sha256}</span>
        </dd>
        <dt className="text-quiet">Gateway</dt>
        <dd className="mono">{p.gw}</dd>
      </dl>
      <pre className="mono max-h-64 overflow-auto rounded-2xl bg-ink-3 p-4 whitespace-pre-wrap break-all">{p.body_preview || '(no body)'}</pre>
      {me.role !== 'admin' ? (
        <p className="text-quiet">You are signed in read-only.</p>
      ) : (
        <>
          <section className="space-y-3">
            <h3 className="font-display text-base font-semibold">Approve</h3>
            <p className="text-quiet">
              An approval is the approver's own signature over exactly this request. The console cannot make one, so a stolen console password cannot approve a payment. On the approver's device, run:
            </p>
            <pre className="mono overflow-x-auto rounded-2xl bg-ink-3 p-4 text-xs whitespace-pre-wrap break-all">{cmd}</pre>
            <Field label="Paste what it printed" hint="It is valid for this request only, once, for the time given by --ttl.">
              <textarea className={`${inputCls} mono h-20 text-xs`} value={signed} onChange={(e) => setSigned(e.target.value.trim())} />
            </Field>
            <Button kind="go" disabled={busy || !signed} onClick={() => act(() => api('POST', gw(p.gw, `/v1/approvals/${p.id}/approve`), { approval: signed }))}>
              Submit the approval
            </Button>
          </section>
          <section className="space-y-3 border-t border-line pt-6">
            <h3 className="font-display text-base font-semibold">Deny</h3>
            <Field label="Reason (the agent's retries are refused)">
              <input className={inputCls} value={reason} maxLength={256} onChange={(e) => setReason(e.target.value)} placeholder="Not our supplier" />
            </Field>
            <Button kind="stop" disabled={busy} onClick={() => act(() => api('POST', gw(p.gw, `/v1/approvals/${p.id}/deny`), { reason }))}>
              Deny
            </Button>
          </section>
        </>
      )}
      <Problem error={err} />
    </div>
  );
}
