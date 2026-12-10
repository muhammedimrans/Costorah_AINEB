import { useState } from 'react';
import { api, gw, Me, Pending } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { ago, Button, Drawer, Empty, Field, inputCls, Problem, shortAgent, shortHuman, Title, useNow } from '../ui.tsx';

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

  return (
    <>
      <Title sub="Requests the taint rules held because the agent had read outside content. Only an approver's own key can approve one; anyone here may deny it.">Approvals</Title>
      <Problem error={error} />
      {data && pending.length === 0 ? (
        <Empty title="Nothing is waiting">When an agent's request needs a person, it appears here within seconds.</Empty>
      ) : (
        <ul className="space-y-3">
          {pending.map((p) => (
            <li key={p.id} className="rounded-lg border border-signal/40 bg-ink-2 p-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="min-w-0">
                  <p className="text-[1.05rem]">
                    <span className="font-semibold">{shortAgent(p.agent)}</span> <span className="text-quiet">for</span> <span className="font-semibold">{shortHuman(p.human)}</span> <span className="text-quiet">wants to</span>{' '}
                    <span className="mono">
                      {p.method} {p.path}
                    </span>
                  </p>
                  <p className="mt-1 text-sm text-signal">
                    {p.tool ? `MCP tool ${p.tool}, ` : ''}
                    {EFFECT[p.effect] || p.effect}
                    <span className="text-quiet">
                      , asked {ago(p.created, now)}, expires in {Math.max(0, Math.ceil((p.expires - now) / 60))} min
                    </span>
                  </p>
                </div>
                <Button kind="plain" onClick={() => setOpen(p)}>
                  Review
                </Button>
              </div>
              <pre className="mono mt-3 max-h-40 overflow-auto rounded-md bg-ink p-3 text-sm whitespace-pre-wrap break-all text-paper">{p.body_preview || '(no body)'}</pre>
            </li>
          ))}
        </ul>
      )}
      {decided.length > 0 && (
        <section className="mt-10">
          <h2 className="mb-3 font-display text-lg font-semibold">Decided</h2>
          <ul className="divide-y divide-line/70 rounded-lg border border-line text-sm">
            {decided.map((p) => {
              const [w, t] = STATUS[p.status] || [p.status, 'text-quiet'];
              return (
                <li key={p.id} className="flex flex-wrap justify-between gap-3 px-4 py-2.5">
                  <span>
                    <span className="font-medium">{shortAgent(p.agent)}</span>{' '}
                    <span className="mono text-quiet">
                      {p.method} {p.path}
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
        </section>
      )}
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
      <pre className="mono max-h-64 overflow-auto rounded-md bg-ink p-3 whitespace-pre-wrap break-all">{p.body_preview || '(no body)'}</pre>
      {me.role !== 'admin' ? (
        <p className="text-quiet">You are signed in read-only.</p>
      ) : (
        <>
          <section className="space-y-3">
            <h3 className="font-display text-base font-semibold">Approve</h3>
            <p className="text-quiet">
              An approval is the approver's own signature over exactly this request. The console cannot make one, so a stolen console password cannot approve a payment. On the approver's device, run:
            </p>
            <pre className="mono overflow-x-auto rounded-md border border-line bg-ink p-3 text-xs whitespace-pre-wrap break-all">{cmd}</pre>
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
