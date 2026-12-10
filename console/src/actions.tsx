import { useState } from 'react';
import { api, Block, Me } from './api.ts';
import { Button, Field, inputCls, Problem } from './ui.tsx';

const DURATIONS: Array<[string, number | null]> = [
  ['15 minutes', 900],
  ['1 hour', 3600],
  ['1 day', 86400],
  ['Until someone unblocks it', null],
];

/** Block / unblock (every gateway, reversible) and cancel (the revocation authority, permanent) for one subject. */
export function StopPanel({ me, kind, subject, blocked, onChange, noun }: { me: Me; kind: 'agent' | 'human'; subject: string; blocked: Block | null; onChange: () => void; noun: string }) {
  const [reason, setReason] = useState('');
  const [dur, setDur] = useState(1);
  const [confirm, setConfirm] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  if (me.role !== 'admin') return <p className="text-sm text-quiet">You are signed in read-only.</p>;
  const run = async (f: () => Promise<string>) => {
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      setMsg(await f());
      onChange();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const partial = (r: { results: Array<{ name: string; status: number }> }) => {
    const bad = r.results.filter((x) => x.status >= 300).map((x) => x.name);
    return bad.length ? ` Not applied on: ${bad.join(', ')}.` : '';
  };
  const word = subject.split('/').pop() || subject;
  return (
    <div className="space-y-6">
      {blocked ? (
        <section className="space-y-3">
          <p className="text-sm">
            <span className="font-medium text-deny">Blocked</span> by {blocked.by}
            {blocked.reason && <>: “{blocked.reason}”</>}
            {blocked.expires ? <span className="text-quiet">, until {new Date(blocked.expires * 1000).toLocaleString()}</span> : <span className="text-quiet">, until someone unblocks it</span>}.
          </p>
          <Button disabled={busy} onClick={() => run(async () => 'Unblocked on every gateway.' + partial(await api('DELETE', '/api/blocks', { kind, subject })))}>
            Unblock {noun}
          </Button>
        </section>
      ) : (
        <section className="space-y-3">
          <h3 className="font-display text-lg font-medium">Block {noun}</h3>
          <p className="text-sm text-quiet">Its next request is refused on every gateway. You can undo this.</p>
          <Field label="Reason (kept in the audit log)">
            <input className={inputCls} value={reason} maxLength={256} onChange={(e) => setReason(e.target.value)} placeholder="Incident 42: unexpected payments" />
          </Field>
          <Field label="For how long">
            <select className={inputCls} value={dur} onChange={(e) => setDur(Number(e.target.value))}>
              {DURATIONS.map(([l], i) => (
                <option key={l} value={i}>
                  {l}
                </option>
              ))}
            </select>
          </Field>
          <Button kind="stop" disabled={busy} onClick={() => run(async () => 'Blocked on every gateway.' + partial(await api('POST', '/api/blocks', { kind, subject, reason, ...(DURATIONS[dur][1] ? { ttl_secs: DURATIONS[dur][1] } : {}) })))}>
            Block {noun}
          </Button>
        </section>
      )}
      {me.ra && (
        <section className="space-y-3 border-t border-line pt-5">
          <h3 className="font-display text-lg font-medium">Cancel {noun} everywhere</h3>
          <p className="text-sm text-quiet">The revocation authority signs a cancellation that every gateway applies within a heartbeat, and open connections are closed. This cannot be undone: the {noun} needs new credentials.</p>
          <Field label={`Type ${word} to confirm`}>
            <input className={inputCls} value={confirm} onChange={(e) => setConfirm(e.target.value)} />
          </Field>
          <Button kind="stop" disabled={busy || confirm !== word} onClick={() => run(async () => {
            const r = await api<{ epoch: number; via: string }>('POST', '/api/revoke', { kind, subject });
            setConfirm('');
            return `Cancelled (revocation epoch ${r.epoch}, via ${r.via}).`;
          })}>
            Cancel {noun} everywhere
          </Button>
        </section>
      )}
      {msg && <p className="text-sm text-tether" role="status">{msg}</p>}
      <Problem error={err} />
    </div>
  );
}
