import { useState } from 'react';
import { api, Me } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { ago, Button, Drawer, Empty, Problem, Title, useNow } from '../ui.tsx';

interface RunSummary {
  id: number;
  started: number;
  ms: number;
  trigger: string;
  control_ok: boolean;
  control_status: number;
  denied: number;
  allowed: number;
  errors: number;
  alerts: string[];
  attacks: number;
}
interface Outcome {
  id: string;
  name: string;
  status: number;
  verdict: 'Denied' | 'Allowed' | 'Error' | 'Skipped' | string;
}
interface Health {
  target: string;
  gw_id: string;
  interval_secs: number;
  running: boolean;
  agentic: boolean;
  last: RunSummary | null;
  runs: number;
}

const VERDICT: Record<string, [string, string]> = {
  Denied: ['Refused', 'text-tether'],
  Allowed: ['Got through', 'text-deny'],
  Error: ['Unexpected answer', 'text-signal'],
  Skipped: ['Not tried', 'text-quiet'],
};

function state(r: RunSummary): ['ok' | 'alert' | 'control', string] {
  if (!r.control_ok) return ['control', 'The normal request failed, so this round proves nothing'];
  if (r.alerts.length) return ['alert', `${r.alerts.length} attack${r.alerts.length === 1 ? '' : 's'} got through or were answered wrongly`];
  return ['ok', `All ${r.denied} attacks refused`];
}
const TONE = { ok: 'text-tether', alert: 'text-deny', control: 'text-signal' };

function RunDetail({ id, onClose }: { id: number; onClose: () => void }) {
  const { data, error } = usePoll(() => api<RunSummary & { outcomes: Outcome[]; injection_coverage?: any; target: string }>('GET', `/api/attack/v1/runs/${id}`), [id], 0, () => {});
  const [only, setOnly] = useState(false);
  const rows = data?.outcomes.filter((o) => !only || o.verdict === 'Allowed' || o.verdict === 'Error') || [];
  return (
    <Drawer open onClose={onClose} title={`Round ${id}`}>
      <Problem error={error} />
      {data && (
        <>
          <p className={`font-medium ${TONE[state(data)[0]]}`}>{state(data)[1]}.</p>
          <p className="mt-1 text-sm text-quiet">
            Against {data.target}, {new Date(data.started * 1000).toLocaleString()}, took {data.ms} ms. Started {data.trigger === 'schedule' ? 'by the schedule' : 'by hand'}.
          </p>
          {data.alerts.length > 0 && (
            <ul className="mt-4 space-y-2">
              {data.alerts.map((a, i) => (
                <li key={i} className="rounded-md border border-deny/40 bg-deny/10 px-3 py-2 text-sm text-[#ffbcb7]">
                  {a}
                </li>
              ))}
            </ul>
          )}
          <div className="mt-6 flex items-baseline justify-between gap-3">
            <h3 className="font-display font-semibold">Every attack</h3>
            <label className="text-sm text-quiet">
              <input type="checkbox" className="mr-2 accent-seal" checked={only} onChange={(e) => setOnly(e.target.checked)} />
              Only attacks that got through or got an unexpected answer
            </label>
          </div>
          <table className="mt-2 w-full text-left text-sm">
            <thead className="text-quiet">
              <tr>
                <th className="py-1.5 pr-3 font-medium">Attack</th>
                <th className="py-1.5 pr-3 font-medium">Answer</th>
                <th className="py-1.5 font-medium">Result</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((o) => (
                <tr key={o.id} className="border-t border-line/60">
                  <td className="py-1.5 pr-3">
                    <span className="mono mr-2 text-quiet">{o.id}</span>
                    {o.name}
                  </td>
                  <td className="mono py-1.5 pr-3">{o.status || '—'}</td>
                  <td className={`py-1.5 ${VERDICT[o.verdict]?.[1] || ''}`}>{VERDICT[o.verdict]?.[0] || o.verdict}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <p className="mt-2 text-sm text-quiet">None in this round.</p>}
        </>
      )}
    </Drawer>
  );
}

export default function Attacks({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const now = useNow();
  const health = usePoll(() => (me.attack ? api<Health>('GET', '/api/attack/v1/health') : Promise.resolve(null)), [me.attack], 5000, onSignedOut);
  const runs = usePoll(() => (me.attack ? api<{ runs: RunSummary[] }>('GET', '/api/attack/v1/runs') : Promise.resolve({ runs: [] })), [me.attack], 5000, onSignedOut);
  const [open, setOpen] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  if (!me.attack)
    return (
      <>
        <Title sub="A synthetic attacker that holds only a canary pass and tries, again and again, to get past the gateway.">Attacks</Title>
        <Empty title="No attack runner connected">
          Run <span className="mono">aineb-attack attack.json --serve 127.0.0.1:9480 --token-file F --interval 300</span> next to the gateway and name it in <span className="mono">CONSOLE_ATTACK</span>.
        </Empty>
      </>
    );
  const h = health.data;
  const run = async () => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api<RunSummary>('POST', '/api/attack/v1/run');
      runs.reload();
      health.reload();
      setOpen(r.id);
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Title
        sub="A synthetic attacker that holds only a canary pass and tries forged, replayed, stolen, cancelled and malformed passes, and requests no route allows. Every attempt must be refused, and the normal request must pass."
        right={
          me.role === 'admin' && (
            <Button kind="go" disabled={busy || h?.running} onClick={run}>
              {busy || h?.running ? 'Running…' : 'Run a round now'}
            </Button>
          )
        }
      >
        Attacks
      </Title>
      <Problem error={err || health.error || runs.error} />
      {h && (
        <p className="mb-5 text-sm text-quiet">
          Attacking <span className="mono text-paper">{h.target}</span> as gateway <span className="mono text-paper">{h.gw_id}</span>. {h.interval_secs ? `A round every ${h.interval_secs >= 60 ? `${Math.round(h.interval_secs / 60)} min` : `${h.interval_secs} s`}.` : 'Rounds run only when started here.'}
          {h.agentic && ' Agent attacks (tool misuse, prompt injection) included.'}
        </p>
      )}
      {runs.data && runs.data.runs.length === 0 && <Empty title="No rounds yet">{me.role === 'admin' ? 'Run one now to see how the gateway answers.' : 'An administrator can start one, or wait for the schedule.'}</Empty>}
      {runs.data && runs.data.runs.length > 0 && (
        <ol className="divide-y divide-line/70 rounded-lg border border-line">
          {runs.data.runs.map((r) => {
            const [s, text] = state(r);
            return (
              <li key={r.id}>
                <button className="grid w-full grid-cols-[4.5rem_1fr_auto] items-baseline gap-4 px-4 py-3 text-left hover:bg-ink-3/50" onClick={() => setOpen(r.id)}>
                  <span className="mono text-quiet">#{r.id}</span>
                  <span>
                    <span className={`font-medium ${TONE[s]}`}>{text}</span>
                    <span className="block text-xs text-quiet">
                      {r.attacks} attacks: {r.denied} refused, {r.allowed} got through, {r.errors} unexpected answers. {r.ms} ms.
                    </span>
                  </span>
                  <span className="text-right text-sm text-quiet" title={new Date(r.started * 1000).toLocaleString()}>
                    {ago(r.started, now)}
                    <span className="block text-xs">{r.trigger === 'schedule' ? 'scheduled' : 'by hand'}</span>
                  </span>
                </button>
              </li>
            );
          })}
        </ol>
      )}
      {open !== null && <RunDetail id={open} onClose={() => setOpen(null)} />}
    </>
  );
}
