import { ChangeEvent, useState } from 'react';
import { api, gw, Me } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { ago, Button, Drawer, Empty, Field, inputCls, Problem, Title, useNow } from '../ui.tsx';

export interface Release {
  seq: number;
  version: string;
  previous?: string | null;
  ts: number;
  actor: string;
  source: 'startup' | 'apply' | 'rollback' | 'signed' | 'auto_rollback' | string;
  note: string;
  signed_version?: number | null;
  changes: any;
}
interface Releases {
  current_version: string;
  max_signed_version: number;
  release_key: boolean;
  apply_enabled: boolean;
  watching: { version: string; until: number; requests: number; failures: number; back_to: number } | null;
  releases: Release[];
}

const SOURCE: Record<string, [string, string]> = {
  startup: ['Started with', 'text-quiet'],
  apply: ['Applied', 'text-paper'],
  rollback: ['Rolled back', 'text-signal'],
  signed: ['Signed release', 'text-tether'],
  auto_rollback: ['Rolled back automatically', 'text-deny'],
};

/** "routes: added /pay; changed /files · dlp" from the gateway's change summary. */
export function changeText(c: any): string {
  if (!c || typeof c !== 'object') return '';
  const parts: string[] = [];
  for (const k of ['routes', 'route_policies', 'approvers']) {
    const d = c[k];
    if (!d) continue;
    const bits = [d.added?.length && `added ${d.added.join(', ')}`, d.removed?.length && `removed ${d.removed.join(', ')}`, d.changed?.length && `changed ${d.changed.join(', ')}`].filter(Boolean);
    if (bits.length) parts.push(`${k.replace('_', ' ')}: ${bits.join('; ')}`);
  }
  if (c.other?.length) parts.push(c.other.join(', '));
  return parts.join(' · ');
}

const short = (v: string) => v.slice(0, 12);

function b64(buf: ArrayBuffer): string {
  const b = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

function SignedUpload({ g, enabled, maxSigned, onDone }: { g: string; enabled: boolean; maxSigned: number; onDone: () => void }) {
  const [files, setFiles] = useState<File[]>([]);
  const [err, setErr] = useState<unknown>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [pick, setPick] = useState(0); // a fresh file input after each upload
  if (!enabled)
    return (
      <p className="text-sm text-quiet">
        This gateway has no release key, so it does not take signed releases. Set <span className="mono">management.release_pubkey</span> to the public key you sign bundles with (<span className="mono">aineb-deploy keygen</span>).
      </p>
    );
  const names = files.map((f) => f.name);
  const ready = names.includes('manifest.json') && names.includes('manifest.sig') && names.includes('gateway.json');
  const send = async () => {
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const text = async (n: string) => (await files.find((f) => f.name === n)!.text()).trim();
      const body: any = { manifest: await text('manifest.json'), signature: await text('manifest.sig'), files: {} };
      for (const f of files) if (f.name !== 'manifest.json' && f.name !== 'manifest.sig') body.files[f.name] = b64(await f.arrayBuffer());
      const r = await api<{ version: string; seq?: number }>('POST', gw(g, '/v1/releases/signed'), body);
      setMsg(`Signed release applied. Configuration ${short(r.version)} is live.`);
      setFiles([]);
      setPick((n) => n + 1);
      onDone();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-3">
      <p className="text-sm text-quiet">
        Pick the files of a bundle made with <span className="mono">aineb-deploy</span>: <span className="mono">manifest.json</span>, <span className="mono">manifest.sig</span> and <span className="mono">gateway.json</span>. The gateway checks the signature and every file, and only takes a bundle newer than the last signed one
        {maxSigned > 0 ? ` (version ${maxSigned})` : ''}.
      </p>
      <input key={pick} type="file" multiple aria-label="Bundle files" className="block text-sm text-quiet file:mr-3 file:rounded-md file:border file:border-line file:bg-ink-3 file:px-3 file:py-1.5 file:text-paper" onChange={(e: ChangeEvent<HTMLInputElement>) => setFiles(Array.from(e.target.files || []))} />
      {files.length > 0 && !ready && <p className="text-sm text-signal">Still missing: {['manifest.json', 'manifest.sig', 'gateway.json'].filter((n) => !names.includes(n)).join(', ')}.</p>}
      <Button kind="go" disabled={busy || !ready} onClick={send}>
        {busy ? 'Checking…' : 'Apply signed release'}
      </Button>
      {msg && (
        <p className="text-sm text-tether" role="status">
          {msg}
        </p>
      )}
      <Problem error={err} />
    </div>
  );
}

function Detail({ me, g, r, data, onClose, onDone }: { me: Me; g: string; r: Release; data: Releases; onClose: () => void; onDone: () => void }) {
  const d = usePoll(() => api<{ release: Release; config: any; compared_with_current: any }>('GET', gw(g, `/v1/releases/${r.seq}`)), [g, r.seq], 0, () => {});
  const [note, setNote] = useState('');
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const live = r.version === data.current_version;
  const allowed = data.apply_enabled || r.source === 'signed' || r.source === 'startup';
  const diff = d.data ? changeText(d.data.compared_with_current) : '';
  const rollback = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api('POST', gw(g, `/v1/releases/${r.seq}/rollback`), { if_version: data.current_version, note: note.trim() || `back to #${r.seq}` });
      onDone();
      onClose();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Drawer open onClose={onClose} title={`Release #${r.seq}`}>
      <dl className="space-y-1.5 text-sm">
        <div className="flex justify-between gap-4">
          <dt className="text-quiet">What happened</dt>
          <dd className={SOURCE[r.source]?.[1]}>
            {SOURCE[r.source]?.[0] || r.source}
            {r.signed_version ? ` (bundle version ${r.signed_version})` : ''}
          </dd>
        </div>
        <div className="flex justify-between gap-4">
          <dt className="text-quiet">When</dt>
          <dd>{new Date(r.ts * 1000).toLocaleString()}</dd>
        </div>
        <div className="flex justify-between gap-4">
          <dt className="text-quiet">By</dt>
          <dd>{r.actor}</dd>
        </div>
        {r.note && (
          <div className="flex justify-between gap-4">
            <dt className="text-quiet">Note</dt>
            <dd className="text-right">{r.note}</dd>
          </div>
        )}
        <div className="flex justify-between gap-4">
          <dt className="text-quiet">Configuration</dt>
          <dd className="mono">{short(r.version)}</dd>
        </div>
      </dl>
      <section className="mt-6">
        <h3 className="font-display font-semibold">Compared with what runs now</h3>
        {d.error ? <Problem error={d.error} /> : !d.data ? <p className="mt-1 text-sm text-quiet">Loading…</p> : live ? <p className="mt-1 text-sm text-quiet">This is what runs now.</p> : <p className="mt-1 text-sm">{diff || 'No difference in routes, policies, approvers or settings the gateway compares.'}</p>}
      </section>
      {me.role === 'admin' && !live && (
        <section className="mt-6 space-y-3 border-t border-line pt-5">
          <h3 className="font-display font-semibold">Roll back to this release</h3>
          {allowed ? (
            <>
              <p className="text-sm text-quiet">The gateway checks it like any new configuration and switches without dropping connections. The rollback is itself a release, so you can go forward again.</p>
              <Field label="Why (kept with the release)">
                <input className={inputCls} value={note} maxLength={200} onChange={(e) => setNote(e.target.value)} placeholder="The new /pay route broke checkout" />
              </Field>
              <Button kind="stop" disabled={busy} onClick={rollback}>
                {busy ? 'Rolling back…' : `Roll back to #${r.seq}`}
              </Button>
            </>
          ) : (
            <p className="text-sm text-quiet">This gateway takes only signed releases, so it can only go back to a signed release or the one it started with.</p>
          )}
          <Problem error={err} />
        </section>
      )}
      {d.data && (
        <details className="mt-6">
          <summary className="cursor-pointer text-sm text-quiet hover:text-paper">The configuration (secrets removed)</summary>
          <pre className="mono mt-2 max-h-[50vh] overflow-auto rounded-md border border-line bg-ink p-3 text-xs">{JSON.stringify(d.data.config, null, 2)}</pre>
        </details>
      )}
    </Drawer>
  );
}

export default function ReleasesScreen({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const [g, setG] = useState(me.gateways[0]);
  const [open, setOpen] = useState<Release | null>(null);
  const { data, error, reload } = usePoll(() => api<Releases>('GET', gw(g, '/v1/releases')), [g], 5000, onSignedOut);
  const now = useNow();
  const w = data?.watching;
  return (
    <>
      <Title
        sub="Every configuration a gateway has run, newest first. Roll back to any of them; a new configuration applied with a watch window goes back by itself if it breaks traffic."
        right={
          me.gateways.length > 1 && (
            <label className="text-sm text-quiet">
              Gateway{' '}
              <select className="ml-2 rounded-md border border-line bg-ink px-2 py-1.5 text-paper" value={g} onChange={(e) => setG(e.target.value)}>
                {me.gateways.map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </label>
          )
        }
      >
        Releases
      </Title>
      <Problem error={error} />
      {w && (
        <p role="status" className="mb-5 rounded-md border border-signal/50 bg-signal/10 px-4 py-2.5 text-sm">
          Watching the newest release for {Math.max(0, Math.round(w.until - now))} more seconds: {w.failures} of {w.requests} requests failed. If half fail (after at least 20), the gateway goes back to #{w.back_to} by itself.
        </p>
      )}
      {data && data.releases.length === 0 && <Empty title="No releases yet">The gateway records a release when it starts and each time its configuration changes.</Empty>}
      {data && data.releases.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-line">
          <table className="w-full text-left text-sm">
            <thead className="bg-ink-2 text-quiet">
              <tr>
                <th className="px-4 py-2.5 font-medium">Release</th>
                <th className="px-4 py-2.5 font-medium">What happened</th>
                <th className="px-4 py-2.5 font-medium">What changed</th>
                <th className="px-4 py-2.5 font-medium">By</th>
                <th className="px-4 py-2.5 font-medium">When</th>
              </tr>
            </thead>
            <tbody>
              {data.releases.map((r) => {
                const live = r.version === data.current_version;
                return (
                  <tr key={r.seq} className={`cursor-pointer border-t border-line/70 hover:bg-ink-3/50 ${live ? 'bg-tether/5' : ''}`} onClick={() => setOpen(r)}>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <button className="font-medium underline-offset-4 hover:underline" onClick={() => setOpen(r)}>
                        #{r.seq}
                      </button>
                      <span className="mono ml-2 text-quiet">{short(r.version)}</span>
                      {live && <span className="ml-2 rounded-full bg-tether px-2 py-0.5 text-xs font-semibold text-ink">live</span>}
                    </td>
                    <td className={`px-4 py-2.5 ${SOURCE[r.source]?.[1] || ''}`}>
                      {SOURCE[r.source]?.[0] || r.source}
                      {r.signed_version ? <span className="text-quiet"> v{r.signed_version}</span> : null}
                      {r.note && <span className="block text-xs text-quiet">{r.note}</span>}
                    </td>
                    <td className="max-w-[40ch] px-4 py-2.5 text-quiet">{changeText(r.changes) || '—'}</td>
                    <td className="px-4 py-2.5">{r.actor}</td>
                    <td className="px-4 py-2.5 whitespace-nowrap text-quiet" title={new Date(r.ts * 1000).toLocaleString()}>
                      {ago(r.ts, now)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {data && me.role === 'admin' && (
        <section className="mt-8 max-w-[68ch] space-y-3">
          <h2 className="font-display text-xl font-semibold">Apply a signed release</h2>
          <SignedUpload g={g} enabled={data.release_key} maxSigned={data.max_signed_version} onDone={reload} />
        </section>
      )}
      {open && data && <Detail me={me} g={g} r={open} data={data} onClose={() => setOpen(null)} onDone={reload} />}
    </>
  );
}
