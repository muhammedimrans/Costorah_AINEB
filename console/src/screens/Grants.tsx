import { FormEvent, useState } from 'react';
import { api, Grant, Me } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Button, ConfirmButton, Empty, Export, Field, inputCls, Problem, SearchBox, Title } from '../ui.tsx';

interface GrantsResp {
  version: string;
  persisted: boolean;
  groups_claims: Record<string, string>;
  grants: Grant[];
}

export default function Grants({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const { data, error, reload } = usePoll(() => (me.idsvc ? api<GrantsResp>('GET', '/api/ids/v1/grants') : Promise.resolve(null)), [me.idsvc], 15000, onSignedOut);
  const [q, setQ] = useState('');
  const rows = (data?.grants || []).filter((g) => !q || `${g.subject || ''} ${g.group || ''} ${g.agent} ${g.issuer} ${g.note || ''} ${g.tenant}`.toLowerCase().includes(q.toLowerCase()));
  if (!me.idsvc)
    return (
      <>
        <Title>Grants</Title>
        <Empty title="No identity service connected">
          Grants decide which people (or groups) may hand work to which agents. They live in the identity service. Connect it with <span className="mono">CONSOLE_IDSVC</span> (see the console README). The Compose trial mints passes directly and has no identity service.
        </Empty>
      </>
    );
  return (
    <>
      <Title
        sub="Who may delegate to which agents. A person's own grant beats a group grant; an exact agent beats a prefix; equally specific grants with different rights refuse the exchange."
        right={data && <Export name="aineb-grants" rows={() => rows.map((g) => ({ id: g.id, provider: g.issuer, person: g.subject || '', group: g.group || '', agents: g.agent, tenant: g.tenant, policy_class: g.policy_class, net_class: g.net_class, risk: g.risk, source: g.source, note: g.note || '', created_by: g.created_by || '' }))} />}
      >
        Grants
      </Title>
      <Problem error={error} />
      {data && (
        <>
          {!data.persisted && <p className="mb-4 text-sm text-signal">The identity service has no grants file: grants added here last until it restarts.</p>}
          <div className="mb-5 flex flex-wrap items-center gap-3">
            <SearchBox value={q} onChange={setQ} placeholder="Find a person, group, agent or note" />
            <span className="text-sm text-quiet">
              {rows.length} of {data.grants.length} grants
            </span>
          </div>
          <div className="panel overflow-x-auto px-2">
            <table className="w-full min-w-[760px] text-sm">
              <thead className="text-left text-quiet">
                <tr>
                  <th className="px-4 py-3.5 font-normal">Who</th>
                  <th className="px-4 py-3.5 font-normal">May use</th>
                  <th className="px-4 py-3.5 font-normal">Rights</th>
                  <th className="px-4 py-3.5 font-normal">Where it comes from</th>
                  <th className="px-4 py-3.5" />
                </tr>
              </thead>
              <tbody className="divide-y divide-line/70">
                {rows.map((g) => (
                  <GrantRow key={g.id} g={g} me={me} onChange={reload} />
                ))}
              </tbody>
            </table>
          </div>
          <div className="mt-10 grid grid-cols-1 gap-10 lg:grid-cols-2">
            {me.role === 'admin' && <AddGrant issuers={[...new Set([...Object.keys(data.groups_claims), ...data.grants.map((g) => g.issuer)])]} groupIssuers={Object.keys(data.groups_claims)} onDone={reload} />}
            <Explain issuers={[...new Set(data.grants.map((g) => g.issuer))]} />
          </div>
        </>
      )}
    </>
  );
}

function GrantRow({ g, me, onChange }: { g: Grant; me: Me; onChange: () => void }) {
  const [err, setErr] = useState<unknown>(null);
  return (
    <tr>
      <td className="px-4 py-3">
        {g.group ? (
          <>
            everyone in group <span className="mono break-words">{g.group}</span>
          </>
        ) : (
          <span className="mono break-all">{g.subject}</span>
        )}
        <span className="block text-xs text-dim">{g.issuer}</span>
      </td>
      <td className="px-4 py-3">
        <span className="mono break-words">{g.agent.endsWith('/*') ? g.agent.slice(0, -1) : g.agent}</span>
        {g.agent.endsWith('/*') && <span className="block text-xs text-dim">every agent under this path</span>}
      </td>
      <td className="px-4 py-3 text-quiet">
        tenant <span className="text-paper">{g.tenant}</span>, policy {g.policy_class}, network {g.net_class}, risk {g.risk}
      </td>
      <td className="px-4 py-3 text-quiet">
        {g.source === 'config' ? 'config file' : `added by ${g.created_by || 'admin'}`}
        {g.note && <span className="block text-xs">{g.note}</span>}
      </td>
      <td className="px-4 py-3 text-right">
        {me.role === 'admin' && g.source === 'managed' && (
          <ConfirmButton confirm="Remove this grant?" onConfirm={() => api('DELETE', `/api/ids/v1/grants/${g.id}`).then(onChange, setErr)}>
            Remove
          </ConfirmButton>
        )}
        <Problem error={err} />
      </td>
    </tr>
  );
}

function AddGrant({ issuers, groupIssuers, onDone }: { issuers: string[]; groupIssuers: string[]; onDone: () => void }) {
  const [f, setF] = useState({ issuer: issuers[0] || '', who: groupIssuers.length ? 'group' : 'subject', value: '', agent: '', tenant: '', policy_class: 0, net_class: 0, risk: 0, note: '' });
  const [err, setErr] = useState<unknown>(null);
  const [ok, setOk] = useState<string | null>(null);
  const set = (k: string, v: string | number) => setF((x) => ({ ...x, [k]: v }));
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    setOk(null);
    try {
      const g = { issuer: f.issuer, [f.who]: f.value, agent: f.agent, tenant: f.tenant, policy_class: Number(f.policy_class), net_class: Number(f.net_class), risk: Number(f.risk), note: f.note };
      const r = await api<{ grant: Grant }>('POST', '/api/ids/v1/grants', g);
      setOk(`Added ${r.grant.id}. It applies to the next token exchange.`);
      onDone();
    } catch (x) {
      setErr(x);
    }
  };
  return (
    <form onSubmit={submit} className="space-y-4">
      <h2 className="font-display text-xl font-medium">Add a grant</h2>
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <Field label="Identity provider">
          <select className={inputCls} value={f.issuer} onChange={(e) => set('issuer', e.target.value)}>
            {issuers.map((i) => (
              <option key={i}>{i}</option>
            ))}
          </select>
        </Field>
        <Field label="For">
          <select className={inputCls} value={f.who} onChange={(e) => set('who', e.target.value)}>
            <option value="subject">one person</option>
            <option value="group" disabled={!groupIssuers.includes(f.issuer)}>
              a group
            </option>
          </select>
        </Field>
      </div>
      <Field label={f.who === 'group' ? 'Group id (Entra ID: the group object id)' : "Person's id (Entra ID: object id)"}>
        <input className={inputCls} value={f.value} onChange={(e) => set('value', e.target.value)} required />
      </Field>
      <Field label="Agent" hint="An exact SPIFFE ID, or end it with /* for every agent under that path.">
        <input className={`${inputCls} mono`} value={f.agent} onChange={(e) => set('agent', e.target.value)} placeholder="spiffe://acme/agent/finance/*" required />
      </Field>
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
        <Field label="Tenant">
          <input className={inputCls} value={f.tenant} onChange={(e) => set('tenant', e.target.value)} required />
        </Field>
        <Field label="Policy class">
          <input className={inputCls} type="number" min={0} value={f.policy_class} onChange={(e) => set('policy_class', e.target.value)} />
        </Field>
        <Field label="Network class">
          <input className={inputCls} type="number" min={0} value={f.net_class} onChange={(e) => set('net_class', e.target.value)} />
        </Field>
        <Field label="Risk">
          <input className={inputCls} type="number" min={0} max={255} value={f.risk} onChange={(e) => set('risk', e.target.value)} />
        </Field>
      </div>
      <Field label="Note">
        <input className={inputCls} value={f.note} maxLength={512} onChange={(e) => set('note', e.target.value)} placeholder="Finance team may use the finance agents" />
      </Field>
      <Button kind="go" type="submit">
        Add the grant
      </Button>
      {ok && <p className="text-sm text-tether">{ok}</p>}
      <Problem error={err} />
    </form>
  );
}

function Explain({ issuers }: { issuers: string[] }) {
  const [f, setF] = useState({ issuer: issuers[0] || '', subject: '', groups: '', agent: '' });
  const [r, setR] = useState<any>(null);
  const [err, setErr] = useState<unknown>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      setR(await api('POST', '/api/ids/v1/grants/explain', { ...f, groups: f.groups.split(/[\s,]+/).filter(Boolean) }));
    } catch (x) {
      setErr(x);
    }
  };
  return (
    <form onSubmit={submit} className="space-y-4">
      <h2 className="font-display text-xl font-medium">Why would this be allowed?</h2>
      <p className="text-sm text-quiet">Check which grant a person would get for an agent. Nothing is issued.</p>
      <Field label="Identity provider">
        <input className={inputCls} value={f.issuer} onChange={(e) => setF({ ...f, issuer: e.target.value })} />
      </Field>
      <Field label="Person's id">
        <input className={inputCls} value={f.subject} onChange={(e) => setF({ ...f, subject: e.target.value })} />
      </Field>
      <Field label="Their groups" hint="Separated by commas or spaces, as in their token.">
        <input className={inputCls} value={f.groups} onChange={(e) => setF({ ...f, groups: e.target.value })} />
      </Field>
      <Field label="Agent">
        <input className={`${inputCls} mono`} value={f.agent} onChange={(e) => setF({ ...f, agent: e.target.value })} />
      </Field>
      <Button type="submit">Check</Button>
      {r && (
        <div role="status" className={`rounded-2xl p-4 text-sm ${r.decision === 'grant' ? 'bg-lime-soft/70' : 'bg-deny/10'}`}>
          {r.decision === 'grant' && (
            <p>
              Allowed by <span className="mono">{r.grant.id}</span> ({r.grant.group ? `group ${r.grant.group}` : 'their own grant'}): tenant {r.grant.tenant}, policy {r.grant.policy_class}.
            </p>
          )}
          {r.decision === 'none' && <p>Refused: no grant for this person or their groups and this agent.</p>}
          {r.decision === 'ambiguous' && <p>Refused: {r.candidates.length} equally specific grants give different rights ({r.candidates.map((c: Grant) => c.id).join(', ')}). Make one more specific or remove one.</p>}
        </div>
      )}
      <Problem error={err} />
    </form>
  );
}
