import { ReactNode, useState } from 'react';
import { api, Me } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Button, buttonCls, ConfirmButton, CopyButton, Empty, Field, inputCls, Problem, Title, Updated } from '../ui.tsx';

// The setup wizard: one page, the steps in the order they depend on each other. Each step says whether it is done.

interface State {
  gateways: Array<{ name: string; checks: any; error?: any; config: any; apply_enabled: boolean }>;
  idsvc: null | { reachable: boolean; signing_key?: { kid: number; pubkey: string }; issuers: any[]; grants: number; error?: any };
  trust: Array<{ name: string; trusts: boolean }>;
  templates: Record<string, string>;
}

function Step({ n, title, done, children, why }: { n: number; title: string; done: boolean | null; why: string; children: ReactNode }) {
  return (
    <section id={`step-${n}`} className="panel mb-4 grid grid-cols-1 scroll-mt-24 gap-x-6 p-7 md:grid-cols-[3.25rem_1fr]">
      <div className={`mb-3 grid h-12 w-12 place-items-center rounded-full font-display text-xl font-medium ${done ? 'bg-lime text-coal' : 'bg-coal text-snow'}`} aria-hidden>
        {n}
      </div>
      <div className="min-w-0">
        <h2 className="flex flex-wrap items-center gap-3 font-display text-[1.6rem] font-medium tracking-[-0.01em]">
          {title}
          {done !== null && (
            <span className={`rounded-full px-2.5 py-0.5 text-sm font-normal ${done ? 'bg-lime-soft text-tether' : 'bg-orange/15 text-signal'}`}>{done ? 'done' : 'to do'}</span>
          )}
        </h2>
        <p className="mt-1 mb-5 max-w-[72ch] text-quiet">{why}</p>
        {children}
      </div>
    </section>
  );
}

function Result({ ok, children }: { ok: boolean; children: ReactNode }) {
  return <div role="status" className={`mt-4 rounded-2xl p-4 text-sm ${ok ? 'bg-lime-soft/70' : 'bg-deny/10'}`}>{children}</div>;
}

export default function Setup({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const { data: st, error, reload, at } = usePoll(() => api<State>('GET', '/api/wizard/state'), [], 0, onSignedOut);
  const admin = me.role === 'admin';
  return (
    <>
      <Title sub="Connect your identity provider, decide which groups may use which agents, enroll approvers, check every dependency, add routes, and roll out in watch-only first. Then move console sign-in to your organisation accounts.">Setup</Title>
      {!admin && <p className="mb-4 rounded-2xl bg-orange/15 px-5 py-3 text-sm text-signal">You are signed in read-only: you can see each step but not change it.</p>}
      <Problem error={error} />
      {st && <Progress st={st} me={me} at={at} onRefresh={reload} />}
      {st && (
        <div>
          <Provider st={st} admin={admin} onDone={reload} />
          <Groups st={st} admin={admin} />
          <Keys st={st} admin={admin} onDone={reload} />
          <Checks st={st} onDone={reload} />
          <Routes st={st} admin={admin} onDone={reload} />
          <Watch st={st} admin={admin} onDone={reload} />
          <SignIn me={me} st={st} />
        </div>
      )}
    </>
  );
}

// ------------------------------------------------------------------ where you are

function stepsDone(st: State, me: Me): Array<[string, boolean | null]> {
  const approvers: any[] = st.gateways[0]?.config?.approvers || [];
  const allTrust = st.trust.length === 0 || st.trust.every((t) => t.trusts);
  const fails = st.gateways.reduce((n, g) => n + (g.checks?.summary?.fail ?? 1), 0);
  const watching = st.gateways.some((g) => g.config?.watch_only);
  return [
    ['Identity provider', st.idsvc ? st.idsvc.issuers.length > 0 : null],
    ['Groups to agents', st.idsvc ? st.idsvc.grants > 0 : null],
    ['Keys and approvers', approvers.length > 0 && allTrust],
    ['Dependencies', fails === 0],
    ['Destinations', (st.gateways[0]?.config?.routes || []).length > 0],
    [watching ? 'Watch-only on' : 'Enforcing', !watching],
    ['Console sign-in', me.sso],
  ];
}

function Progress({ st, me, at, onRefresh }: { st: State; me: Me; at: number | null; onRefresh: () => void }) {
  const steps = stepsDone(st, me);
  const done = steps.filter(([, d]) => d === true).length;
  const counted = steps.filter(([, d]) => d !== null).length;
  return (
    <section className="panel mb-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="font-display text-[1.6rem] leading-tight font-medium">
            {done} of {counted} steps done
          </p>
          <p className="text-sm text-quiet">{steps.some(([, d]) => d === null) ? 'Steps 1 and 2 need the identity service (CONSOLE_IDSVC).' : 'Work down the list; each step says why it matters.'}</p>
        </div>
        <Updated at={at} onRefresh={onRefresh} />
      </div>
      <div className="mt-4 h-2 overflow-hidden rounded-full bg-ink-3" aria-hidden>
        <div className="h-full rounded-full bg-lime" style={{ width: `${counted ? (100 * done) / counted : 0}%`, transition: 'width 600ms cubic-bezier(.2,.8,.2,1)' }} />
      </div>
      <ol className="mt-4 flex flex-wrap gap-2">
        {steps.map(([label, d], i) => (
          <li key={label}>
            <button onClick={() => document.getElementById(`step-${i + 1}`)?.scrollIntoView({ behavior: 'smooth' })} className={`flex items-center gap-2 rounded-full py-1.5 pr-3.5 pl-1.5 text-sm transition hover:brightness-95 ${d === true ? 'bg-lime-soft text-tether' : d === null ? 'bg-ink-3 text-dim' : 'bg-ink-3 text-paper'}`}>
              <span className={`grid h-6 w-6 place-items-center rounded-full text-xs font-semibold ${d === true ? 'bg-lime text-coal' : d === null ? 'bg-line text-quiet' : 'bg-coal text-snow'}`}>{i + 1}</span>
              {label}
            </button>
          </li>
        ))}
      </ol>
    </section>
  );
}

// ------------------------------------------------------------------ 1. identity provider

const PRESETS = {
  entra: { label: 'Microsoft Entra ID' },
  okta: { label: 'Okta' },
  oidc: { label: 'Another OpenID Connect provider' },
} as const;

function issuerFrom(kind: keyof typeof PRESETS, f: Record<string, string>) {
  const keys = (url: string) => ({ url, refresh_secs: 300, unknown_kid_refetch_secs: 30, max_stale_secs: 86400 });
  if (kind === 'entra')
    return {
      issuer: { name: f.name || 'entra', issuer: `https://login.microsoftonline.com/${f.tenant}/v2.0`, audience: f.audience, algs: ['RS256'], keys: keys(`https://login.microsoftonline.com/${f.tenant}/discovery/v2.0/keys`), subject_claim: 'oid', required_scope: f.scope || 'agent.delegate', required_claims: { tid: f.tenant } },
      groups_claim: f.groups ? 'groups' : '',
    };
  if (kind === 'okta') {
    const iss = `https://${f.domain}/oauth2/${f.server || 'default'}`;
    return { issuer: { name: f.name || 'okta', issuer: iss, audience: f.audience, algs: ['RS256'], keys: keys(`${iss}/v1/keys`), subject_claim: 'uid', required_scope: f.scope || 'agent.delegate' }, groups_claim: f.groups ? 'groups' : '' };
  }
  return { issuer: { name: f.name || 'oidc', issuer: f.issuer, audience: f.audience, algs: ['RS256'], keys: { ...keys(f.keys), ...(f.ca ? { ca_file: f.ca } : {}) }, subject_claim: f.subject || 'sub', required_scope: f.scope || 'agent.delegate' }, groups_claim: f.groupsClaim || '' };
}

function Provider({ st, admin, onDone }: { st: State; admin: boolean; onDone: () => void }) {
  const [kind, setKind] = useState<keyof typeof PRESETS>('entra');
  const [f, setF] = useState<Record<string, string>>({ audience: '', scope: 'agent.delegate', groups: '1' });
  const [token, setToken] = useState('');
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState<unknown>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const set = (k: string) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  if (!st.idsvc)
    return (
      <Step n={1} title="Connect your identity provider" done={null} why="People prove who they are with your identity provider; the identity service checks their tokens before it issues an agent a pass.">
        <Empty title="No identity service connected">Connect it with CONSOLE_IDSVC (see the console README). The Compose trial mints passes directly and has no identity service.</Empty>
      </Step>
    );
  const managed = st.idsvc.issuers;
  const body = issuerFrom(kind, f);
  const test = async () => {
    setErr(null);
    setRes(null);
    try {
      setRes(await api('POST', '/api/ids/v1/issuers/check', { ...body, token: token.trim() || undefined }));
    } catch (e) {
      setErr(e);
    }
  };
  const save = async () => {
    setErr(null);
    try {
      await api('PUT', `/api/ids/v1/issuers/${encodeURIComponent(body.issuer.name)}`, body);
      setSaved(`${body.issuer.name} is connected. People's tokens from it are accepted from now on.`);
      onDone();
    } catch (e) {
      setErr(e);
    }
  };
  const t = res?.result?.token;
  return (
    <Step n={1} title="Connect your identity provider" done={managed.length > 0} why="People prove who they are with your identity provider; the identity service checks their tokens (signature, audience, scope, tenant) before it issues an agent a pass. Test with a real token before saving: nothing is trusted until you save.">
      {managed.length > 0 && (
        <ul className="mb-5 space-y-1.5 text-sm">
          {managed.map((i: any) => (
            <li key={i.config.name}>
              <span className="font-medium">{i.config.name}</span> <span className="mono text-quiet break-all">{i.config.issuer}</span>
              <span className="text-quiet">
                {' '}
                ({i.source === 'config' ? 'from the config file' : 'added here'}, {i.keys?.keys ?? 0} signing keys{i.groups_claim ? `, groups from "${i.groups_claim}"` : ''})
              </span>
              {admin && i.source !== 'config' && (
                <span className="ml-2">
                  <ConfirmButton confirm={`Remove ${i.config.name}? Its people can no longer get passes.`} onConfirm={() => api('DELETE', `/api/ids/v1/issuers/${encodeURIComponent(i.config.name)}`).then(onDone, setErr)}>
                    Remove
                  </ConfirmButton>
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
      {admin && (
        <div className="max-w-3xl space-y-4">
          <div role="radiogroup" aria-label="Provider" className="flex flex-wrap gap-2">
            {(Object.keys(PRESETS) as Array<keyof typeof PRESETS>).map((k) => (
              <button key={k} role="radio" aria-checked={kind === k} onClick={() => setKind(k)} className={`rounded-full px-4 py-1.5 text-sm transition ${kind === k ? 'bg-coal text-snow' : 'text-quiet ring-1 ring-line hover:text-paper'}`}>
                {PRESETS[k].label}
              </button>
            ))}
          </div>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="Name in AINEB" hint="People appear as name:their id">
              <input className={inputCls} value={f.name || ''} onChange={set('name')} placeholder={kind} />
            </Field>
            {kind === 'entra' && (
              <Field label="Directory (tenant) ID">
                <input className={`${inputCls} mono`} value={f.tenant || ''} onChange={set('tenant')} placeholder="11111111-2222-3333-4444-555555555555" />
              </Field>
            )}
            {kind === 'okta' && (
              <>
                <Field label="Okta domain">
                  <input className={inputCls} value={f.domain || ''} onChange={set('domain')} placeholder="acme.okta.com" />
                </Field>
                <Field label="Authorization server">
                  <input className={inputCls} value={f.server || ''} onChange={set('server')} placeholder="default" />
                </Field>
              </>
            )}
            {kind === 'oidc' && (
              <>
                <Field label="Issuer">
                  <input className={`${inputCls} mono`} value={f.issuer || ''} onChange={set('issuer')} />
                </Field>
                <Field label="Signing keys (JWKS) URL">
                  <input className={`${inputCls} mono`} value={f.keys || ''} onChange={set('keys')} />
                </Field>
                <Field label="Claim with the person's id">
                  <input className={inputCls} value={f.subject || ''} onChange={set('subject')} placeholder="sub" />
                </Field>
                <Field label="Claim with their groups (optional)">
                  <input className={inputCls} value={f.groupsClaim || ''} onChange={set('groupsClaim')} placeholder="groups" />
                </Field>
                <Field label="CA certificate file (optional)" hint="On the identity service, for a provider on a private PKI">
                  <input className={`${inputCls} mono`} value={f.ca || ''} onChange={set('ca')} placeholder="/etc/aineb/idp-ca.pem" />
                </Field>
              </>
            )}
            <Field label="Audience" hint={kind === 'entra' ? 'Entra ID v2 tokens carry the application (client) ID of the AINEB API registration' : 'The audience your provider puts in tokens for AINEB'}>
              <input className={`${inputCls} mono`} value={f.audience} onChange={set('audience')} />
            </Field>
            <Field label="Delegated scope a person grants">
              <input className={`${inputCls} mono`} value={f.scope} onChange={set('scope')} />
            </Field>
          </div>
          {kind !== 'oidc' && (
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={!!f.groups} onChange={(e) => setF({ ...f, groups: e.target.checked ? '1' : '' })} /> Use group membership from the token's groups claim
            </label>
          )}
          <Field label="A real token, to test with (optional, recommended)" hint={kind === 'entra' ? 'az account get-access-token --scope <audience>/agent.delegate --query accessToken -o tsv' : "A person's access token for the AINEB API"}>
            <textarea className={`${inputCls} mono h-20 text-xs`} value={token} onChange={(e) => setToken(e.target.value)} />
          </Field>
          <div className="flex flex-wrap gap-3">
            <Button onClick={test}>Test</Button>
            <Button kind="go" onClick={save} disabled={!res?.ok}>
              Save the provider
            </Button>
          </div>
          {res && !res.ok && (
            <Result ok={false}>
              <p className="font-medium">Not working yet: {res.detail}</p>
            </Result>
          )}
          {res?.ok && (
            <Result ok>
              <p>
                Signing keys loaded: <span className="mono">{res.result.keys.keys}</span>.
              </p>
              {t ? (
                <>
                  <p className="mt-2">
                    The token is valid. It belongs to <span className="font-medium">{t.username || t.name || t.subject}</span> (<span className="mono">{t.person}</span>)
                    {t.scope && <>, scope <span className="mono">{t.scope}</span></>}.
                  </p>
                  {t.groups_overage ? (
                    <p className="mt-2 text-signal">
                      This person is in too many groups for Entra ID to put them in the token (groups overage). Group grants will never match for people like this. Give them their own grant, or in the app registration send only "groups assigned to the application" (direct members only), or use app roles.
                    </p>
                  ) : (
                    <p className="mt-2">
                      Groups in the token: {t.groups_count}
                      {t.groups_count > 0 && (
                        <>
                          {' '}
                          (<span className="mono break-all">{t.groups.slice(0, 8).join(', ')}</span>
                          {t.groups_count > 8 ? ', …' : ''})
                        </>
                      )}
                      .
                    </p>
                  )}
                </>
              ) : (
                <p className="mt-2 text-quiet">Paste a real token to check the audience, scope and groups too.</p>
              )}
            </Result>
          )}
          {saved && <p className="text-sm text-tether">{saved}</p>}
          <Problem error={err} />
        </div>
      )}
    </Step>
  );
}

// ------------------------------------------------------------------ 2. groups to agents

function Groups({ st, admin }: { st: State; admin: boolean }) {
  const withGroups = (st.idsvc?.issuers || []).filter((i: any) => i.groups_claim);
  const [f, setF] = useState({ issuer: withGroups[0]?.config.name || '', group: '', agent: '', tenant: '', policy_class: '0', note: '' });
  const [pv, setPv] = useState<any>(null);
  const [err, setErr] = useState<unknown>(null);
  const [done, setDone] = useState<string | null>(null);
  if (!st.idsvc)
    return (
      <Step n={2} title="Decide which groups may use which agents" done={null} why="A grant lets everyone in a group hand work to the agents under a path.">
        <p className="text-quiet">This step needs the identity service too (step 1).</p>
      </Step>
    );
  const grant = { issuer: f.issuer || withGroups[0]?.config.name, group: f.group, agent: f.agent, tenant: f.tenant, policy_class: Number(f.policy_class), note: f.note };
  const set = (k: string) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const words = (x: string) => (x === 'none' ? 'no access' : x === 'ambiguous' ? 'refused (ambiguous)' : x === 'new' ? 'this grant' : `grant ${x}`);
  return (
    <Step n={2} title="Decide which groups may use which agents" done={st.idsvc.grants > 0} why="A grant lets everyone in a group hand work to the agents under a path. Preview shows, for the people seen so far, who would gain access and whose access would become ambiguous (and so be refused) before anything changes.">
      {withGroups.length === 0 ? (
        <p className="text-quiet">Connect a provider with its groups claim first (step 1).</p>
      ) : !admin ? (
        <p className="text-quiet">{st.idsvc.grants} grant(s). See Grants.</p>
      ) : (
        <div className="max-w-3xl space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="Provider">
              <select className={inputCls} value={grant.issuer} onChange={set('issuer')}>
                {withGroups.map((i: any) => (
                  <option key={i.config.name}>{i.config.name}</option>
                ))}
              </select>
            </Field>
            <Field label="Group id" hint="Entra ID: the group's object id">
              <input className={`${inputCls} mono`} value={f.group} onChange={set('group')} />
            </Field>
            <Field label="Agents" hint="An exact SPIFFE ID, or end with /* for every agent under the path">
              <input className={`${inputCls} mono`} value={f.agent} onChange={set('agent')} placeholder="spiffe://acme/agent/finance/*" />
            </Field>
            <Field label="Tenant">
              <input className={inputCls} value={f.tenant} onChange={set('tenant')} />
            </Field>
            <Field label="Policy class">
              <input className={inputCls} type="number" min={0} value={f.policy_class} onChange={set('policy_class')} />
            </Field>
            <Field label="Note">
              <input className={inputCls} value={f.note} onChange={set('note')} placeholder="Finance team, finance agents" />
            </Field>
          </div>
          <div className="flex flex-wrap gap-3">
            <Button
              disabled={!f.group.trim() || !f.agent.trim()}
              onClick={() => {
                setErr(null);
                setDone(null);
                api('POST', '/api/ids/v1/grants/preview', { grant }).then(setPv, setErr);
              }}
            >
              Preview
            </Button>
            <Button
              kind="go"
              disabled={!pv?.valid}
              onClick={() =>
                api<any>('POST', '/api/ids/v1/grants', grant).then((r) => {
                  setDone(`Added ${r.grant.id}.`);
                  setPv(null);
                }, setErr)
              }
            >
              Add the grant
            </Button>
            <a href="#/grants" className={buttonCls('quiet')}>
              See every grant
            </a>
          </div>
          {(!f.group.trim() || !f.agent.trim()) && <p className="text-sm text-quiet">Fill in the group and the agents to preview.</p>}
          {pv && (
            <Result ok={!pv.changes.some((c: any) => c.after === 'ambiguous')}>
              {pv.changes.length === 0 ? (
                <p>Nobody seen so far ({pv.people_seen} people) would get different access. People who sign in later will.</p>
              ) : (
                <>
                  <p className="mb-2">For the {pv.people_seen} people seen so far:</p>
                  <ul className="space-y-1">
                    {pv.changes.map((c: any, i: number) => (
                      <li key={i} className={c.after === 'ambiguous' ? 'text-deny' : ''}>
                        <span className="mono">{c.person}</span> with <span className="mono">{c.agent.split('/').pop()}</span>: {words(c.before)} → {words(c.after)}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </Result>
          )}
          {done && <p className="text-sm text-tether">{done}</p>}
          <Problem error={err} />
        </div>
      )}
    </Step>
  );
}

// ------------------------------------------------------------------ 3. keys and approvers

function Keys({ st, admin, onDone }: { st: State; admin: boolean; onDone: () => void }) {
  const [name, setName] = useState('');
  const [ch, setCh] = useState<string | null>(null);
  const [resp, setResp] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const keys = st.gateways[0]?.checks?.keys;
  const approvers: any[] = st.gateways[0]?.config?.approvers || [];
  const allTrust = st.trust.length > 0 && st.trust.every((t) => t.trusts);
  const short = (k?: string) => (k ? `${k.slice(0, 16)}…${k.slice(-8)}` : '—');
  return (
    <Step n={3} title="Keys and approvers" done={approvers.length > 0 && (st.trust.length === 0 || allTrust)} why="Record these fingerprints somewhere safe and off this system: they are how you recognise the real keys later. Approvers prove they hold their own key by signing a fresh challenge; the key never leaves their device.">
      <dl className="grid max-w-3xl grid-cols-[13rem_1fr] gap-x-4 gap-y-2 text-sm">
        {st.idsvc?.signing_key && (
          <>
            <dt className="text-quiet">Identity service signs passes with</dt>
            <dd className="mono flex items-start gap-1 break-all">
              {st.idsvc.signing_key.pubkey} <CopyButton small text={st.idsvc.signing_key.pubkey} label="Copy" />
            </dd>
          </>
        )}
        {keys?.service_keys?.map((k: any) => (
          <div key={k.kid} className="contents">
            <dt className="text-quiet">Gateways trust (key {k.kid})</dt>
            <dd className="mono flex items-start gap-1 break-all">
              {k.pubkey} <CopyButton small text={k.pubkey} label="Copy" />
            </dd>
          </div>
        ))}
        <dt className="text-quiet">Revocation authority</dt>
        <dd className="mono flex items-start gap-1 break-all">
          {keys?.revocation_authority || 'none configured'} {keys?.revocation_authority && <CopyButton small text={keys.revocation_authority} label="Copy" />}
        </dd>
        <dt className="text-quiet">Audit log signing</dt>
        <dd className="mono flex items-start gap-1 break-all">
          {keys?.audit} {keys?.audit && <CopyButton small text={keys.audit} label="Copy" />}
        </dd>
      </dl>
      {st.trust.length > 0 && (
        <ul className="mt-4 space-y-1 text-sm">
          {st.trust.map((t) => (
            <li key={t.name} className={t.trusts ? 'text-tether' : 'text-deny'}>
              {t.trusts ? `${t.name} trusts the identity service's key.` : `${t.name} does not trust the identity service's key: every pass it issues is refused there. Add it to that gateway's service_keys.`}
            </li>
          ))}
        </ul>
      )}
      <h3 className="mt-7 mb-2 font-display text-lg font-medium">Approvers</h3>
      {approvers.length === 0 ? (
        <p className="text-sm text-signal">Nobody can approve held payments yet.</p>
      ) : (
        <ul className="mb-4 space-y-1 text-sm">
          {approvers.map((a) => (
            <li key={a.name} className="flex flex-wrap items-center gap-3">
              <span className="font-medium">{a.name}</span> <span className="mono text-quiet">{short(a.pubkey)}</span>
              {admin && (
                <ConfirmButton confirm={`Remove ${a.name}? They can no longer approve.`} onConfirm={() => api('POST', '/api/wizard/approvers/remove', { name: a.name }).then(onDone, setErr)}>
                  Remove
                </ConfirmButton>
              )}
            </li>
          ))}
        </ul>
      )}
      {admin && (
        <div className="max-w-3xl space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <Field label="New approver's name" hint="Lower-case letters, digits and dashes">
              <input className={inputCls} value={name} onChange={(e) => setName(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, ''))} placeholder="priya-phone" />
            </Field>
            <Button disabled={!name || approvers.some((a) => a.name === name)} onClick={() => api<any>('POST', '/api/wizard/enroll/challenge', {}).then((r) => setCh(r.challenge), setErr)}>
              Start enrolling
            </Button>
          </div>
          {ch && (
            <>
              <p className="text-sm text-quiet">On the approver's own device (their key never leaves it):</p>
              <div className="flex items-start gap-2">
                <pre className="mono min-w-0 flex-1 overflow-x-auto rounded-2xl bg-ink-3 p-4 text-xs whitespace-pre-wrap break-all">{`aineb-tool keygen approver.key      # once; keep this file only on that device\naineb-tool enroll --sk approver.key --challenge ${ch}`}</pre>
                <CopyButton text={`aineb-tool enroll --sk approver.key --challenge ${ch}`} />
              </div>
              <Field label="Paste the line it printed" hint="Two values: the public key and the signature over this challenge. Valid for 10 minutes, once.">
                <input className={`${inputCls} mono text-xs`} value={resp} onChange={(e) => setResp(e.target.value)} />
              </Field>
              <Button
                kind="go"
                disabled={!resp}
                onClick={() =>
                  api<any>('POST', '/api/wizard/enroll', { name, response: resp }).then((r) => {
                    setMsg(`${r.name} can approve now, on ${r.results.filter((x: any) => x.status === 200).length} of ${r.results.length} gateway(s).`);
                    setCh(null);
                    setResp('');
                    onDone();
                  }, setErr)
                }
              >
                Enroll
              </Button>
            </>
          )}
          {msg && <p className="text-sm text-tether">{msg}</p>}
          <Problem error={err} />
        </div>
      )}
    </Step>
  );
}

// ------------------------------------------------------------------ 4. checks

const LEVEL: Record<string, string> = { ok: 'text-tether', warn: 'text-signal', fail: 'text-deny' };
const LEVEL_WORD: Record<string, string> = { ok: 'Working', warn: 'Worth a look', fail: 'Broken' };

function Checks({ st, onDone }: { st: State; onDone: () => void }) {
  const fails = st.gateways.reduce((n, g) => n + (g.checks?.summary?.fail ?? 1), 0);
  return (
    <Step n={4} title="Check every dependency" done={fails === 0} why="Each gateway tries its dependencies for real: it writes to the replay store (Redis), sends the WAF an ordinary request and a SQL injection probe, confirms the revocation heartbeat, and writes to the audit directory.">
      <div className="mb-4">
        <Button onClick={onDone}>Run the checks again</Button>
      </div>
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {st.gateways.map((g) => (
          <div key={g.name}>
            <h3 className="mono mb-2 text-sm">{g.name}</h3>
            {!g.checks ? (
              <p className="text-deny">Not answering: {g.error?.detail || g.error?.error}</p>
            ) : (
              <ul className="panel divide-y divide-line/60 overflow-hidden text-sm">
                {g.checks.checks.map((c: any) => (
                  <li key={c.id} className="px-4 py-2.5">
                    <span className={`font-medium ${LEVEL[c.level]}`}>{LEVEL_WORD[c.level]}</span> <span className="text-quiet">{c.id.replace('_', ' ')}</span>
                    <span className="block">{c.detail}</span>
                    {c.fix && c.level !== 'ok' && <span className="block text-quiet">To fix: {c.fix}</span>}
                  </li>
                ))}
              </ul>
            )}
          </div>
        ))}
      </div>
    </Step>
  );
}

// ------------------------------------------------------------------ 5. routes

const TEMPLATE_DETAIL: Record<string, string> = {
  read: 'GET, reads data',
  sensitive: 'GET, marks the session as having read sensitive data',
  web: 'GET, marks the session as having read outside content (payments then need approval)',
  write: 'POST, PUT, PATCH; WAF enforced',
  irreversible: 'POST, DELETE; held for approval after outside content; WAF enforced',
  payments: 'POST; held for approval after outside content; WAF enforced',
};

function Routes({ st, admin, onDone }: { st: State; admin: boolean; onDone: () => void }) {
  const [t, setT] = useState('read');
  const [prefix, setPrefix] = useState('');
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState<unknown>(null);
  const routes: any[] = st.gateways[0]?.config?.routes || [];
  const okPrefix = /^\/[^\s?#]*$/.test(prefix);
  const effectWords: Record<string, string> = { read: 'reads', write_reversible: 'changes', write_irreversible: 'cannot be undone', money: 'moves money' };
  return (
    <Step n={5} title="Add the destinations agents may reach" done={routes.length > 0} why="Everything not on this list is refused. Each template sets what the destination does, which decides when a person must approve.">
      {routes.length === 0 && <p className="mb-4 text-sm text-signal">No destinations yet: every agent request is refused.</p>}
      <ul className="mb-5 panel divide-y divide-line/60 overflow-hidden text-sm">
        {routes.map((r) => (
          <li key={r.prefix} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2">
            <span>
              <span className="mono">{r.prefix}</span> <span className="text-quiet">{(r.methods || []).join(', ') || 'any method'}, {effectWords[r.effect] || r.effect}{r.response_untrusted ? ', outside content' : ''}{r.response_sensitive ? ', sensitive' : ''}{r.waf ? `, WAF ${r.waf}` : ''}</span>
            </span>
            {admin && (
              <ConfirmButton confirm={`Remove ${r.prefix}? Agents are refused there at once.`} onConfirm={() => api('POST', '/api/wizard/routes/remove', { prefix: r.prefix }).then(onDone, setErr)}>
                Remove
              </ConfirmButton>
            )}
          </li>
        ))}
      </ul>
      {admin && (
        <div className="max-w-3xl space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-[1fr_16rem]">
            <Field label="What agents do there">
              <select className={inputCls} value={t} onChange={(e) => setT(e.target.value)}>
                {Object.entries(st.templates).map(([k, l]) => (
                  <option key={k} value={k}>
                    {l}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Path">
              <input className={`${inputCls} mono`} value={prefix} onChange={(e) => setPrefix(e.target.value)} placeholder="/invoices" />
            </Field>
          </div>
          <p className="text-sm text-quiet">{TEMPLATE_DETAIL[t]}</p>
          {prefix && !okPrefix && <p className="text-sm text-signal">A path starts with / and has no spaces, for example /invoices.</p>}
          {okPrefix && routes.some((r) => r.prefix === prefix) && <p className="text-sm text-signal">{prefix} is already on the list.</p>}
          <Button
            kind="go"
            disabled={!okPrefix || routes.some((r) => r.prefix === prefix)}
            onClick={() => {
              setErr(null);
              api('POST', '/api/wizard/routes', { template: t, prefix }).then((r) => {
                setRes(r);
                setPrefix('');
                onDone();
              }, setErr);
            }}
          >
            Add to every gateway
          </Button>
          {res && <p className="text-sm text-tether">Added on {res.results.filter((x: any) => x.status === 200).length} of {res.results.length} gateway(s).</p>}
          <Problem error={err} />
        </div>
      )}
    </Step>
  );
}

// ------------------------------------------------------------------ 6. watch-only

function Watch({ st, admin, onDone }: { st: State; admin: boolean; onDone: () => void }) {
  const [err, setErr] = useState<unknown>(null);
  const on = st.gateways.filter((g) => g.config?.watch_only).map((g) => g.name);
  const all = on.length === st.gateways.length;
  return (
    <Step n={6} title="Roll out in watch-only first" done={null} why="In watch-only, destinations not on the list, WAF and DLP blocks, and held payments are recorded as 'would be refused' or 'would be held' and let through, so nothing breaks while you learn what agents really do. Identity is still enforced: passes, keys, replay, cancellation, blocks and rate limits. Watch Live with the 'Would be refused' filter, adjust, then switch it off.">
      <p className="mb-4 text-sm">
        {on.length === 0 ? <span className="text-tether">Enforcing on every gateway.</span> : <span className="text-signal">Watch-only on {all ? 'every gateway' : on.join(', ')}.</span>}
      </p>
      <div className="mb-4">
        <a href="#/live?filter=watch" className={buttonCls('plain')}>
          See what would be refused
        </a>
      </div>
      {admin && (
        <div className="flex gap-3">
          {!all && <Button onClick={() => api('POST', '/api/wizard/watch', { on: true }).then(onDone, setErr)}>Turn watch-only on</Button>}
          {on.length > 0 && (
            <Button kind="go" onClick={() => api('POST', '/api/wizard/watch', { on: false }).then(onDone, setErr)}>
              Start enforcing
            </Button>
          )}
        </div>
      )}
      <Problem error={err} />
    </Step>
  );
}

// ------------------------------------------------------------------ 7. console sign-in

function SignIn({ me, st }: { me: Me; st: State }) {
  const entra = (st.idsvc?.issuers || []).map((i: any) => i.config.issuer as string).find((x) => x.startsWith('https://login.microsoftonline.com/'));
  const tenant = entra?.split('/')[3] || '<tenant id>';
  const env = JSON.stringify(
    { issuer: `https://login.microsoftonline.com/${tenant}/v2.0`, client_id: '<console app client id>', client_secret_file: '/secrets/console_oidc_secret.txt', redirect_uri: `${window.location.origin}/api/sso/callback`, tenant, admin_roles: ['AINEB.Admin'], viewer_roles: ['AINEB.Viewer'] },
    null,
    2,
  );
  return (
    <Step n={7} title="Sign in to this console with your organisation accounts" done={me.sso} why="Last, once the provider works: people sign in to the console with Entra ID, and their app role decides administrator or read-only. The console password then becomes emergency access only, and every use of it is logged.">
      {me.sso ? (
        <p className="text-tether">Single sign-on is on.{me.via === 'password' ? ' You signed in with the emergency password.' : ''}</p>
      ) : (
        <div className="max-w-3xl space-y-3 text-sm">
          <ol className="list-decimal space-y-1.5 pl-5">
            <li>In Entra ID, register a new web application for the console (separate from the AINEB API registration, so a console sign-in can never be used as an agent's delegation).</li>
            <li>
              Redirect URI: <span className="mono">{window.location.origin}/api/sso/callback</span>. Create a client secret and save it in a file next to the console.
            </li>
            <li>
              Add two app roles, <span className="mono">AINEB.Admin</span> and <span className="mono">AINEB.Viewer</span> (allowed member types: users and groups), and assign your admin and read-only groups to them. App roles avoid the groups-overage problem.
            </li>
            <li>
              Set <span className="mono">CONSOLE_OIDC</span> for the console and restart it:
            </li>
          </ol>
          <div className="flex items-start gap-2">
            <pre className="mono min-w-0 flex-1 overflow-x-auto rounded-2xl bg-ink-3 p-4 text-xs">{env}</pre>
            <CopyButton text={env} />
          </div>
          <p className="text-quiet">
            Okta or another provider: use its issuer (for Okta, <span className="mono">https://your-domain.okta.com/oauth2/default</span>), drop <span className="mono">tenant</span>, and put the groups or roles that mean administrator and read-only in <span className="mono">admin_groups</span> / <span className="mono">viewer_groups</span> (with <span className="mono">groups_claim</span>) or <span className="mono">admin_roles</span> / <span className="mono">viewer_roles</span>.
          </p>
          <p className="text-quiet">
            With CONSOLE_OIDC set, the password becomes emergency-only (CONSOLE_PASSWORD_MODE=emergency). Keep it somewhere safe: it is how you get in when the provider is down or misconfigured.
          </p>
        </div>
      )}
    </Step>
  );
}
