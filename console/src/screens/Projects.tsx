// v2 projects (docs/design/v2-projects.md, section 10): the projects you belong to, requesting one, and one project's
// routes and changes, held requests, activity, people, keys and log. Everything goes through aineb-projects, which
// decides what each person may do; the buttons here only hide what your roles can't use.
import { FormEvent, ReactNode, useState } from 'react';
import { api, ApiError } from '../api.ts';
import { usePoll } from '../hooks.ts';
import type { Go, Params } from '../App.tsx';
import { ago, Avatar, reasonText, Button, Card, CardHead, ConfirmButton, CopyButton, download, Drawer, Empty, Field, inputCls, Mark, Problem, shortAgent, shortHuman, Status, Tag, Title, Updated, useNow } from '../ui.tsx';

// ------------------------------------------------------------------ types (as aineb-projects answers)

type Role = 'company_admin' | 'owner' | 'project_admin' | 'approver' | 'member';
export interface Project {
  id: string;
  name: string;
  purpose: string;
  agent_prefix: string;
  state: 'requested' | 'active' | 'rejected' | 'archived';
  owner: string;
  admins: string[];
  requested_by: string;
  requested_at: number;
  reason?: string | null;
  archive_requested_by?: string | null;
  members_see_bodies: boolean;
  release: number;
  bundle_seq: number;
  my_roles: Role[];
  changes_waiting: number;
}
interface Route {
  prefix: string;
  methods: string[];
  effect: 'read' | 'write_reversible' | 'write_irreversible' | 'money';
  upstream: string;
  rule: 'allow' | 'needs_approval' | 'deny';
  response_untrusted?: boolean;
  waf: 'off' | 'monitor' | 'enforce';
  rate_per_agent: number;
  tls?: boolean;
  /** SaaS-platform agents of the project may use the route on these tiers */
  platform_tiers?: Array<'dpop' | 'bearer'>;
}
type Part = { add: Route } | { remove: { prefix: string } } | { replace: { prefix: string; route: Route } } | { members_see_bodies: boolean };
interface Change {
  id: number;
  author: string;
  note: string;
  diff: Part[];
  risk: 'tightens' | 'loosens' | 'high';
  state: 'proposed' | 'watching' | 'enforced' | 'rejected' | 'stale';
  created_at: number;
  approvals: Array<[string, number]>;
  reason?: string | null;
  release?: number | null;
}
interface Member {
  principal: { person: string } | { group: string };
  roles: Role[];
  added_by: string;
  added_at: number;
}

const ROLE_LABEL: Record<Role, string> = { company_admin: 'Company admin', owner: 'Owner', project_admin: 'Project admin', approver: 'Approver', member: 'Member' };
const RISK: Record<Change['risk'], { tone: 'good' | 'warn' | 'bad'; label: string; who: string }> = {
  tightens: { tone: 'good', label: 'Tightens', who: 'Any project admin can apply it.' },
  loosens: { tone: 'warn', label: 'Loosens', who: 'Another project admin or a company admin approves it, then it runs watch-only.' },
  high: { tone: 'bad', label: 'High risk', who: 'A company admin (not the author) approves it, then it runs watch-only.' },
};
const EFFECT: Record<Route['effect'], string> = { read: 'Reads', write_reversible: 'Changes data', write_irreversible: "Can't be undone", money: 'Moves money' };
const RULE: Record<Route['rule'], string> = { allow: 'Allow', needs_approval: 'Needs a person', deny: 'Deny' };
const has = (p: Project | null | undefined, ...r: Role[]) => !!p && r.some((x) => p.my_roles.includes(x));
const who = (m: Member) => ('person' in m.principal ? m.principal.person : m.principal.group);
const key = (m: Member) => ('person' in m.principal ? `person:${m.principal.person}` : `group:${m.principal.group}`);
// Path segments go as they are: every id, key and name is already limited to URL-safe characters, and the console only
// passes paths made of those characters.
const path = (id: string, p = '') => `/api/projects/${id}${p}`;

function errText(e: unknown) {
  if (e instanceof ApiError) return e.body?.message || e.body?.detail || e.body?.error || e.message;
  return (e as Error)?.message || String(e);
}

/** One action button that shows the server's answer when it refuses. */
function useAct(after: () => void) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async (f: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await f();
      after();
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  };
  return { error, busy, run, setError };
}

function StateTag({ p }: { p: Project }) {
  const t = { requested: ['warn', 'Waiting for approval'], active: ['good', 'Active'], rejected: ['bad', 'Rejected'], archived: ['idle', 'Archived'] }[p.state] as ['good' | 'warn' | 'bad' | 'idle', string];
  return <Status tone={t[0]}>{t[1]}</Status>;
}

// ------------------------------------------------------------------ the screen

export default function Projects({ params, go, onSignedOut, email }: { params: Params; go: Go; onSignedOut: () => void; email: string | null }) {
  if (params.p) return <ProjectPage id={params.p} tab={(params.tab as TabId) || 'overview'} go={go} onSignedOut={onSignedOut} email={email} />;
  return <ProjectList go={go} onSignedOut={onSignedOut} email={email} />;
}

function ProjectList({ go, onSignedOut, email }: { go: Go; onSignedOut: () => void; email: string | null }) {
  const { data, error, reload, at } = usePoll(() => api<{ projects: Project[] }>('GET', '/api/projects'), [], 15000, onSignedOut);
  const [asking, setAsking] = useState(false);
  const all = data?.projects || [];
  const mine = all.filter((p) => p.state !== 'requested' && p.state !== 'rejected');
  const waiting = all.filter((p) => p.state === 'requested');
  const isCA = all.some((p) => p.my_roles.includes('company_admin'));
  return (
    <>
      <Title sub="A project is one team's slice of the gateway: its agents, the APIs they may call, the rules, who approves, and its own log. You see the projects you belong to." right={<><Updated at={at} onRefresh={reload} /><Button kind="go" onClick={() => setAsking(true)}>Request a project</Button></>}>
        Projects
      </Title>
      <Problem error={error} />
      {waiting.length > 0 && (
        <section className="mb-8">
          <h2 className="mb-3 font-display text-xl font-medium">{isCA ? 'Waiting for your decision' : 'Your requests'}</h2>
          <ul className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {waiting.map((p) => (
              <li key={p.id}>
                <Request p={p} canDecide={isCA} after={reload} />
              </li>
            ))}
          </ul>
        </section>
      )}
      {mine.length === 0 && !waiting.length && data && (
        <Empty title="No projects yet">You aren't part of any project. Request one for your team, or ask a project's owner to add you.</Empty>
      )}
      <ul className="stagger grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        {mine.map((p) => (
          <li key={p.id}>
            <Card onClick={() => go('projects', { p: p.id })} label={`Open project ${p.name}`} className="h-full">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="truncate font-display text-[1.35rem] font-medium">{p.name}</p>
                  <p className="mono truncate text-xs text-quiet">{p.agent_prefix}</p>
                </div>
                <StateTag p={p} />
              </div>
              <p className="mt-3 line-clamp-2 text-sm text-quiet">{p.purpose || 'No description'}</p>
              <div className="mt-4 flex flex-wrap gap-2">
                {p.my_roles.map((r) => (
                  <Tag key={r} soft={r !== 'owner' && r !== 'project_admin'}>
                    {ROLE_LABEL[r]}
                  </Tag>
                ))}
              </div>
              <div className="mt-5 flex items-center justify-between text-sm text-quiet">
                <span>Release {p.release}</span>
                {p.changes_waiting > 0 ? <span className="font-medium text-signal">{p.changes_waiting} change{p.changes_waiting === 1 ? '' : 's'} waiting</span> : <span>Up to date</span>}
              </div>
            </Card>
          </li>
        ))}
      </ul>
      <RequestDrawer open={asking} onClose={() => setAsking(false)} email={email} after={() => { setAsking(false); reload(); }} />
    </>
  );
}

function Request({ p, canDecide, after }: { p: Project; canDecide: boolean; after: () => void }) {
  const act = useAct(after);
  const [reason, setReason] = useState('');
  return (
    <Card className="h-full">
      <CardHead title={p.name} sub={<span className="mono text-xs">{p.agent_prefix}</span>} right={<StateTag p={p} />} />
      <p className="text-sm text-quiet">{p.purpose || 'No description'}</p>
      <dl className="mt-4 grid grid-cols-[7rem_1fr] gap-x-3 gap-y-1.5 text-sm">
        <dt className="text-quiet">Owner</dt>
        <dd className="truncate">{p.owner}</dd>
        <dt className="text-quiet">Admins</dt>
        <dd className="truncate">{p.admins.join(', ')}</dd>
        <dt className="text-quiet">Asked</dt>
        <dd>{ago(p.requested_at)} by {p.requested_by}</dd>
      </dl>
      {canDecide && (
        <div className="mt-5 space-y-3">
          <div className="flex flex-wrap gap-2">
            <Button kind="go" disabled={act.busy} onClick={() => act.run(() => api('POST', path(p.id, '/approve')))}>
              Approve
            </Button>
            <input className={`${inputCls} min-w-0 flex-1`} placeholder="Reason, to reject" value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason for rejecting" />
            <Button disabled={act.busy || !reason.trim()} onClick={() => act.run(() => api('POST', path(p.id, '/reject'), { reason }))}>
              Reject
            </Button>
          </div>
          <p className="text-xs text-dim">Approving creates the project on every gateway: empty and closed until its admins add routes.</p>
        </div>
      )}
      {act.error && <p className="mt-3 text-sm text-deny">{act.error}</p>}
    </Card>
  );
}

function RequestDrawer({ open, onClose, email, after }: { open: boolean; onClose: () => void; email: string | null; after: () => void }) {
  const [f, setF] = useState({ id: '', name: '', purpose: '', agent_prefix: 'spiffe://', owner: email || '', admins: email || '' });
  const act = useAct(after);
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    act.run(() => api('POST', '/api/projects', { ...f, admins: f.admins.split(',').map((s) => s.trim()).filter(Boolean) }));
  };
  return (
    <Drawer open={open} onClose={onClose} title="Request a project">
      <form onSubmit={submit} className="space-y-4">
        <p className="text-quiet">A company admin reviews every request. Once approved, the project exists on every gateway, empty and closed, and its admins add the APIs its agents may call.</p>
        <Field label="Project id" hint="3 to 40 lowercase letters, digits and '-', starting with a letter. Never reused.">
          <input className={inputCls} value={f.id} onChange={set('id')} required pattern="[a-z][a-z0-9-]{2,39}" placeholder="finance" />
        </Field>
        <Field label="Name">
          <input className={inputCls} value={f.name} onChange={set('name')} required maxLength={80} placeholder="Finance" />
        </Field>
        <Field label="What it is for">
          <textarea className={`${inputCls} min-h-20`} value={f.purpose} onChange={set('purpose')} maxLength={500} placeholder="Invoice and payment agents" />
        </Field>
        <Field label="Agent prefix" hint="Every agent of the project has an ID under this, e.g. spiffe://acme/agent/finance/. It can't overlap another project's.">
          <input className={`${inputCls} mono`} value={f.agent_prefix} onChange={set('agent_prefix')} required />
        </Field>
        <Field label="Owner" hint="Accountable for the project; manages its people.">
          <input className={inputCls} type="email" value={f.owner} onChange={set('owner')} required />
        </Field>
        <Field label="Project admins" hint="One or two e-mail addresses, separated by commas. They configure routes and rules and check each other's changes.">
          <input className={inputCls} value={f.admins} onChange={set('admins')} required />
        </Field>
        {act.error && <p className="text-sm text-deny">{act.error}</p>}
        <Button kind="go" type="submit" disabled={act.busy}>
          Send the request
        </Button>
      </form>
    </Drawer>
  );
}

// ------------------------------------------------------------------ one project

type TabId = 'overview' | 'routes' | 'changes' | 'held' | 'activity' | 'people' | 'access' | 'keys' | 'log';

function ProjectPage({ id, tab, go, onSignedOut, email }: { id: string; tab: TabId; go: Go; onSignedOut: () => void; email: string | null }) {
  const { data: p, error, reload, at } = usePoll(() => api<Project>('GET', path(id)), [id], 15000, onSignedOut);
  const changes = usePoll(() => api<{ changes: Change[] }>('GET', path(id, '/changes')), [id], 15000, onSignedOut);
  const open = (changes.data?.changes || []).filter((c) => c.state === 'proposed' || c.state === 'watching').length;
  const tabs: Array<{ id: TabId; label: string; count?: number; show: boolean }> = [
    { id: 'overview', label: 'Overview', show: true },
    { id: 'routes', label: 'Routes', show: true },
    { id: 'changes', label: 'Changes', count: open || undefined, show: true },
    { id: 'held', label: 'Held', show: true },
    { id: 'activity', label: 'Activity', show: true },
    { id: 'people', label: 'People', show: true },
    { id: 'access', label: 'Access', show: true },
    { id: 'keys', label: 'Keys', show: has(p, 'owner', 'project_admin', 'company_admin') },
    { id: 'log', label: 'Log', show: has(p, 'owner', 'project_admin', 'company_admin') },
  ];
  const setTab = (t: TabId) => go('projects', { p: id, tab: t });
  const refresh = () => {
    reload();
    changes.reload();
  };
  if (error && !p) {
    return (
      <>
        <Title right={<Button onClick={() => go('projects')}>All projects</Button>}>Project</Title>
        <Empty title="This project isn't available">It doesn't exist, or you aren't part of it.</Empty>
      </>
    );
  }
  return (
    <>
      <Title
        sub={p ? <span className="flex flex-wrap items-center gap-x-3 gap-y-1"><span className="mono text-sm break-all">{p.agent_prefix}</span><StateTag p={p} /></span> : 'Loading…'}
        right={<><Updated at={at} onRefresh={refresh} /><Button onClick={() => go('projects')}>All projects</Button></>}
      >
        {p?.name || id}
      </Title>
      <div role="tablist" className="-mx-1 mb-6 flex gap-6 overflow-x-auto border-b border-line px-1 [scrollbar-width:none]">
        {tabs.filter((t) => t.show).map((t) => (
          <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => setTab(t.id)} className={`-mb-px flex shrink-0 items-center gap-2 border-b-2 px-1 pb-3 text-[1.02rem] whitespace-nowrap transition-colors ${tab === t.id ? 'border-paper text-paper' : 'border-transparent text-quiet hover:text-paper'}`}>
            {t.label}
            {t.count !== undefined && <span className={`grid h-6 min-w-6 place-items-center rounded-full px-1.5 text-xs font-semibold ${tab === t.id ? 'bg-lime text-coal' : 'bg-ink-3 text-quiet'}`}>{t.count}</span>}
          </button>
        ))}
      </div>
      {p && (
        <div key={tab} className="page">
          {tab === 'overview' && <Overview p={p} after={refresh} setTab={setTab} />}
          {tab === 'routes' && <Routes p={p} onSignedOut={onSignedOut} after={refresh} setTab={setTab} />}
          {tab === 'changes' && <Changes p={p} data={changes.data?.changes || null} after={refresh} email={email} />}
          {tab === 'held' && <Held p={p} onSignedOut={onSignedOut} />}
          {tab === 'activity' && <Activity p={p} onSignedOut={onSignedOut} />}
          {tab === 'people' && <People p={p} onSignedOut={onSignedOut} after={refresh} email={email} />}
          {tab === 'access' && <Access p={p} onSignedOut={onSignedOut} />}
          {tab === 'keys' && <Keys p={p} onSignedOut={onSignedOut} />}
          {tab === 'log' && <Log p={p} onSignedOut={onSignedOut} />}
        </div>
      )}
    </>
  );
}

// ---- overview

function Overview({ p, after, setTab }: { p: Project; after: () => void; setTab: (t: TabId) => void }) {
  const gws = usePoll(() => api<{ gateways: Record<string, { seq: number; ok: boolean; error: string | null; at: number }>; bundle_seq: number }>('GET', path(p.id, '/gateways')), [p.id], 15000, () => {});
  const act = useAct(after);
  const entries = Object.entries(gws.data?.gateways || {});
  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
      <Card>
        <CardHead title="Your roles" sub="What you can do here" />
        <div className="flex flex-wrap gap-2">{p.my_roles.map((r) => <Tag key={r}>{ROLE_LABEL[r]}</Tag>)}</div>
        <ul className="mt-4 space-y-1.5 text-sm text-quiet">
          {has(p, 'project_admin') && <li>Propose and check route changes.</li>}
          {has(p, 'owner') && <li>Add and remove people, approvers and admins.</li>}
          {has(p, 'approver') && <li>Approve held requests with your own key.</li>}
          {has(p, 'company_admin') && <li>Approve high-risk changes and archive the project.</li>}
          <li>See the project's activity and held requests.</li>
        </ul>
      </Card>
      <Card tone="dark">
        <CardHead dark title="Live configuration" sub={`Release ${p.release}`} />
        <p className="font-display text-5xl font-medium">{p.changes_waiting}</p>
        <p className="mt-1 text-sm text-snow/60">change{p.changes_waiting === 1 ? '' : 's'} waiting</p>
        <div className="mt-5 flex flex-wrap gap-2">
          <Button kind="lime" onClick={() => setTab('changes')}>Changes</Button>
          <Button onClick={() => setTab('routes')}>Routes</Button>
        </div>
      </Card>
      <Card>
        <CardHead title="On the gateways" sub={`Signed bundle ${gws.data?.bundle_seq ?? '…'}`} />
        {entries.length === 0 && <p className="text-sm text-quiet">No gateways are configured for projects.</p>}
        <ul className="space-y-2.5">
          {entries.map(([name, s]) => (
            <li key={name} className="flex items-center justify-between gap-3">
              <span className="truncate">{name}</span>
              {s.ok && s.seq >= (gws.data?.bundle_seq || 0) ? <Status tone="good">Up to date</Status> : <Status tone="bad">{s.error ? s.error.slice(0, 40) : 'Not yet'}</Status>}
            </li>
          ))}
        </ul>
        {has(p, 'project_admin', 'company_admin') && entries.some(([, s]) => !s.ok) && (
          <div className="mt-4">
            <Button onClick={() => act.run(() => api('POST', path(p.id, '/push')))} disabled={act.busy}>Push again</Button>
          </div>
        )}
      </Card>
      <Card className="xl:col-span-3">
        <CardHead title="About" />
        <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
          <dt className="text-quiet">Purpose</dt>
          <dd>{p.purpose || '—'}</dd>
          <dt className="text-quiet">Owner</dt>
          <dd className="break-all">{p.owner}</dd>
          <dt className="text-quiet">Request bodies</dt>
          <dd>{p.members_see_bodies ? 'Members see them' : 'Hidden from members'}</dd>
          {p.archive_requested_by && (
            <>
              <dt className="text-quiet">Archive</dt>
              <dd>Asked by {p.archive_requested_by}; waiting for a company admin</dd>
            </>
          )}
        </dl>
        {p.state === 'active' && has(p, 'owner', 'company_admin') && (
          <div className="mt-5">
            <ConfirmButton kind="plain" confirm={has(p, 'company_admin') ? "Archive: every agent of this project is refused at once" : 'Ask a company admin to archive this project'} onConfirm={() => act.run(() => api('POST', path(p.id, '/archive')))}>
              {has(p, 'company_admin') ? 'Archive the project' : 'Ask to archive'}
            </ConfirmButton>
          </div>
        )}
        {act.error && <p className="mt-3 text-sm text-deny">{act.error}</p>}
      </Card>
    </div>
  );
}

// ---- routes

const blank: Route = { prefix: '/', methods: ['GET'], effect: 'read', upstream: '', rule: 'allow', response_untrusted: false, waf: 'monitor', rate_per_agent: 50, tls: true };

function Routes({ p, onSignedOut, after, setTab }: { p: Project; onSignedOut: () => void; after: () => void; setTab: (t: TabId) => void }) {
  const { data } = usePoll(() => api<{ release: number; routes: Route[] }>('GET', path(p.id, '/routes')), [p.id], 0, onSignedOut);
  const rel = usePoll(() => api<{ releases: Array<{ seq: number; change: number; by: string; at: number; routes: Route[] }> }>('GET', path(p.id, '/releases')), [p.id], 0, onSignedOut);
  const [edit, setEdit] = useState<{ route: Route; old?: string } | null>(null);
  const act = useAct(() => {
    after();
    setTab('changes');
  });
  const admin = has(p, 'project_admin') && p.state === 'active';
  const routes = data?.routes || [];
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-[70ch] text-quiet">The APIs this project's agents may call. Everything else is closed. Changes go through the Changes tab: the console works out how risky each one is.</p>
        {admin && <Button kind="go" onClick={() => setEdit({ route: { ...blank } })}>Add a route</Button>}
      </div>
      {act.error && <Problem error={new Error(act.error)} />}
      {routes.length === 0 ? (
        <Empty title="No routes yet">Every request from this project's agents is refused until a project admin adds a route and it is approved.</Empty>
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full min-w-[760px] text-left text-sm">
            <thead className="text-quiet">
              <tr className="border-b border-line">
                {['Path', 'Methods', 'What it does', 'Rule', 'Upstream', ''].map((h) => (
                  <th key={h} className="px-5 py-3 font-normal">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {routes.map((r) => (
                <tr key={r.prefix} className="border-b border-line last:border-0">
                  <td className="mono px-5 py-3">{r.prefix}</td>
                  <td className="px-5 py-3">{r.methods.join(', ')}</td>
                  <td className="px-5 py-3">{EFFECT[r.effect]}{r.response_untrusted ? ', outside content' : ''}{tiers(r)}</td>
                  <td className="px-5 py-3"><Status tone={r.rule === 'allow' ? 'good' : r.rule === 'deny' ? 'bad' : 'warn'}>{RULE[r.rule]}</Status></td>
                  <td className="mono px-5 py-3 break-all">{r.upstream}{r.tls === false ? ' (no TLS)' : ''}</td>
                  <td className="px-5 py-3 text-right whitespace-nowrap">
                    {admin && (
                      <>
                        <Button kind="quiet" onClick={() => setEdit({ route: { ...r }, old: r.prefix })}>Edit</Button>
                        <ConfirmButton confirm="Propose removing it?" onConfirm={() => act.run(() => api('POST', path(p.id, '/changes'), { diff: [{ remove: { prefix: r.prefix } }], note: `remove ${r.prefix}` }))}>Remove</ConfirmButton>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <section className="mt-8">
        <h2 className="mb-3 font-display text-xl font-medium">Releases</h2>
        <ul className="space-y-2">
          {(rel.data?.releases || []).slice().reverse().map((r) => (
            <li key={r.seq} className="panel flex flex-wrap items-center justify-between gap-3 px-5 py-3">
              <span>
                <span className="font-medium">Release {r.seq}</span>
                <span className="ml-3 text-sm text-quiet">{r.routes.length} route{r.routes.length === 1 ? '' : 's'}, {r.seq === 0 ? 'when the project was approved' : `change #${r.change} by ${r.by}`}, {ago(r.at)}</span>
              </span>
              {r.seq === p.release ? <Tag>Live</Tag> : has(p, 'project_admin', 'company_admin') && p.state === 'active' && (
                <Button onClick={() => act.run(() => api('POST', path(p.id, `/releases/${r.seq}/rollback`)))}>Propose going back</Button>
              )}
            </li>
          ))}
        </ul>
      </section>
      <RouteDrawer p={p} edit={edit} onClose={() => setEdit(null)} after={() => { setEdit(null); after(); setTab('changes'); }} />
    </>
  );
}

function RouteDrawer({ p, edit, onClose, after }: { p: Project; edit: { route: Route; old?: string } | null; onClose: () => void; after: () => void }) {
  const [r, setR] = useState<Route>(edit?.route || blank);
  const [note, setNote] = useState('');
  const [last, setLast] = useState<{ old?: string } | null>(null);
  if (edit && last !== edit) {
    setLast(edit);
    setR(edit.route);
    setNote('');
  }
  const act = useAct(after);
  const set = <K extends keyof Route>(k: K, v: Route[K]) => setR({ ...r, [k]: v });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const part = edit?.old ? { replace: { prefix: edit.old, route: r } } : { add: r };
    act.run(() => api('POST', path(p.id, '/changes'), { diff: [part], note: note || (edit?.old ? `change ${edit.old}` : `add ${r.prefix}`) }));
  };
  const toggle = (m: string) => set('methods', r.methods.includes(m) ? r.methods.filter((x) => x !== m) : [...r.methods, m]);
  return (
    <Drawer open={!!edit} onClose={onClose} title={edit?.old ? `Change ${edit.old}` : 'Add a route'}>
      <form onSubmit={submit} className="space-y-4">
        <Field label="Path" hint="Requests starting with this path match the route.">
          <input className={`${inputCls} mono`} value={r.prefix} onChange={(e) => set('prefix', e.target.value)} required />
        </Field>
        <fieldset>
          <legend className="mb-1.5 text-sm text-quiet">Methods</legend>
          <div className="flex flex-wrap gap-2">
            {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
              <button type="button" key={m} onClick={() => toggle(m)} aria-pressed={r.methods.includes(m)} className={`rounded-full px-3.5 py-1.5 text-sm ring-1 ${r.methods.includes(m) ? 'bg-lime text-coal ring-lime' : 'ring-line text-quiet'}`}>{m}</button>
            ))}
          </div>
        </fieldset>
        <Field label="What it does" hint="Money and actions that can't be undone are always high-risk changes, and wait for a person after the agent read outside content.">
          <select className={inputCls} value={r.effect} onChange={(e) => set('effect', e.target.value as Route['effect'])}>
            {Object.entries(EFFECT).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
        </Field>
        <Field label="Rule">
          <select className={inputCls} value={r.rule} onChange={(e) => set('rule', e.target.value as Route['rule'])}>
            {Object.entries(RULE).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
        </Field>
        <Field label="Upstream" hint="host:port of the real API. Internal addresses are refused unless the company allows their range (and are then high risk).">
          <input className={`${inputCls} mono`} value={r.upstream} onChange={(e) => set('upstream', e.target.value)} required placeholder="api.example.com:443" />
        </Field>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Attack filter">
            <select className={inputCls} value={r.waf} onChange={(e) => set('waf', e.target.value as Route['waf'])}>
              <option value="off">Off</option>
              <option value="monitor">Watch</option>
              <option value="enforce">Block</option>
            </select>
          </Field>
          <Field label="Requests a second, per agent">
            <input className={inputCls} type="number" min={1} max={10000} value={r.rate_per_agent} onChange={(e) => set('rate_per_agent', Number(e.target.value))} />
          </Field>
        </div>
        <label className="flex items-center gap-2.5 text-sm">
          <input type="checkbox" checked={!!r.response_untrusted} onChange={(e) => set('response_untrusted', e.target.checked)} />
          Its answers are outside content (web pages, e-mail): afterwards, risky actions need a person
        </label>
        <label className="flex items-center gap-2.5 text-sm">
          <input type="checkbox" checked={r.tls !== false} onChange={(e) => set('tls', e.target.checked)} />
          Connect with TLS
        </label>
        <fieldset>
          <legend className="mb-1.5 text-sm text-quiet">Agents inside SaaS platforms (Copilot Studio, Agentforce) may use it with</legend>
          <div className="flex flex-wrap gap-2">
            {(['dpop', 'bearer'] as const).map((t) => {
              const on = (r.platform_tiers || []).includes(t);
              return (
                <button type="button" key={t} aria-pressed={on} onClick={() => set('platform_tiers', on ? (r.platform_tiers || []).filter((x) => x !== t) : [...(r.platform_tiers || []), t])} className={`rounded-full px-3.5 py-1.5 text-sm ring-1 ${on ? 'bg-lime text-coal ring-lime' : 'ring-line text-quiet'}`}>
                  {t === 'dpop' ? 'Proof-of-possession tokens (DPoP)' : 'Plain bearer tokens (high risk)'}
                </button>
              );
            })}
          </div>
        </fieldset>
        <Field label="Note for the reviewer">
          <input className={inputCls} value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} />
        </Field>
        {act.error && <p className="text-sm text-deny">{act.error}</p>}
        <Button kind="go" type="submit" disabled={act.busy || r.methods.length === 0}>Propose the change</Button>
      </form>
    </Drawer>
  );
}

// ---- changes

const tiers = (r: Route) => (r.platform_tiers?.length ? `, platform agents: ${r.platform_tiers.join(' and ')}` : '');
function describe(part: Part): string {
  if ('add' in part) return `Add ${part.add.prefix} (${EFFECT[part.add.effect]}, ${RULE[part.add.rule]}, ${part.add.upstream}${tiers(part.add)})`;
  if ('remove' in part) return `Remove ${part.remove.prefix}`;
  if ('replace' in part) return `Change ${part.replace.prefix} to ${part.replace.route.prefix} (${EFFECT[part.replace.route.effect]}, ${RULE[part.replace.route.rule]}, ${part.replace.route.upstream}${tiers(part.replace.route)})`;
  return part.members_see_bodies ? 'Show request bodies to members' : 'Hide request bodies from members';
}

function Changes({ p, data, after, email }: { p: Project; data: Change[] | null; after: () => void; email: string | null }) {
  const [show, setShow] = useState<'open' | 'all'>('open');
  const list = (data || []).slice().reverse().filter((c) => show === 'all' || c.state === 'proposed' || c.state === 'watching');
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-[72ch] text-quiet">Every change to the project's routes. The risk is worked out from the change itself: tightening applies at once; loosening needs a second admin; high risk needs a company admin. Approved changes run watch-only before they are enforced.</p>
        <div className="flex gap-2">
          <Button kind={show === 'open' ? 'go' : 'plain'} onClick={() => setShow('open')}>Open</Button>
          <Button kind={show === 'all' ? 'go' : 'plain'} onClick={() => setShow('all')}>All</Button>
        </div>
      </div>
      {list.length === 0 && <Empty title={show === 'open' ? 'Nothing waiting' : 'No changes yet'}>Changes appear here when a project admin proposes them on the Routes tab.</Empty>}
      <ul className="space-y-4">
        {list.map((c) => (
          <li key={c.id}>
            <ChangeCard p={p} c={c} after={after} email={email} />
          </li>
        ))}
      </ul>
    </>
  );
}

function ChangeCard({ p, c, after, email }: { p: Project; c: Change; after: () => void; email: string | null }) {
  const act = useAct(after);
  const [reason, setReason] = useState('');
  const mine = !!email && c.author === email;
  const admin = has(p, 'project_admin', 'company_admin');
  const canApprove = c.state === 'proposed' && (c.risk === 'tightens' ? admin : c.risk === 'loosens' ? admin && !mine : has(p, 'company_admin') && !mine);
  const risk = RISK[c.risk];
  return (
    <Card>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="font-display text-lg font-medium">#{c.id} {c.note || 'Change'}</p>
          <p className="text-sm text-quiet">by {c.author}, {ago(c.created_at)}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Status tone={risk.tone}>{risk.label}</Status>
          <Tag soft={c.state === 'enforced'}>{{ proposed: 'Waiting for approval', watching: 'Watch-only', enforced: `Enforced (release ${c.release})`, rejected: 'Rejected', stale: 'Out of date' }[c.state]}</Tag>
        </div>
      </div>
      <ul className="mt-4 space-y-1.5">
        {c.diff.map((d, i) => (
          <li key={i} className="mono rounded-xl bg-ink-3/60 px-3 py-2 text-sm break-all">{describe(d)}</li>
        ))}
      </ul>
      <p className="mt-3 text-sm text-quiet">{c.state === 'proposed' ? risk.who : c.state === 'stale' ? 'Another release went live first: propose it again.' : c.reason ? `Reason: ${c.reason}` : c.approvals.length ? `Approved by ${c.approvals.map((a) => a[0]).join(', ')}` : ''}</p>
      {(c.state === 'proposed' || c.state === 'watching') && admin && (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          {c.state === 'proposed' && (
            <Button kind="go" disabled={!canApprove || act.busy} title={canApprove ? undefined : mine && c.risk !== 'tightens' ? "You wrote it: someone else approves it" : 'Needs a company admin'} onClick={() => act.run(() => api('POST', path(p.id, `/changes/${c.id}/approve`)))}>
              {c.risk === 'tightens' ? 'Apply' : 'Approve'}
            </Button>
          )}
          {c.state === 'watching' && (
            <Button kind="go" disabled={act.busy} onClick={() => act.run(() => api('POST', path(p.id, `/changes/${c.id}/enforce`)))}>Enforce</Button>
          )}
          <input className={`${inputCls} max-w-xs min-w-0 flex-1`} placeholder="Reason, to reject" value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason for rejecting" />
          <Button disabled={!reason.trim() || act.busy} onClick={() => act.run(() => api('POST', path(p.id, `/changes/${c.id}/reject`), { reason }))}>Reject</Button>
        </div>
      )}
      {act.error && <p className="mt-3 text-sm text-deny">{act.error}</p>}
    </Card>
  );
}

// ---- held requests

interface HeldReq {
  id: string;
  gateway: string;
  created: number;
  expires: number;
  status: string;
  agent: string;
  human: string;
  method: string;
  path: string;
  effect: string;
  body_preview: string;
  body_len: number;
  session: string;
  action_hash: string;
  taint_epoch: number;
  body_hidden?: boolean;
}

function Held({ p, onSignedOut }: { p: Project; onSignedOut: () => void }) {
  const { data, error, reload, at } = usePoll(() => api<{ approvals: HeldReq[]; bodies_hidden: boolean; unreachable: Record<string, string> }>('GET', path(p.id, '/approvals?status=pending')), [p.id], 5000, onSignedOut);
  const list = data?.approvals || [];
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-[72ch] text-quiet">Requests from this project's agents that wait for a person. Only an approver's own key approves one; {has(p, 'approver') ? 'you are an approver.' : 'anyone here except members can deny.'}{data?.bodies_hidden ? ' Request bodies are hidden from you.' : ''}</p>
        <Updated at={at} onRefresh={reload} />
      </div>
      <Problem error={error} />
      {Object.keys(data?.unreachable || {}).length > 0 && <p className="mb-3 text-sm text-signal">Not answering: {Object.keys(data!.unreachable).join(', ')}</p>}
      {list.length === 0 && data && <Empty title="Nothing waiting">Held payments and other risky actions appear here.</Empty>}
      <ul className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {list.map((h) => (
          <li key={`${h.gateway}/${h.id}`}>
            <HeldCard p={p} h={h} after={reload} />
          </li>
        ))}
      </ul>
    </>
  );
}

function HeldCard({ p, h, after }: { p: Project; h: HeldReq; after: () => void }) {
  const act = useAct(after);
  const [reason, setReason] = useState('');
  const [sig, setSig] = useState('');
  const now = useNow(5000);
  const sign = `aineb-tool approve --approver ${p.id}/<your key name> --sk <your key file> --session ${h.session} --action-hash ${h.action_hash} --epoch ${h.taint_epoch} --ttl 300`;
  return (
    <Card className="h-full">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="font-display text-lg font-medium">{shortAgent(h.agent)} wants to <span className="mono">{h.method} {h.path}</span></p>
          <p className="text-sm text-quiet">for {shortHuman(h.human)}, {ago(h.created, now)}, on {h.gateway}</p>
        </div>
        <Status tone="warn">{Math.max(0, Math.round((h.expires - now) / 60))} min left</Status>
      </div>
      <div className="mono mt-4 rounded-xl bg-ink-3/60 px-3 py-2.5 text-sm break-all">{h.body_hidden ? <span className="text-quiet">Body hidden ({h.body_len} bytes)</span> : h.body_preview || <span className="text-quiet">No body</span>}</div>
      {has(p, 'approver') && (
        <details className="mt-4">
          <summary className="cursor-pointer text-sm font-medium">Approve with your key</summary>
          <p className="mt-2 text-sm text-quiet">Sign exactly this request on your device, then paste the result.</p>
          <div className="mono mt-2 flex items-start gap-2 rounded-xl bg-ink-3/60 px-3 py-2 text-xs break-all">{sign}<CopyButton small text={sign} /></div>
          <textarea className={`${inputCls} mono mt-2 min-h-16 text-xs`} placeholder="The signed approval" value={sig} onChange={(e) => setSig(e.target.value)} />
          <Button kind="go" disabled={!sig.trim() || act.busy} onClick={() => act.run(() => api('POST', path(p.id, `/approvals/${h.gateway}/${h.id}/approve`), { approval: sig.trim() }))}>Approve</Button>
        </details>
      )}
      {has(p, 'owner', 'project_admin', 'approver', 'company_admin') && (
        <div className="mt-4 flex flex-wrap gap-2">
          <input className={`${inputCls} min-w-0 flex-1`} placeholder="Reason, to deny" value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason for denying" />
          <Button kind="stop" disabled={!reason.trim() || act.busy} onClick={() => act.run(() => api('POST', path(p.id, `/approvals/${h.gateway}/${h.id}/deny`), { reason }))}>Deny</Button>
        </div>
      )}
      {act.error && <p className="mt-3 text-sm text-deny">{act.error}</p>}
    </Card>
  );
}

// ---- activity

interface PEv {
  seq: number;
  ts: number;
  decision: string;
  reason: string;
  status: number;
  agent: string;
  human: string;
  method: string;
  path: string;
  route: string;
  gateway: string;
}

function Activity({ p, onSignedOut }: { p: Project; onSignedOut: () => void }) {
  const { data, error, reload, at } = usePoll(() => api<{ events: PEv[]; unreachable: Record<string, string> }>('GET', path(p.id, '/events?limit=200')), [p.id], 5000, onSignedOut);
  const now = useNow(5000);
  const list = data?.events || [];
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p className="text-quiet">Every decision on this project's agents, newest first, from every gateway.</p>
        <Updated at={at} onRefresh={reload} />
      </div>
      <Problem error={error} />
      {list.length === 0 && data && <Empty title="No activity yet">Requests from the project's agents appear here as the gateways decide them.</Empty>}
      <ul className="panel divide-y divide-line">
        {list.map((e) => (
          <li key={`${e.gateway}-${e.seq}`} className="grid grid-cols-1 gap-1 px-5 py-3 sm:grid-cols-[6rem_9rem_1fr] sm:items-baseline sm:gap-3">
            <span className="text-sm text-quiet">{ago(e.ts, now)}</span>
            <Mark d={e.decision} />
            <span className="min-w-0">
              <span className="font-medium">{shortAgent(e.agent)}</span> <span className="text-quiet">for {shortHuman(e.human)}</span> <span className="mono break-all">{e.method} {e.path}</span>
              {e.decision !== 'allow' && <span className="block text-sm text-quiet">{reasonText(e.reason)}</span>}
            </span>
          </li>
        ))}
      </ul>
    </>
  );
}

// ---- people

function People({ p, onSignedOut, after, email }: { p: Project; onSignedOut: () => void; after: () => void; email: string | null }) {
  const { data, reload } = usePoll(() => api<{ members: Member[]; max_admins: number }>('GET', path(p.id, '/members')), [p.id], 0, onSignedOut);
  const keys = usePoll(() => api<{ approver_keys: Array<{ name: string; person: string; pubkey: string; enrolled_at: number; on_gateways: boolean }> }>('GET', path(p.id, '/approver-keys')), [p.id], 0, onSignedOut);
  const act = useAct(() => {
    reload();
    keys.reload();
    after();
  });
  const [f, setF] = useState({ who: '', kind: 'person' as 'person' | 'group', roles: ['member'] as Role[] });
  const [enroll, setEnroll] = useState({ name: '', pubkey: '', proof: '' });
  const owner = has(p, 'owner', 'company_admin');
  const members = data?.members || [];
  const admins = members.filter((m) => m.roles.includes('project_admin')).length;
  const toggle = (r: Role) => setF({ ...f, roles: f.roles.includes(r) ? f.roles.filter((x) => x !== r) : [...f.roles, r] });
  const add = (e: FormEvent) => {
    e.preventDefault();
    act.run(() => api('POST', path(p.id, '/members'), { [f.kind]: f.who.trim(), roles: f.roles }));
  };
  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1.4fr_1fr]">
      <Card>
        <CardHead title="People" sub={`${members.length} in the project; ${admins} of ${data?.max_admins ?? 2} project admins`} />
        <ul className="divide-y divide-line">
          {members.map((m) => (
            <li key={key(m)} className="flex flex-wrap items-center gap-3 py-3">
              <Avatar name={who(m)} size={34} />
              <span className="min-w-0 flex-1">
                <span className="block truncate font-medium">{who(m)}{'group' in m.principal ? ' (group)' : ''}</span>
                <span className="mt-1 flex flex-wrap gap-1.5">{m.roles.map((r) => <Tag key={r} soft={r === 'member'}>{ROLE_LABEL[r]}</Tag>)}</span>
              </span>
              {owner && !m.roles.includes('owner') && (
                <span className="flex flex-wrap gap-1">
                  {'person' in m.principal && <ConfirmButton confirm="Make them the owner?" onConfirm={() => act.run(() => api('POST', path(p.id, '/owner'), { person: who(m) }))}>Make owner</ConfirmButton>}
                  <ConfirmButton confirm="Remove from the project?" onConfirm={() => act.run(() => api('DELETE', path(p.id, `/members?principal=${encodeURIComponent(key(m))}`)))}>Remove</ConfirmButton>
                </span>
              )}
            </li>
          ))}
        </ul>
        {owner && p.state === 'active' && (
          <form onSubmit={add} className="mt-5 space-y-3 border-t border-line pt-5">
            <p className="font-medium">Add someone</p>
            <div className="flex flex-wrap gap-2">
              <select className={`${inputCls} w-auto`} value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value as 'person' | 'group' })} aria-label="Person or group">
                <option value="person">Person</option>
                <option value="group">Group</option>
              </select>
              <input className={`${inputCls} min-w-0 flex-1`} required value={f.who} onChange={(e) => setF({ ...f, who: e.target.value })} placeholder={f.kind === 'person' ? 'name@company.com' : 'issuer:group id'} aria-label="Who" />
            </div>
            <div className="flex flex-wrap gap-2">
              {(['member', 'approver', 'project_admin'] as Role[]).map((r) => (
                <button type="button" key={r} aria-pressed={f.roles.includes(r)} onClick={() => toggle(r)} className={`rounded-full px-3.5 py-1.5 text-sm ring-1 ${f.roles.includes(r) ? 'bg-lime text-coal ring-lime' : 'ring-line text-quiet'}`}>{ROLE_LABEL[r]}</button>
              ))}
            </div>
            <Button kind="go" type="submit" disabled={act.busy || f.roles.length === 0}>Add</Button>
          </form>
        )}
        {act.error && <p className="mt-3 text-sm text-deny">{act.error}</p>}
      </Card>
      <Card>
        <CardHead title="Approver keys" sub="Each approver's own key; the gateways only accept approvals signed with one of these" />
        <ul className="space-y-2.5">
          {(keys.data?.approver_keys || []).map((k) => (
            <li key={k.name} className="rounded-2xl bg-ink-3/60 px-4 py-3">
              <div className="flex items-center justify-between gap-2">
                <span className="mono truncate text-sm">{p.id}/{k.name}</span>
                {k.on_gateways ? <Status tone="good">In use</Status> : <Status tone="idle">Role removed</Status>}
              </div>
              <p className="mt-1 truncate text-xs text-quiet">{k.person}, {ago(k.enrolled_at)}</p>
              {(owner || k.person === email) && <ConfirmButton confirm="Remove this key?" onConfirm={() => act.run(() => api('DELETE', path(p.id, `/approver-keys/${k.name}`)))}>Remove</ConfirmButton>}
            </li>
          ))}
          {!keys.data?.approver_keys?.length && <li className="text-sm text-quiet">No keys yet.</li>}
        </ul>
        {has(p, 'approver') && p.state === 'active' && (
          <form className="mt-5 space-y-3 border-t border-line pt-5" onSubmit={(e) => { e.preventDefault(); act.run(() => api('POST', path(p.id, '/approver-keys'), enroll)); }}>
            <p className="font-medium">Enroll your key</p>
            <p className="text-sm text-quiet">On your device: <span className="mono">aineb-tool enroll-project --project {p.id} --name {enroll.name || '<name>'} --email {email || '<you>'} --sk &lt;your key file&gt;</span> prints the public key and the proof.</p>
            <input className={inputCls} required value={enroll.name} onChange={(e) => setEnroll({ ...enroll, name: e.target.value })} placeholder="Name, e.g. priya-phone" aria-label="Key name" />
            <input className={`${inputCls} mono`} required value={enroll.pubkey} onChange={(e) => setEnroll({ ...enroll, pubkey: e.target.value })} placeholder="Public key (64 hex)" aria-label="Public key" />
            <input className={`${inputCls} mono`} required value={enroll.proof} onChange={(e) => setEnroll({ ...enroll, proof: e.target.value })} placeholder="Proof (128 hex)" aria-label="Proof" />
            <Button kind="go" type="submit" disabled={act.busy}>Enroll</Button>
          </form>
        )}
      </Card>
    </div>
  );
}

// ---- access: who may get passes for which of the project's agents (grants in the identity service)

interface Grant {
  id: string;
  email?: string;
  group?: string;
  issuer: string;
  agent: string;
  note?: string;
  created: number;
}

function Access({ p, onSignedOut }: { p: Project; onSignedOut: () => void }) {
  const { data, error, reload } = usePoll(() => api<{ grants: Grant[]; table: { seq: number; ok: boolean; error: string | null; at: number } }>('GET', path(p.id, '/grants')), [p.id], 0, onSignedOut);
  const members = usePoll(() => api<{ members: Member[] }>('GET', path(p.id, '/members')), [p.id], 0, onSignedOut);
  const act = useAct(reload);
  const admin = has(p, 'project_admin', 'company_admin') && p.state === 'active';
  const [f, setF] = useState({ who: '', agent: `${p.agent_prefix}*`, note: '' });
  const people = (members.data?.members || []).map(key);
  const add = (e: FormEvent) => {
    e.preventDefault();
    const [kind, ...rest] = f.who.split(':');
    act.run(() => api('POST', path(p.id, '/grants'), { [kind]: rest.join(':'), agent: f.agent.trim(), note: f.note }));
  };
  if (error instanceof ApiError && error.status === 501) {
    return <Empty title="Not connected to the identity service">The projects service has no <span className="mono">idsvc</span> setting, so grants for this project are managed in the identity service directly.</Empty>;
  }
  const label = (g: Grant) => g.email || `${g.group} (group)`;
  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1.4fr_1fr]">
      <Card>
        <CardHead title="Who may use the project's agents" sub="The identity service gives a pass for one of these agents only to a member of this project, and only with a grant here." />
        <Problem error={error} />
        <ul className="divide-y divide-line">
          {(data?.grants || []).map((g) => (
            <li key={g.id} className="flex flex-wrap items-center gap-3 py-3">
              <span className="min-w-0 flex-1">
                <span className="block truncate font-medium">{label(g)}</span>
                <span className="mono block text-sm break-all text-quiet">{g.agent}</span>
                {g.note && <span className="block text-sm text-quiet">{g.note}</span>}
              </span>
              {!people.includes(g.email ? `person:${g.email}` : `group:${g.group}`) && g.email && <Status tone="idle">Not in the project</Status>}
              {admin && <ConfirmButton confirm="Stop their passes?" onConfirm={() => act.run(() => api('DELETE', path(p.id, `/grants/${g.id}`)))}>Remove</ConfirmButton>}
            </li>
          ))}
          {data && !data.grants.length && <li className="py-3 text-sm text-quiet">Nobody yet: no one can get a pass for this project's agents.</li>}
        </ul>
        {data?.table && (
          <p className="mt-4 text-sm text-quiet">
            {data.table.ok ? `The identity service holds the current list of projects and people (number ${data.table.seq}).` : `The identity service has not taken the latest list of projects and people${data.table.error ? `: ${data.table.error}` : ''}.`}
          </p>
        )}
      </Card>
      {admin && (
        <Card>
          <CardHead title="Give access" sub="To a person or group already in the project" />
          <form onSubmit={add} className="space-y-3">
            <Field label="Who">
              <select className={inputCls} required value={f.who} onChange={(e) => setF({ ...f, who: e.target.value })}>
                <option value="">Choose a member</option>
                {(members.data?.members || []).map((m) => (
                  <option key={key(m)} value={key(m)}>
                    {who(m)}
                    {'group' in m.principal ? ' (group)' : ''}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Agents" hint={`One agent, or ${p.agent_prefix}* for all of them, or a narrower path ending in /*.`}>
              <input className={`${inputCls} mono`} required value={f.agent} onChange={(e) => setF({ ...f, agent: e.target.value })} />
            </Field>
            <Field label="Why">
              <input className={inputCls} value={f.note} maxLength={200} onChange={(e) => setF({ ...f, note: e.target.value })} />
            </Field>
            {act.error && <p className="text-sm text-deny">{act.error}</p>}
            <Button kind="go" type="submit" disabled={act.busy || !f.who}>Give access</Button>
          </form>
        </Card>
      )}
    </div>
  );
}

// ---- keys

function Keys({ p, onSignedOut }: { p: Project; onSignedOut: () => void }) {
  const { data, reload } = usePoll(() => api<{ keys: Array<{ id: string; label: string; scopes: string[]; created_by: string; created_at: number; expires_at: number; revoked_by: string | null }> }>('GET', path(p.id, '/keys')), [p.id], 0, onSignedOut);
  const act = useAct(reload);
  const [f, setF] = useState({ label: '', read: true, propose: false, days: 30 });
  const [made, setMade] = useState<string | null>(null);
  const create = (e: FormEvent) => {
    e.preventDefault();
    const scopes = [f.read && 'read', f.propose && 'propose'].filter(Boolean);
    act.run(async () => {
      const r = await api<{ key: string }>('POST', path(p.id, '/keys'), { label: f.label, scopes, days: f.days });
      setMade(r.key);
    });
  };
  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1.4fr_1fr]">
      <Card>
        <CardHead title="Project keys" sub="For automation (CI, scripts): read the project and propose changes. A key never approves, enforces or changes people." />
        <ul className="divide-y divide-line">
          {(data?.keys || []).map((k) => (
            <li key={k.id} className="flex flex-wrap items-center gap-3 py-3">
              <span className="min-w-0 flex-1">
                <span className="block font-medium">{k.label || k.id}</span>
                <span className="text-sm text-quiet">{k.scopes.join(' + ')}, by {k.created_by}, {k.revoked_by ? `revoked by ${k.revoked_by}` : `expires ${new Date(k.expires_at * 1000).toLocaleDateString()}`}</span>
              </span>
              {!k.revoked_by && <ConfirmButton confirm="Revoke it now?" onConfirm={() => act.run(() => api('DELETE', path(p.id, `/keys/${k.id}`)))}>Revoke</ConfirmButton>}
            </li>
          ))}
          {!data?.keys?.length && <li className="py-3 text-sm text-quiet">No keys.</li>}
        </ul>
      </Card>
      <Card>
        <CardHead title="Create a key" />
        {made ? (
          <div className="space-y-3">
            <p className="text-sm">Copy it now: it is shown once and only its hash is kept.</p>
            <div className="mono rounded-xl bg-ink-3/60 px-3 py-2.5 text-xs break-all">{made}</div>
            <div className="flex gap-2">
              <CopyButton text={made} label="Copy the key" />
              <Button onClick={() => setMade(null)}>Done</Button>
            </div>
          </div>
        ) : (
          <form onSubmit={create} className="space-y-3">
            <input className={inputCls} value={f.label} onChange={(e) => setF({ ...f, label: e.target.value })} placeholder="What it is for, e.g. ci" aria-label="Label" maxLength={80} />
            <label className="flex items-center gap-2.5 text-sm"><input type="checkbox" checked={f.read} onChange={(e) => setF({ ...f, read: e.target.checked })} />Read the project</label>
            <label className="flex items-center gap-2.5 text-sm"><input type="checkbox" checked={f.propose} onChange={(e) => setF({ ...f, propose: e.target.checked })} />Propose changes</label>
            <Field label="Valid for (days, at most 90)">
              <input className={inputCls} type="number" min={1} max={90} value={f.days} onChange={(e) => setF({ ...f, days: Number(e.target.value) })} />
            </Field>
            <Button kind="go" type="submit" disabled={act.busy || (!f.read && !f.propose)}>Create</Button>
          </form>
        )}
        {act.error && <p className="mt-3 text-sm text-deny">{act.error}</p>}
      </Card>
    </div>
  );
}

// ---- log

function Log({ p, onSignedOut }: { p: Project; onSignedOut: () => void }) {
  const { data, error, reload, at } = usePoll(() => api<{ gateways: Record<string, { records?: number; checkpoints?: number; verified?: boolean; error?: string | null; note?: string; pubkey?: string }> }>('GET', path(p.id, '/audit')), [p.id], 0, onSignedOut);
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true);
    try {
      const r = await api('GET', path(p.id, '/audit?records=1'));
      download(`${p.id}-log.json`, JSON.stringify(r, null, 2), 'application/json');
    } finally {
      setBusy(false);
    }
  };
  const rows: Array<[string, ReactNode]> = Object.entries(data?.gateways || {}).map(([name, g]) => [
    name,
    g.error ? <Status tone="bad">{g.error}</Status> : g.note ? <span className="text-quiet">{g.note}</span> : g.verified ? <Status tone="good">Verified: {g.records} records, {g.checkpoints} checkpoints</Status> : <Status tone="bad">Does not verify</Status>,
  ]);
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-[72ch] text-quiet">This project's own log on each gateway: every request and every administrator action on the project, chained and signed with the gateway's audit key. It is checked here, and you can download it to check it yourself.</p>
        <span className="flex gap-2"><Updated at={at} onRefresh={reload} /><Button kind="go" onClick={save} disabled={busy}>Download</Button></span>
      </div>
      <Problem error={error} />
      <ul className="panel divide-y divide-line">
        {rows.map(([n, s]) => (
          <li key={n} className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
            <span className="font-medium">{n}</span>
            {s}
          </li>
        ))}
        {rows.length === 0 && <li className="px-5 py-4 text-quiet">No gateways.</li>}
      </ul>
    </>
  );
}
