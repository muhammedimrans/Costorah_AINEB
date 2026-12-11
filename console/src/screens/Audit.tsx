import { useMemo, useState } from 'react';
import { api, Ev, gw, Me } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Avatar, Chips, CopyButton, decisionOf, Drawer, Empty, Export, Problem, SearchBox, Status, Title, Updated, useNow, ago } from '../ui.tsx';

interface Row {
  key: string;
  ts: number; // seconds
  where: string; // console, a gateway, the identity service
  action: string;
  who: string;
  subject: string;
  detail: string;
  ok: boolean;
  raw: unknown;
}

const GROUPS: Array<{ id: string; label: string; match: (r: Row) => boolean }> = [
  { id: 'all', label: 'Everything', match: () => true },
  { id: 'access', label: 'Blocks and cancellations', match: (r) => /block|revoke/.test(r.action) },
  { id: 'approvals', label: 'Approvals', match: (r) => /approv/.test(r.action) },
  { id: 'config', label: 'Configuration and releases', match: (r) => /config|release|route|watch|wizard|session/.test(r.action) },
  { id: 'identity', label: 'Grants and providers', match: (r) => /grant|issuer|enroll|approver/.test(r.action) },
  { id: 'signin', label: 'Sign-ins', match: (r) => /sign_|sso/.test(r.action) },
  { id: 'failed', label: 'Refused or failed', match: (r) => !r.ok },
];

/** What the console's own API path means, in words. */
function consoleAction(path: string, method: string): string {
  const p = path.replace(/^\/api\//, '');
  if (p === 'blocks') return method === 'DELETE' ? 'block.remove' : 'block.add';
  if (p === 'revoke') return 'revoke';
  if (/approvals\/.*\/approve$/.test(p)) return 'approval.approve';
  if (/approvals\/.*\/deny$/.test(p)) return 'approval.deny';
  if (/sessions\/reset$/.test(p)) return 'session.reset';
  if (/releases\/signed$/.test(p)) return 'release.signed';
  if (/releases\/\d+\/rollback$/.test(p)) return 'release.rollback';
  if (/config\/validate$/.test(p)) return 'config.validate';
  if (/^ids\/v1\/grants(\/|$)/.test(p)) return method === 'DELETE' ? 'grant.remove' : /preview|explain/.test(p) ? 'grant.check' : 'grant.add';
  if (/^ids\/v1\/issuers/.test(p)) return method === 'DELETE' ? 'issuer.remove' : /check$/.test(p) ? 'issuer.check' : 'issuer.put';
  if (/^wizard\/(.*)/.test(p)) return `wizard.${p.split('/').slice(1).join('.')}`;
  if (/^attack\/v1\/run$/.test(p)) return 'attack.run';
  if (/\/scan$/.test(p)) return 'host.scan';
  if (/\/stop$/.test(p)) return 'process.stop';
  if (/\/policy$/.test(p)) return 'host.policy';
  return `${method} ${p}`;
}

export default function Audit({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const now = useNow(10000);
  const [q, setQ] = useState('');
  const [group, setGroup] = useState('all');
  const [open, setOpen] = useState<Row | null>(null);
  const { data, error, reload, at } = usePoll(
    async (): Promise<Row[]> => {
      const [con, gws, ids] = await Promise.all([
        api<{ entries: any[] }>('GET', '/api/audit'),
        Promise.all(me.gateways.map((g) => api<{ events: Ev[] }>('GET', gw(g, '/v1/events?kind=admin&limit=500')).then((r) => r.events.map((e) => ({ ...e, gw: g }))).catch(() => [] as Ev[]))),
        me.idsvc ? api<{ events: Ev[] }>('GET', '/api/ids/v1/events?kind=admin&limit=500').then((r) => r.events, () => [] as Ev[]) : Promise.resolve([] as Ev[]),
      ]);
      const rows: Row[] = [];
      con.entries.forEach((x, i) => {
        const action = x.action === 'change' ? consoleAction(x.path, x.method) : x.action;
        rows.push({
          key: `c-${x.ts}-${i}`,
          ts: x.ts / 1000,
          where: 'console',
          action,
          who: x.user || (x.via === 'password' ? 'console password' : 'unknown'),
          subject: x.subject || x.name || x.prefix || x.agent || x.group || (x.path && x.action === 'change' ? x.path.replace(/^\/api\//, '') : '') || '',
          detail: [x.reason, x.note, x.ip && `from ${x.ip}`, x.code].filter(Boolean).join(', '),
          ok: x.action === 'change' ? x.status < 400 : !/refused/.test(x.action),
          raw: x,
        });
      });
      for (const e of gws.flat())
        rows.push({ key: `g-${e.gw}-${e.seq}`, ts: e.ts, where: `gateway ${e.gw}`, action: e.decision, who: e.actor || 'admin token', subject: e.agent || e.human || e.grant || '', detail: e.reason, ok: !/failed/.test(e.decision), raw: e });
      for (const e of ids) rows.push({ key: `i-${e.seq}`, ts: e.ts, where: 'identity service', action: e.decision, who: e.actor || 'admin token', subject: e.agent || e.human || e.grant || '', detail: e.reason || e.grant || '', ok: true, raw: e });
      return rows.sort((a, b) => b.ts - a.ts);
    },
    [me.gateways.join('|'), me.idsvc],
    10000,
    onSignedOut,
  );
  const g = GROUPS.find((x) => x.id === group)!;
  const rows = useMemo(() => (data || []).filter(g.match).filter((r) => !q || `${r.action} ${r.who} ${r.subject} ${r.detail} ${r.where}`.toLowerCase().includes(q.toLowerCase())), [data, g, q]);
  return (
    <>
      <Title
        sub="Who changed what, from the console, on each gateway and in the identity service: blocks, cancellations, approvals, configuration, releases, grants, providers and sign-ins. The gateways' own signed audit log holds every request as well."
        right={
          <>
            <Updated at={at} onRefresh={reload} />
            <Export name="aineb-audit" rows={() => rows.map((r) => ({ time: new Date(r.ts * 1000).toISOString(), where: r.where, action: r.action, who: r.who, subject: r.subject, detail: r.detail, ok: r.ok }))} />
          </>
        }
      >
        Audit log
      </Title>
      <div className="mb-5 flex flex-wrap items-center gap-3">
        <SearchBox value={q} onChange={setQ} placeholder="Find a person, agent, action or reason" />
        <Chips label="Show" items={GROUPS.map((x) => ({ id: x.id, label: x.label, count: (data || []).filter(x.match).length }))} value={group} onChange={setGroup} />
      </div>
      <Problem error={error} />
      {data && rows.length === 0 ? (
        q || group !== 'all' ? <Empty title="Nothing matches">Try another search or filter.</Empty> : <Empty title="Nothing here yet">Changes made in the console or through the management API appear here.</Empty>
      ) : (
        <div className="panel overflow-x-auto px-2">
          <table className="w-full min-w-[860px] text-sm">
            <thead className="text-left text-quiet">
              <tr>
                <th className="px-4 py-3.5 font-normal">When</th>
                <th className="px-4 py-3.5 font-normal">What</th>
                <th className="px-4 py-3.5 font-normal">Who</th>
                <th className="px-4 py-3.5 font-normal">On</th>
                <th className="px-4 py-3.5 font-normal">Where</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, 500).map((r) => (
                <tr key={r.key} className="cursor-pointer border-t border-line/70 hover:bg-ink-3/50" onClick={() => setOpen(r)}>
                  <td className="px-4 py-3 whitespace-nowrap text-quiet" title={new Date(r.ts * 1000).toLocaleString()}>
                    {ago(r.ts, now)}
                  </td>
                  <td className="px-4 py-3">
                    <button className="text-left font-medium hover:underline" onClick={() => setOpen(r)}>
                      {decisionOf(r.action).label}
                    </button>
                    {!r.ok && (
                      <span className="ml-2">
                        <Status tone="bad">refused</Status>
                      </span>
                    )}
                    {r.detail && <span className="block max-w-[46ch] truncate text-xs text-quiet">{r.detail}</span>}
                  </td>
                  <td className="px-4 py-3">
                    <span className="flex items-center gap-2">
                      <Avatar name={r.who} size={26} />
                      {r.who}
                    </span>
                  </td>
                  <td className="mono max-w-[30ch] truncate px-4 py-3 text-xs">{r.subject}</td>
                  <td className="px-4 py-3 text-quiet">{r.where}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length > 500 && <p className="px-4 py-3 text-sm text-quiet">Showing the newest 500; export for all {rows.length}.</p>}
        </div>
      )}
      <Drawer open={!!open} onClose={() => setOpen(null)} title={open ? decisionOf(open.action).label : ''}>
        {open && (
          <>
            <dl className="grid grid-cols-[6rem_1fr] gap-x-4 gap-y-2 text-sm">
              <dt className="text-quiet">When</dt>
              <dd>{new Date(open.ts * 1000).toLocaleString()}</dd>
              <dt className="text-quiet">Who</dt>
              <dd>{open.who}</dd>
              <dt className="text-quiet">Where</dt>
              <dd>{open.where}</dd>
              {open.subject && (
                <>
                  <dt className="text-quiet">On</dt>
                  <dd className="mono break-all">{open.subject}</dd>
                </>
              )}
              {open.detail && (
                <>
                  <dt className="text-quiet">Detail</dt>
                  <dd>{open.detail}</dd>
                </>
              )}
            </dl>
            <div className="mt-6 mb-2 flex items-center justify-between">
              <h3 className="font-display text-lg font-medium">The record</h3>
              <CopyButton text={JSON.stringify(open.raw, null, 2)} label="Copy JSON" />
            </div>
            <pre className="mono max-h-[50vh] overflow-auto rounded-2xl bg-ink-3 p-4 text-xs">{JSON.stringify(open.raw, null, 2)}</pre>
          </>
        )}
      </Drawer>
    </>
  );
}
