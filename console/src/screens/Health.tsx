import { ReactNode } from 'react';
import { api, Me } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Crosshair, Download, Fingerprint, Laptop, Router, ShieldOff } from 'lucide-react';
import { Button, download, IconDot, Problem, Status, Title, Updated } from '../ui.tsx';

interface Overview {
  gateways: Array<{ name: string; status: number; body: any }>;
  idsvc: { status: number; body: any } | null;
  ra: Array<{ name: string; status: number; body: any }>;
  attack?: { status: number; body: any } | null;
  hosts?: Array<{ name: string; status: number; body: any }>;
}

function since(s: number) {
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`;
}

function Row({ k, children, bad }: { k: string; children: ReactNode; bad?: boolean }) {
  return (
    <div className="flex justify-between gap-4 border-t border-line/70 py-2 first:border-t-0">
      <dt className="text-quiet">{k}</dt>
      <dd className={`text-right ${bad ? 'text-deny' : ''}`}>{children}</dd>
    </div>
  );
}

const KINDS = { gateway: [Router, 'gateway'], idsvc: [Fingerprint, 'identity service'], ra: [ShieldOff, 'revocation authority'], attack: [Crosshair, 'attack runner'], host: [Laptop, 'host agent'] } as const;
function Card({ kind, name, state, children }: { kind: keyof typeof KINDS; name: string; state: 'ok' | 'warn' | 'down'; children: ReactNode }) {
  const s = { ok: ['Working', 'good'], warn: ['Needs attention', 'warn'], down: ['Not answering', 'bad'] }[state] as [string, 'good' | 'warn' | 'bad'];
  const [Icon, what] = KINDS[kind];
  return (
    <section className={`panel p-6 ${state === 'down' ? 'ring-1 ring-deny/40' : ''}`}>
      <div className="mb-4 flex items-start gap-4">
        <IconDot tone={state === 'ok' ? 'dark' : 'light'} size={46}>
          <Icon size={20} />
        </IconDot>
        <div className="min-w-0 flex-1">
          <h2 className="truncate font-display text-[1.2rem] font-medium">{name}</h2>
          <p className="text-sm text-quiet">{what}</p>
        </div>
        <Status tone={s[1]}>{s[0]}</Status>
      </div>
      <dl className="text-sm">{children}</dl>
    </section>
  );
}

export default function Health({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const { data, error, reload, at } = usePoll(() => api<Overview>('GET', '/api/overview'), [], 5000, onSignedOut);
  return (
    <>
      <Title
        sub="Every part of the checkpoint. A gateway cut off from the revocation authority refuses everything until it is back; that is on purpose."
        right={
          <>
            <Updated at={at} onRefresh={reload} />
            <Button onClick={() => data && download(`aineb-health-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.json`, JSON.stringify({ taken: new Date().toISOString(), console_user: me.user, ...data }, null, 2), 'application/json')}>
              <Download size={15} aria-hidden /> Download for support
            </Button>
          </>
        }
      >
        Health
      </Title>
      <Problem error={error} />
      {data && (
        <div className="stagger grid grid-cols-1 gap-4 lg:grid-cols-2 2xl:grid-cols-3">
          {data.gateways.map((g) => {
            const h = g.body;
            if (g.status !== 200)
              return (
                <Card key={g.name} kind="gateway" name={g.name} state="down">
                  <Row k="Problem">{h?.detail || h?.error || `HTTP ${g.status}`}</Row>
                </Card>
              );
            const fenced = h.status === 'fenced';
            const warn = fenced || h.nonce_store.unavailable_total > 0 || h.waf.errors_total > 0;
            return (
              <Card key={g.name} kind="gateway" name={g.name} state={fenced ? 'down' : warn ? 'warn' : 'ok'}>
                <Row k="Revocation authority" bad={fenced}>{!h.revocation.configured ? 'not configured' : fenced ? 'cut off: refusing everything' : `connected, ${h.revocation.registered_connections} connections registered`}</Row>
                <Row k="Replay protection" bad={h.nonce_store.unavailable_total > 0}>
                  {h.nonce_store.kind}
                  {h.nonce_store.unavailable_total > 0 && `, unavailable ${h.nonce_store.unavailable_total} times`}
                </Row>
                <Row k="Web firewall" bad={h.waf.errors_total > 0}>
                  {h.waf.configured ? `${h.waf.default_mode} by default, ${h.waf.blocked_total} blocked, ${h.waf.errors_total} errors` : 'not configured'}
                </Row>
                <Row k="Audit log">{h.audit.records} signed records</Row>
                <Row k="Agents seen">{h.agents_seen}</Row>
                <Row k="Open connections">{h.open_connections}</Row>
                <Row k="Blocks in force">{h.blocks}</Row>
                <Row k="Waiting for approval">{h.approvals_pending}</Row>
                <Row k="Configuration">
                  <span className="mono">{h.config_version}</span>
                </Row>
                <Row k="Running for">{since(h.uptime_secs)}</Row>
                <Row k="Version">{h.version}</Row>
              </Card>
            );
          })}
          {me.idsvc && data.idsvc && (
            <Card kind="idsvc" name="Identity service" state={data.idsvc.status !== 200 ? 'down' : 'ok'}>
              {data.idsvc.status === 200 ? (
                <>
                  <Row k="Passes issued">{data.idsvc.body.issued}</Row>
                  <Row k="Exchanges refused">{data.idsvc.body.refused}</Row>
                  <Row k="Grants">
                    {data.idsvc.body.grants?.total}
                    {data.idsvc.body.grants && !data.idsvc.body.grants.persisted && ' (not kept across restarts)'}
                  </Row>
                  <Row k="People seen">{data.idsvc.body.people_seen}</Row>
                  {Object.entries(data.idsvc.body.human_issuers || {}).map(([k, v]: [string, any]) => (
                    <Row key={k} k={`Keys of ${k}`} bad={!v?.keys || v?.age_secs == null}>
                      {v?.keys ? `${v.keys} keys, loaded ${since(v.age_secs ?? 0)} ago${v.failures ? `, ${v.failures} failed fetches` : ''}` : 'no usable keys'}
                    </Row>
                  ))}
                </>
              ) : (
                <Row k="Problem">{data.idsvc.body?.detail || data.idsvc.body?.error}</Row>
              )}
            </Card>
          )}
          {data.ra.map((r) => (
            <Card key={r.name} kind="ra" name={r.name} state={r.status === 200 ? 'ok' : 'down'}>
              {r.status === 200 ? (
                <>
                  {r.body.role && <Row k="Role">{r.body.role}{r.body.leader ? `, leader is node ${r.body.leader}` : ''}</Row>}
                  <Row k="Revocation epoch">{r.body.epoch ?? r.body.commit}</Row>
                  {r.body.term !== undefined && <Row k="Term">{r.body.term}</Row>}
                </>
              ) : (
                <Row k="Problem">{r.body?.detail || r.body?.error}</Row>
              )}
            </Card>
          ))}
          {data.attack && (
            <Card kind="attack" name="Attack runner" state={data.attack.status !== 200 ? 'down' : data.attack.body.last && (!data.attack.body.last.control_ok || data.attack.body.last.alerts?.length) ? 'warn' : 'ok'}>
              {data.attack.status === 200 ? (
                <>
                  <Row k="Target">{data.attack.body.target}</Row>
                  <Row k="Schedule">{data.attack.body.interval_secs ? `every ${data.attack.body.interval_secs} s` : 'on demand'}</Row>
                  <Row k="Last round" bad={!!data.attack.body.last && (!data.attack.body.last.control_ok || data.attack.body.last.alerts?.length > 0)}>
                    {!data.attack.body.last ? 'none yet' : !data.attack.body.last.control_ok ? 'the normal request failed' : data.attack.body.last.alerts.length ? `${data.attack.body.last.alerts.length} alerts` : `all ${data.attack.body.last.denied} attacks refused`}
                  </Row>
                </>
              ) : (
                <Row k="Problem">{data.attack.body?.detail || data.attack.body?.error}</Row>
              )}
            </Card>
          )}
          {(data.hosts || []).map((h) => (
            <Card key={h.name} kind="host" name={h.name} state={h.status !== 200 ? 'down' : h.body.counts?.unconfined || h.body.counts?.bypass ? 'warn' : 'ok'}>
              {h.status === 200 ? (
                <>
                  <Row k="Agents">{h.body.counts?.agents ?? 'not scanned yet'}</Row>
                  <Row k="Not confined" bad={h.body.counts?.unconfined > 0}>{h.body.counts?.unconfined ?? '—'}</Row>
                  <Row k="Around the gateway" bad={h.body.counts?.bypass > 0}>{h.body.counts?.bypass ?? '—'}</Row>
                  <Row k="Scans">{h.body.interval_secs ? `every ${h.body.interval_secs} s` : 'on demand'}</Row>
                </>
              ) : (
                <Row k="Problem">{h.body?.detail || h.body?.error}</Row>
              )}
            </Card>
          ))}
        </div>
      )}
    </>
  );
}
