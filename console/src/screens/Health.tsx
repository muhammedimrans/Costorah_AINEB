import { ReactNode } from 'react';
import { api, Me } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Problem, Title } from '../ui.tsx';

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
    <div className="flex justify-between gap-4 border-t border-line/60 py-1.5 first:border-t-0">
      <dt className="text-quiet">{k}</dt>
      <dd className={`text-right ${bad ? 'text-deny' : ''}`}>{children}</dd>
    </div>
  );
}

function Card({ title, state, children }: { title: string; state: 'ok' | 'warn' | 'down'; children: ReactNode }) {
  const s = { ok: ['Working', 'text-tether', 'border-line'], warn: ['Needs attention', 'text-signal', 'border-signal/50'], down: ['Not answering', 'text-deny', 'border-deny/50'] }[state];
  return (
    <section className={`rounded-lg border ${s[2]} bg-ink-2 p-5`}>
      <div className="mb-3 flex items-baseline justify-between gap-3">
        <h2 className="mono text-[0.95rem] break-all">{title}</h2>
        <span className={`text-sm font-medium ${s[1]}`}>{s[0]}</span>
      </div>
      <dl className="text-sm">{children}</dl>
    </section>
  );
}

export default function Health({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const { data, error } = usePoll(() => api<Overview>('GET', '/api/overview'), [], 5000, onSignedOut);
  return (
    <>
      <Title sub="Every part of the checkpoint. A gateway cut off from the revocation authority refuses everything until it is back; that is on purpose.">Health</Title>
      <Problem error={error} />
      {data && (
        <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">
          {data.gateways.map((g) => {
            const h = g.body;
            if (g.status !== 200)
              return (
                <Card key={g.name} title={`gateway ${g.name}`} state="down">
                  <Row k="Problem">{h?.detail || h?.error || `HTTP ${g.status}`}</Row>
                </Card>
              );
            const fenced = h.status === 'fenced';
            const warn = fenced || h.nonce_store.unavailable_total > 0 || h.waf.errors_total > 0;
            return (
              <Card key={g.name} title={`gateway ${g.name}`} state={fenced ? 'down' : warn ? 'warn' : 'ok'}>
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
            <Card title="identity service" state={data.idsvc.status !== 200 ? 'down' : 'ok'}>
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
            <Card key={r.name} title={`revocation authority ${r.name}`} state={r.status === 200 ? 'ok' : 'down'}>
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
            <Card title="attack runner" state={data.attack.status !== 200 ? 'down' : data.attack.body.last && (!data.attack.body.last.control_ok || data.attack.body.last.alerts?.length) ? 'warn' : 'ok'}>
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
            <Card key={h.name} title={`host ${h.name}`} state={h.status !== 200 ? 'down' : h.body.counts?.unconfined || h.body.counts?.bypass ? 'warn' : 'ok'}>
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
