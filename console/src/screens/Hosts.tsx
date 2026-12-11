import { useState } from 'react';
import { api, Me } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Bot, ShieldAlert, ShieldCheck, Unplug } from 'lucide-react';
import { ago, Button, Card, Chips, Drawer, Empty, Export, Field, IconDot, inputCls, Problem, SearchBox, Status, Title, Updated, useNow } from '../ui.tsx';

interface Bypass {
  remote: string;
  host: string;
  category: string;
}
interface HostAgentRow {
  pid: number;
  label: string;
  exe: string;
  cmdline: string;
  uid: number;
  own_netns: boolean;
  seccomp: number;
  no_new_privs: boolean;
  launcher_pid: number | null;
  confined: boolean;
  missing: string[];
  routed: boolean;
  bypass: Bypass[];
  suggest: string | null;
  connections: number;
}
interface Scan {
  host: string;
  scanned_at: number;
  processes: number;
  counts: { agents: number; confined: number; unconfined: number; bypass: number; routed: number };
  agents: HostAgentRow[];
}
interface HostEvent {
  seq: number;
  ts: number;
  kind: string;
  data: any;
}

const hp = (h: string, p: string) => `/api/hosts/${encodeURIComponent(h)}${p}`;

const EVENT: Record<string, [string, string]> = {
  'agent.unconfined': ['Unconfined agent found', 'text-signal'],
  'agent.confined': ['Confined agent started', 'text-tether'],
  'agent.gone': ['Agent ended', 'text-quiet'],
  'bypass.detected': ['Went around the gateway', 'text-deny'],
  'process.stopped': ['Stopped from the console', 'text-seal'],
};

function Copy({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="mt-2 flex items-start gap-2">
      <code className="mono max-h-80 min-w-0 flex-1 overflow-auto rounded-2xl bg-ink-3 px-4 py-2.5 text-xs whitespace-pre">{text}</code>
      <Button
        onClick={() =>
          navigator.clipboard?.writeText(text).then(
            () => {
              setDone(true);
              setTimeout(() => setDone(false), 1500);
            },
            () => {},
          )
        }
      >
        {done ? 'Copied' : 'Copy'}
      </Button>
    </div>
  );
}

function StopDrawer({ host, a, onClose, onDone }: { host: string; a: HostAgentRow; onClose: () => void; onDone: (m: string) => void }) {
  const [reason, setReason] = useState('');
  const [force, setForce] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const stop = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api('POST', hp(host, `/v1/processes/${a.pid}/stop`), { reason, force });
      onDone(`Asked ${a.label} (process ${a.pid}) on ${host} to stop.`);
      onClose();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Drawer open onClose={onClose} title={`Stop ${a.label} on ${host}`}>
      <p className="text-sm text-quiet">
        Process {a.pid}, user {a.uid}: <span className="mono break-all text-paper">{a.cmdline}</span>
      </p>
      <p className="mt-3 text-sm">The agent ends now and whatever it was doing is lost. Its owner can start it again, confined, with the command shown on the host screen. The stop and your reason go to the host's audit file.</p>
      <div className="mt-5 space-y-4">
        <Field label="Reason (goes to the audit record)">
          <input className={inputCls} value={reason} maxLength={300} autoFocus onChange={(e) => setReason(e.target.value)} placeholder="Unconfined agent calling a model API directly" />
        </Field>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} />
          End it at once (SIGKILL) instead of asking it to exit
        </label>
        <Button kind="stop" disabled={busy || !reason.trim()} onClick={stop}>
          {busy ? 'Stopping…' : `Stop process ${a.pid}`}
        </Button>
        <Problem error={err} />
      </div>
    </Drawer>
  );
}

function AgentCard({ me, host, a, canStop, onStop }: { me: Me; host: string; a: HostAgentRow; canStop: boolean; onStop: () => void }) {
  return (
    <li className={`panel p-6 ${a.bypass.length ? 'ring-1 ring-deny/50' : ''}`}>
      <div className="flex items-start gap-4">
        <IconDot tone={a.confined ? 'lime' : 'dark'}>{a.confined ? <ShieldCheck size={21} /> : <Bot size={21} />}</IconDot>
        <div className="min-w-0 flex-1">
          <p>
            <span className="font-display text-[1.25rem] font-medium">{a.label}</span>
            <span className="ml-2 text-sm text-quiet">
              process {a.pid}, user {a.uid}
            </span>
          </p>
          <p className="mono mt-0.5 truncate text-xs text-quiet" title={a.cmdline}>
            {a.cmdline}
          </p>
        </div>
        <Status tone={a.confined ? 'good' : a.bypass.length ? 'bad' : 'warn'}>{a.confined ? `Confined by aineb-run (launcher ${a.launcher_pid})` : 'Not confined'}</Status>
      </div>
      {a.bypass.length > 0 && (
        <p className="mt-4 rounded-2xl bg-deny/10 px-4 py-2.5 text-sm text-deny">
          Talking straight to {[...new Set(a.bypass.map((b) => b.host))].join(', ')} ({a.bypass.map((b) => b.remote).join(', ')}), not through the gateway.
        </p>
      )}
      {a.routed && <p className="mt-2 text-sm text-quiet">Connected to the gateway.</p>}
      {!a.confined && (
        <>
          <p className="mt-3 text-sm">Missing: {a.missing.join(', ')}. To confine it, start it like this:</p>
          {a.suggest && <Copy text={a.suggest} />}
          {me.role === 'admin' && canStop && (
            <div className="mt-3">
              <Button kind="stop" onClick={onStop}>
                Stop this agent
              </Button>
            </div>
          )}
        </>
      )}
    </li>
  );
}

function usePolicyForm() {
  const [labels, setLabels] = useState('aineb.io/agent=true');
  const [write, setWrite] = useState('/workspace/, /tmp/');
  const [kill, setKill] = useState(false);
  const [out, setOut] = useState<any>(null);
  const [err, setErr] = useState<unknown>(null);
  const make = async (h: string) => {
    setErr(null);
    try {
      const pod_labels = Object.fromEntries(
        labels
          .split(',')
          .map((x) => x.trim().split('='))
          .filter((x) => x.length === 2 && x[0]),
      );
      setOut(await api('POST', hp(h, '/v1/policy'), { pod_labels, write_allowed: write.split(',').map((x) => x.trim()).filter(Boolean), kill }));
    } catch (e) {
      setErr(e);
    }
  };
  return { labels, setLabels, write, setWrite, kill, setKill, out, err, make };
}

export default function Hosts({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const now = useNow();
  const [h, setH] = useState(me.hosts[0]);
  const scan = usePoll(() => (h ? api<Scan>('GET', hp(h, '/v1/host')) : Promise.resolve(null)), [h], 10000, onSignedOut);
  const health = usePoll(() => (h ? api<{ allow_stop: boolean; interval_secs: number }>('GET', hp(h, '/v1/health')) : Promise.resolve(null)), [h], 30000, onSignedOut);
  const events = usePoll(() => (h ? api<{ events: HostEvent[] }>('GET', hp(h, '/v1/events')) : Promise.resolve({ events: [] })), [h], 10000, onSignedOut);
  const [stopping, setStopping] = useState<HostAgentRow | null>(null);
  const [q, setQ] = useState('');
  const [show, setShow] = useState<'all' | 'unconfined' | 'bypass' | 'confined'>('all');
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const pol = usePolicyForm();
  if (!me.hosts.length)
    return (
      <>
        <Title sub="Which agents on each machine are confined, and which reach AI services without the gateway.">Hosts</Title>
        <Empty title="No host agents connected">
          Install <span className="mono">aineb-hostd</span> on the machines where people run agents (a systemd unit is in <span className="mono">aineb/deploy/host</span>) and name each one in <span className="mono">CONSOLE_HOSTS</span>.
        </Empty>
      </>
    );
  const s = scan.data;
  const rescan = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api('POST', hp(h, '/v1/scan'));
      scan.reload();
      events.reload();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const visible = (s?.agents || []).filter((a) => (show === 'bypass' ? a.bypass.length > 0 : show === 'unconfined' ? !a.confined : show === 'confined' ? a.confined : true)).filter((a) => !q || `${a.label} ${a.cmdline} ${a.exe} ${a.pid} ${a.uid}`.toLowerCase().includes(q.toLowerCase()));
  const unconfined = visible.filter((a) => !a.confined).sort((a, b) => b.bypass.length - a.bypass.length);
  const confined = visible.filter((a) => a.confined);
  return (
    <>
      <Title
        sub="Which agents on each machine are confined by aineb-run (their own network namespace, seccomp, no new privileges), and which reach AI services without the gateway."
        right={
          <div className="flex flex-wrap items-center gap-3">
            <Updated at={scan.at} onRefresh={() => (scan.reload(), events.reload())} />
            {s && <Export name={`aineb-host-${h}`} rows={() => s.agents.map((a) => ({ host: s.host, pid: a.pid, agent: a.label, user: a.uid, command: a.cmdline, confined: a.confined, missing: a.missing.join('; '), own_netns: a.own_netns, seccomp: a.seccomp, no_new_privs: a.no_new_privs, routed: a.routed, bypass: a.bypass.map((b) => `${b.host} ${b.remote}`).join('; '), suggest: a.suggest || '' }))} />}
            {me.hosts.length > 1 && (
              <select aria-label="Host" className="rounded-full bg-ink-2 px-4 py-2 text-paper ring-1 ring-line" value={h} onChange={(e) => setH(e.target.value)}>
                {me.hosts.map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            )}
            {me.role === 'admin' && (
              <Button disabled={busy} onClick={rescan}>
                {busy ? 'Scanning…' : 'Scan now'}
              </Button>
            )}
          </div>
        }
      >
        Hosts
      </Title>
      <Problem error={err || scan.error} />
      {msg && (
        <p className="mb-4 text-sm text-tether" role="status">
          {msg}
        </p>
      )}
      {s && (
        <>
          <p className="mb-5 text-sm text-quiet">
            <span className="text-paper">{s.host}</span>: {s.counts.agents} agent{s.counts.agents === 1 ? '' : 's'} among {s.processes} processes, scanned {ago(s.scanned_at / 1000, now)}
            {health.data?.interval_secs ? `, every ${health.data.interval_secs} s` : ''}.
          </p>
          <div className="stagger mb-8 grid grid-cols-1 gap-4 md:grid-cols-3">
            <Card tone="dark">
              <div className="flex items-start justify-between">
                <p className="text-snow/60">Not confined</p>
                <IconDot tone="lime" size={40}>
                  <ShieldAlert size={18} />
                </IconDot>
              </div>
              <p className="num mt-3 font-display text-[2.4rem] leading-none font-medium">{s.counts.unconfined}</p>
              <p className="mt-2 text-sm text-snow/60">of {s.counts.agents} agents on this machine</p>
            </Card>
            <Card>
              <div className="flex items-start justify-between">
                <p className="text-quiet">Around the gateway</p>
                <IconDot tone="light" size={40}>
                  <Unplug size={18} />
                </IconDot>
              </div>
              <p className={`num mt-3 font-display text-[2.4rem] leading-none font-medium ${s.counts.bypass ? 'text-deny' : ''}`}>{s.counts.bypass}</p>
              <p className="mt-2 text-sm text-quiet">connections straight to a model API</p>
            </Card>
            <Card tone="lime">
              <div className="flex items-start justify-between">
                <p className="opacity-70">Confined by aineb-run</p>
                <span className="grid h-10 w-10 place-items-center rounded-full bg-white/70">
                  <ShieldCheck size={18} />
                </span>
              </div>
              <p className="num mt-3 font-display text-[2.4rem] leading-none font-medium">{s.counts.confined}</p>
              <p className="mt-2 text-sm opacity-70">own network namespace, seccomp, no new privileges</p>
            </Card>
          </div>
          {s.agents.length > 0 && (
            <div className="mb-6 flex flex-wrap items-center gap-3">
              <SearchBox value={q} onChange={setQ} placeholder="Find an agent, command, process or user" />
              <Chips
                label="Show"
                items={[
                  { id: 'all', label: 'All', count: s.agents.length },
                  { id: 'unconfined', label: 'Not confined', count: s.counts.unconfined },
                  { id: 'bypass', label: 'Around the gateway', count: s.agents.filter((a) => a.bypass.length).length },
                  { id: 'confined', label: 'Confined', count: s.counts.confined },
                ]}
                value={show}
                onChange={setShow}
              />
            </div>
          )}
          {s.agents.length > 0 && visible.length === 0 && <Empty title="No agent matches">Try another filter or search.</Empty>}
          {s.agents.length === 0 && <Empty title="No agents running here">The host agent looks for Claude Code, Cursor, Codex, Aider, Gemini CLI, MCP servers and agent frameworks.</Empty>}
          {unconfined.length > 0 && (
            <section className="mb-8">
              <h2 className="mb-3 font-display text-2xl font-medium">Not confined</h2>
              <ul className="stagger space-y-4">
                {unconfined.map((a) => (
                  <AgentCard key={a.pid} me={me} host={h} a={a} canStop={!!health.data?.allow_stop} onStop={() => setStopping(a)} />
                ))}
              </ul>
              {me.role === 'admin' && health.data && !health.data.allow_stop && <p className="mt-3 text-sm text-quiet">Stopping agents from the console is off on this host (allow_stop in its configuration).</p>}
            </section>
          )}
          {confined.length > 0 && (
            <section className="mb-8">
              <h2 className="mb-3 font-display text-2xl font-medium">Confined</h2>
              <ul className="stagger space-y-4">
                {confined.map((a) => (
                  <AgentCard key={a.pid} me={me} host={h} a={a} canStop={false} onStop={() => {}} />
                ))}
              </ul>
            </section>
          )}
        </>
      )}
      <section className="mb-8 max-w-[80ch]">
        <h2 className="mb-3 font-display text-2xl font-medium">What changed</h2>
        {events.data && events.data.events.length === 0 && <p className="text-sm text-quiet">Nothing yet.</p>}
        <ol className="space-y-1.5 text-sm">
          {(events.data?.events || [])
            .slice()
            .reverse()
            .slice(0, 50)
            .map((e) => {
              const a = e.data?.agent;
              return (
                <li key={e.seq} className="flex gap-4">
                  <span className="w-20 shrink-0 text-quiet">{ago(e.ts / 1000, now)}</span>
                  <span className={EVENT[e.kind]?.[1]}>{EVENT[e.kind]?.[0] || e.kind}</span>
                  <span className="min-w-0 truncate text-quiet">
                    {a ? `${a.label} (${a.pid})` : ''}
                    {e.kind === 'bypass.detected' && ` to ${e.data.service} at ${e.data.remote}`}
                    {e.kind === 'process.stopped' && `: ${e.data.reason}`}
                  </span>
                </li>
              );
            })}
        </ol>
      </section>
      {me.role === 'admin' && (
        <section className="max-w-[80ch]">
          <h2 className="font-display text-2xl font-medium">Confine agent pods in Kubernetes</h2>
          <p className="mt-1 text-sm text-quiet">aineb-run confines an agent it starts. For agents in pods, a Tetragon policy enforces in the kernel: writes only under the allowed folders, no reading secrets, no shells or network tools.</p>
          <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="Pod labels" hint="key=value, comma separated">
              <input className={inputCls} value={pol.labels} onChange={(e) => pol.setLabels(e.target.value)} />
            </Field>
            <Field label="Folders the agent may write" hint="absolute paths, comma separated">
              <input className={inputCls} value={pol.write} onChange={(e) => pol.setWrite(e.target.value)} />
            </Field>
          </div>
          <label className="mt-3 flex items-center gap-2 text-sm">
            <input type="checkbox" checked={pol.kill} onChange={(e) => pol.setKill(e.target.checked)} />
            Also end a process that keeps trying
          </label>
          <div className="mt-3">
            <Button onClick={() => pol.make(h)}>Make the policy</Button>
          </div>
          <Problem error={pol.err} />
          {pol.out && (
            <>
              {pol.out.lint?.length > 0 && <p className="mt-3 text-sm text-signal">Check: {pol.out.lint.join('; ')}</p>}
              <p className="mt-3 text-sm text-quiet">Apply it with kubectl apply -f (JSON is valid YAML).</p>
              <Copy text={JSON.stringify(pol.out.policy, null, 2)} />
            </>
          )}
        </section>
      )}
      {stopping && (
        <StopDrawer
          host={h}
          a={stopping}
          onClose={() => setStopping(null)}
          onDone={(m) => {
            setMsg(m);
            setTimeout(() => {
              scan.reload();
              events.reload();
            }, 600);
          }}
        />
      )}
    </>
  );
}
