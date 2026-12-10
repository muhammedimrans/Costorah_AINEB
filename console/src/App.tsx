import { FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import { api, ApiError, Ev, gw, Me, Pending, SignedOut } from './api.ts';
import { Button, inputCls, Problem } from './ui.tsx';
import Live from './screens/Live.tsx';
import Agents from './screens/Agents.tsx';
import People from './screens/People.tsx';
import Approvals from './screens/Approvals.tsx';
import Grants from './screens/Grants.tsx';
import Health from './screens/Health.tsx';
import Setup from './screens/Setup.tsx';
import Releases from './screens/Releases.tsx';
import Attacks from './screens/Attacks.tsx';
import Hosts from './screens/Hosts.tsx';

const SCREENS = [
  { id: 'live', label: 'Live' },
  { id: 'agents', label: 'Agents' },
  { id: 'people', label: 'People' },
  { id: 'approvals', label: 'Approvals' },
  { id: 'grants', label: 'Grants' },
  { id: 'hosts', label: 'Hosts' },
  { id: 'attacks', label: 'Attacks' },
  { id: 'releases', label: 'Releases' },
  { id: 'health', label: 'Health' },
  { id: 'setup', label: 'Setup' },
] as const;
type ScreenId = (typeof SCREENS)[number]['id'];

function useHash(): [ScreenId, (s: ScreenId) => void] {
  const read = () => (SCREENS.find((s) => `#/${s.id}` === window.location.hash)?.id || 'live') as ScreenId;
  const [s, set] = useState<ScreenId>(read);
  useEffect(() => {
    const f = () => set(read());
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  return [s, (x) => (window.location.hash = `#/${x}`)];
}

export type Conn = 'connecting' | 'live' | 'retrying';

/** Every gateway's decisions, newest first: the last few hundred from each, then live over Server-Sent Events. */
function useFeed(gateways: string[] | undefined) {
  const [events, setEvents] = useState<Ev[]>([]);
  const [conn, setConn] = useState<Record<string, Conn>>({});
  const paused = useRef(false);
  const held = useRef<Ev[]>([]);
  const [pausedView, setPausedView] = useState(false);
  useEffect(() => {
    if (!gateways?.length) return;
    const sources: EventSource[] = [];
    let alive = true;
    const add = (e: Ev[]) => {
      if (paused.current) {
        held.current = [...e, ...held.current].slice(0, 2000);
        return;
      }
      setEvents((cur) => [...e, ...cur].sort((a, b) => b.ts - a.ts || b.seq - a.seq).slice(0, 800));
    };
    for (const g of gateways) {
      setConn((c) => ({ ...c, [g]: 'connecting' }));
      api<{ events: Ev[]; last_seq: number }>('GET', gw(g, '/v1/events?limit=300'))
        .then((r) => {
          if (!alive) return;
          add(r.events.map((e) => ({ ...e, gw: g })));
          const es = new EventSource(gw(g, `/v1/events/stream?since=${r.last_seq}`));
          const on = (m: MessageEvent) => {
            try {
              add([{ ...(JSON.parse(m.data) as Ev), gw: g }]);
            } catch {
              /* ignore */
            }
          };
          es.addEventListener('request', on);
          es.addEventListener('admin', on);
          es.onopen = () => setConn((c) => ({ ...c, [g]: 'live' }));
          es.onerror = () => setConn((c) => ({ ...c, [g]: 'retrying' }));
          sources.push(es);
        })
        .catch(() => setConn((c) => ({ ...c, [g]: 'retrying' })));
    }
    return () => {
      alive = false;
      sources.forEach((s) => s.close());
    };
  }, [gateways?.join('|')]);
  const pause = (p: boolean) => {
    paused.current = p;
    setPausedView(p);
    if (!p && held.current.length) {
      const h = held.current;
      held.current = [];
      setEvents((cur) => [...h, ...cur].sort((a, b) => b.ts - a.ts || b.seq - a.seq).slice(0, 800));
    }
  };
  return { events, conn, paused: pausedView, pause };
}

const SSO_ERRORS: Record<string, string> = {
  no_role: 'Your account is not assigned to this console. Ask for the AINEB.Admin or AINEB.Viewer app role.',
  groups_overage: 'Your account is in too many groups for them to be in the token. Ask for the AINEB app role instead.',
  state: 'That sign-in was not started here, or took too long. Try again.',
  token: 'The sign-in could not be verified. Try again, or ask your administrator to check the console logs.',
  provider: 'The identity provider could not be reached, or refused the sign-in.',
};

function Login({ onDone }: { onDone: () => void }) {
  const [pw, setPw] = useState('');
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [opts, setOpts] = useState<{ sso: boolean; password: string } | null>(null);
  const [showPw, setShowPw] = useState(false);
  const ssoErr = new URLSearchParams(window.location.search).get('sso_error');
  useEffect(() => {
    api<{ sso: boolean; password: string }>('GET', '/api/auth/options').then(setOpts, () => setOpts({ sso: false, password: 'always' }));
  }, []);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      await api('POST', '/api/login', { password: pw });
      if (ssoErr) window.history.replaceState(null, '', '/');
      onDone();
    } catch (x) {
      setErr(x instanceof ApiError && x.status === 401 ? new Error('That password is not right.') : x);
    } finally {
      setBusy(false);
    }
  };
  const pwVisible = opts && (opts.password === 'always' || (opts.password === 'emergency' && showPw));
  return (
    <main className="grid min-h-screen place-items-center px-6">
      <div className="w-full max-w-sm">
        <p className="font-mono text-sm text-tether">Costorah AINEB</p>
        <h1 className="mt-1 font-display text-3xl font-semibold">Sign in to the console</h1>
        <p className="mt-2 text-quiet">See what every agent is doing, and stop or approve what it asks for.</p>
        {ssoErr && (
          <p role="alert" className="mt-5 rounded-md border border-deny/40 bg-deny/10 px-3 py-2 text-sm text-[#ffbcb7]">
            {SSO_ERRORS[ssoErr] || 'The sign-in did not work. Try again.'}
          </p>
        )}
        {opts?.sso && (
          <a href="/api/sso/start" className="mt-6 flex w-full items-center justify-center rounded-md bg-tether px-4 py-2.5 font-semibold text-ink hover:bg-[#8de6d0]">
            Sign in with your organisation account
          </a>
        )}
        {opts?.password === 'emergency' && !showPw && (
          <button className="mt-4 text-sm text-quiet underline underline-offset-4 hover:text-paper" onClick={() => setShowPw(true)}>
            Emergency access with the console password
          </button>
        )}
        {pwVisible && (
          <form onSubmit={submit} className="mt-6 space-y-4">
            {opts?.password === 'emergency' && <p className="text-sm text-signal">For when sign-in with your organisation account is not working. Every use is logged.</p>}
            <label className="block">
              <span className="mb-1 block text-sm text-quiet">Console password</span>
              <input className={inputCls} type="password" autoComplete="current-password" autoFocus value={pw} onChange={(e) => setPw(e.target.value)} />
            </label>
            <Problem error={err} />
            <Button kind={opts?.sso ? 'plain' : 'go'} type="submit" disabled={busy || !pw}>
              {busy ? 'Signing in…' : 'Sign in'}
            </Button>
          </form>
        )}
      </div>
    </main>
  );
}

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [signedOut, setSignedOut] = useState(false);
  const [screen, go] = useHash();
  const [pending, setPending] = useState<Pending[]>([]);
  const load = useCallback(() => {
    api<Me>('GET', '/api/me')
      .then((m) => {
        setMe(m);
        setSignedOut(false);
      })
      .catch((e) => e instanceof SignedOut && setSignedOut(true));
  }, []);
  useEffect(load, [load]);
  const feed = useFeed(me?.gateways);
  // the approvals badge: pending entries on every gateway
  useEffect(() => {
    if (!me) return;
    const tick = () =>
      Promise.all(
        me.gateways.map((g) =>
          api<{ approvals: Pending[] }>('GET', gw(g, '/v1/approvals?status=pending'))
            .then((r) => r.approvals.map((p) => ({ ...p, gw: g })))
            .catch((e) => (e instanceof SignedOut ? Promise.reject(e) : [])),
        ),
      )
        .then((rs) => setPending(rs.flat().sort((a, b) => b.created - a.created)))
        .catch((e) => e instanceof SignedOut && setSignedOut(true));
    tick();
    const t = setInterval(tick, 5000);
    return () => clearInterval(t);
  }, [me]);
  const onSignedOut = useCallback(() => setSignedOut(true), []);

  if (signedOut) return <Login onDone={load} />;
  if (!me) return <main className="grid min-h-screen place-items-center text-quiet">Loading…</main>;
  const live = Object.values(feed.conn).filter((c) => c === 'live').length;

  return (
    <div className="min-h-screen md:grid md:grid-cols-[210px_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-3 focus:top-3 focus:z-50 focus:rounded focus:bg-ink-2 focus:px-3 focus:py-2">
        Skip to content
      </a>
      <nav aria-label="Console" className="border-b border-line bg-ink-2 md:sticky md:top-0 md:h-screen md:border-r md:border-b-0">
        <div className="flex items-center justify-between gap-3 px-5 py-4 md:block">
          <div>
            <p className="font-display text-lg font-semibold leading-tight">AINEB</p>
            <p className="text-xs text-quiet">console</p>
          </div>
          <p className="text-xs text-quiet md:mt-4" aria-live="polite">
            <span className={`mr-1.5 inline-block h-2 w-2 rounded-full ${live === me.gateways.length ? 'bg-tether' : 'bg-signal'}`} aria-hidden />
            {live} of {me.gateways.length} gateway{me.gateways.length === 1 ? '' : 's'} live
          </p>
        </div>
        <ul className="flex gap-1 overflow-x-auto px-3 pb-3 md:block md:space-y-0.5 md:px-3">
          {SCREENS.map((s) => (
            <li key={s.id}>
              <a
                href={`#/${s.id}`}
                aria-current={screen === s.id ? 'page' : undefined}
                className={`flex items-center justify-between gap-3 whitespace-nowrap rounded-md px-3 py-2 text-[0.95rem] ${screen === s.id ? 'bg-ink-3 text-paper' : 'text-quiet hover:bg-ink-3/60 hover:text-paper'}`}
              >
                {s.label}
                {s.id === 'approvals' && pending.length > 0 && <span className="rounded-full bg-signal px-2 text-xs font-semibold text-ink">{pending.length}</span>}
              </a>
            </li>
          ))}
        </ul>
        <div className="hidden px-5 py-4 text-sm text-quiet md:absolute md:bottom-0 md:block">
          <p className="break-all text-paper">{me.user}</p>
          <p>{me.role === 'admin' ? 'administrator' : 'read-only'}</p>
          <Button kind="quiet" onClick={() => api('POST', '/api/logout').finally(() => setSignedOut(true))}>
            Sign out
          </Button>
        </div>
      </nav>
      <main id="main" className="min-w-0 px-5 py-7 md:px-10">
        {me.emergency && (
          <p role="status" className="mb-6 rounded-md border border-signal/50 bg-signal/10 px-4 py-2.5 text-sm">
            You are signed in with the emergency password. This is logged. Use your organisation account when it works again.
          </p>
        )}
        {screen === 'live' && <Live me={me} feed={feed} go={go} waiting={pending} />}
        {screen === 'agents' && <Agents me={me} onSignedOut={onSignedOut} />}
        {screen === 'people' && <People me={me} onSignedOut={onSignedOut} />}
        {screen === 'approvals' && <Approvals me={me} onSignedOut={onSignedOut} />}
        {screen === 'grants' && <Grants me={me} onSignedOut={onSignedOut} />}
        {screen === 'hosts' && <Hosts me={me} onSignedOut={onSignedOut} />}
        {screen === 'attacks' && <Attacks me={me} onSignedOut={onSignedOut} />}
        {screen === 'releases' && <Releases me={me} onSignedOut={onSignedOut} />}
        {screen === 'health' && <Health me={me} onSignedOut={onSignedOut} />}
        {screen === 'setup' && <Setup me={me} onSignedOut={onSignedOut} />}
      </main>
    </div>
  );
}
