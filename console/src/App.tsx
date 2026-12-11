import { FormEvent, ReactNode, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Activity, ArrowLeftRight, Bell, Bot, ChevronDown, ChevronLeft, ChevronRight, Crosshair, FolderKanban, HeartPulse, History, Inbox, Keyboard, KeyRound, LayoutGrid, Laptop, LogOut, Moon, Network, ScrollText, Search, Settings, ShieldCheck, Sun, Users, Wand2 } from 'lucide-react';
import { api, ApiError, Ev, gw, Me, Pending, SignedOut } from './api.ts';
import { Avatar, Button, buttonCls, inputCls, Problem } from './ui.tsx';
import Overview, { OverviewData } from './screens/Overview.tsx';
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
import Traffic from './screens/Traffic.tsx';
import MapScreen from './screens/Map.tsx';
import Audit from './screens/Audit.tsx';
import Projects, { Project } from './screens/Projects.tsx';

const NAV = [
  {
    section: 'Monitor',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutGrid },
      { id: 'live', label: 'Live', icon: Activity },
      { id: 'traffic', label: 'Traffic', icon: ArrowLeftRight },
      { id: 'agents', label: 'Agents', icon: Bot },
      { id: 'people', label: 'People', icon: Users },
      { id: 'hosts', label: 'Hosts', icon: Laptop },
      { id: 'map', label: 'Map', icon: Network },
    ],
  },
  {
    section: 'Control',
    items: [
      { id: 'projects', label: 'Projects', icon: FolderKanban },
      { id: 'approvals', label: 'Approvals', icon: Inbox },
      { id: 'grants', label: 'Grants', icon: KeyRound },
      { id: 'releases', label: 'Releases', icon: History },
      { id: 'attacks', label: 'Attacks', icon: Crosshair },
      { id: 'audit', label: 'Audit log', icon: ScrollText },
    ],
  },
  {
    section: 'System',
    items: [
      { id: 'health', label: 'Health', icon: HeartPulse },
      { id: 'setup', label: 'Setup', icon: Wand2 },
    ],
  },
] as const;
export type ScreenId = (typeof NAV)[number]['items'][number]['id'];
const SCREENS: ReadonlyArray<{ id: ScreenId; label: string; icon: (typeof NAV)[number]['items'][number]['icon'] }> = NAV.flatMap((s) => [...s.items]);

export type Params = Record<string, string>;
export type Go = (s: ScreenId, p?: string | Params) => void;
function readHash(): { id: ScreenId; q: string; params: Params } {
  const m = /^#\/([a-z]+)(?:\?(.*))?$/.exec(window.location.hash);
  const id = (SCREENS.find((s) => s.id === m?.[1])?.id || 'overview') as ScreenId;
  const params: Params = Object.fromEntries(new URLSearchParams(m?.[2] || ''));
  return { id, q: params.q || '', params };
}

/** The screen in the address, and the one on show: when it changes, the old page fades out first. */
function useScreen(): [ScreenId, ScreenId, boolean, string, Go, Params] {
  const [target, setTarget] = useState(readHash);
  const [shown, setShown] = useState<ScreenId>(target.id);
  const [leaving, setLeaving] = useState(false);
  useEffect(() => {
    const f = () => setTarget(readHash());
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  useEffect(() => {
    if (target.id === shown) return;
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return setShown(target.id);
    setLeaving(true);
    const t = setTimeout(() => {
      setShown(target.id);
      setLeaving(false);
      window.scrollTo({ top: 0 });
    }, 140);
    return () => clearTimeout(t);
  }, [target.id, shown]);
  const go = useCallback<Go>((x, p) => {
    const params = typeof p === 'string' ? (p ? { q: p } : {}) : p || {};
    const qs = new URLSearchParams(params).toString();
    window.location.hash = `#/${x}${qs ? `?${qs}` : ''}`;
  }, []);
  return [target.id, shown, leaving, target.q, go, target.params];
}

function useTheme(): ['light' | 'dark', () => void] {
  const [t, setT] = useState<'light' | 'dark'>(() => {
    try {
      return (localStorage.getItem('aineb-theme') as 'light' | 'dark') || 'light';
    } catch {
      return 'light';
    }
  });
  useEffect(() => {
    document.documentElement.dataset.theme = t;
    try {
      localStorage.setItem('aineb-theme', t);
    } catch {
      /* storage not available */
    }
  }, [t]);
  return [t, () => setT((x) => (x === 'light' ? 'dark' : 'light'))];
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
export type Feed = ReturnType<typeof useFeed>;

// ------------------------------------------------------------------ sign-in

const SSO_ERRORS: Record<string, string> = {
  no_role: 'Your account is not assigned to this console. Ask for the AINEB.Admin or AINEB.Viewer app role.',
  groups_overage: 'Your account is in too many groups for them to be in the token. Ask for the AINEB app role instead.',
  state: 'That sign-in was not started here, or took too long. Try again.',
  token: 'The sign-in could not be verified. Try again, or ask your administrator to check the console logs.',
  provider: 'The identity provider could not be reached, or refused the sign-in.',
};

function Logo({ small }: { small?: boolean }) {
  return (
    <span className="flex items-center gap-3">
      <span aria-hidden className="grid h-11 w-11 shrink-0 place-items-center rounded-[14px] bg-coal">
        <ShieldCheck size={22} className="text-lime" strokeWidth={2.2} />
      </span>
      {!small && (
        <span className="leading-tight">
          <span className="block font-display text-[1.45rem] font-semibold tracking-[-0.02em]">AINEB</span>
          <span className="block text-xs text-quiet">Costorah agent gateway</span>
        </span>
      )}
    </span>
  );
}

function Login({ onDone }: { onDone: () => void }) {
  const [pw, setPw] = useState('');
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [opts, setOpts] = useState<{ sso: boolean; password: string } | null>(null);
  const [showPw, setShowPw] = useState(false);
  const ssoErr = new URLSearchParams(window.location.search).get('sso_error');
  useTheme();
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
    <main className="grid min-h-screen place-items-center p-4 md:p-8">
      <div className="page grid grid-cols-1 w-full max-w-[1080px] gap-4 md:grid-cols-[1fr_1.05fr]">
        <section className="panel flex flex-col justify-between p-8 md:p-11">
          <Logo />
          <div className="mt-12">
            <h1 className="font-display text-[2.7rem] leading-[1.04] font-medium tracking-[-0.03em]">
              <span className="title-mask">
                <span>Sign in to the console</span>
              </span>
            </h1>
            <p className="mt-3 max-w-[42ch] text-[1.05rem] text-quiet">See what every agent is doing, and stop or approve what it asks for.</p>
            {ssoErr && (
              <p role="alert" className="mt-6 rounded-2xl bg-deny/10 px-4 py-3 text-sm text-deny">
                {SSO_ERRORS[ssoErr] || 'The sign-in did not work. Try again.'}
              </p>
            )}
            {opts?.sso && (
              <a href="/api/sso/start" className={`${buttonCls('go', 'lg')} mt-8 w-full py-3.5!`}>
                <KeyRound size={18} aria-hidden />
                Sign in with your organisation account
              </a>
            )}
            {opts?.sso && <p className="mt-3 text-center text-sm text-dim">Microsoft Entra ID, Okta or another OpenID Connect provider</p>}
            {opts?.password === 'emergency' && !showPw && (
              <div className="mt-6 text-center">
                <button className="text-sm text-quiet underline underline-offset-4 hover:text-paper" onClick={() => setShowPw(true)}>
                  Emergency access with the console password
                </button>
              </div>
            )}
            {pwVisible && (
              <form onSubmit={submit} className="mt-8 space-y-4">
                {opts?.password === 'emergency' && <p className="rounded-2xl bg-orange/15 px-4 py-3 text-sm text-signal">For when sign-in with your organisation account is not working. Every use is logged.</p>}
                <label className="block">
                  <span className="mb-1.5 block text-sm text-quiet">Console password</span>
                  <input className={`${inputCls} py-3!`} type="password" autoComplete="current-password" autoFocus value={pw} onChange={(e) => setPw(e.target.value)} />
                </label>
                <Problem error={err} />
                <Button kind={opts?.sso ? 'plain' : 'go'} type="submit" size="lg" disabled={busy || !pw}>
                  {busy ? 'Signing in…' : 'Sign in'}
                </Button>
              </form>
            )}
          </div>
          <p className="mt-12 text-sm text-dim">Read-only and administrator access come from your app role or group.</p>
        </section>
        <section className="panel-glow relative hidden overflow-hidden p-11 md:flex md:flex-col md:justify-end" aria-hidden>
          <div className="absolute top-10 right-10 left-10 flex flex-col gap-3">
            {[
              ['Allowed', 'research-bot for priya', 'GET /files/q3-report'],
              ['Held for approval', 'ledger-agent for sam', 'POST /pay'],
              ['Refused', 'unknown key', 'GET /files/payroll'],
            ].map(([d, who, req], i) => (
              <div key={d} className="flex items-center justify-between gap-4 rounded-2xl bg-white/55 px-5 py-3.5 backdrop-blur-sm" style={{ marginLeft: i * 28 }}>
                <span>
                  <span className="block font-medium">{who}</span>
                  <span className="mono text-sm opacity-70">{req}</span>
                </span>
                <span className={`rounded-full px-3 py-1 text-sm font-medium ${i === 0 ? 'bg-coal text-lime' : i === 1 ? 'bg-white text-coal' : 'bg-coal text-white'}`}>{d}</span>
              </div>
            ))}
          </div>
          <p className="font-display text-[2rem] leading-[1.1] font-medium tracking-[-0.02em]">Every agent request, tied to the person it acts for.</p>
          <p className="mt-3 max-w-[40ch] opacity-75">Checked on every call, held when a person must decide, stopped everywhere in a heartbeat.</p>
        </section>
      </div>
    </main>
  );
}

// ------------------------------------------------------------------ the shell

function Sidebar({ screen, collapsed, setCollapsed, badges, me, feed, overview, shows }: { screen: ScreenId; collapsed: boolean; setCollapsed: (c: boolean) => void; badges: Partial<Record<ScreenId, number>>; me: Me; feed: Feed; overview: OverviewData | null; shows: (s: ScreenId) => boolean }) {
  const projectOnly = me.role === 'project';
  const list = useRef<HTMLDivElement>(null);
  const [pill, setPill] = useState<{ top: number; h: number } | null>(null);
  useLayoutEffect(() => {
    const place = () => {
      const a = list.current?.querySelector<HTMLElement>(`[data-nav="${screen}"]`);
      if (a && list.current) setPill({ top: a.getBoundingClientRect().top - list.current.getBoundingClientRect().top + list.current.scrollTop, h: a.offsetHeight });
    };
    place();
    const t = setTimeout(place, 280); // after the width transition when the menu is collapsed or expanded
    window.addEventListener('resize', place);
    return () => {
      clearTimeout(t);
      window.removeEventListener('resize', place);
    };
  }, [screen, collapsed]);
  const live = Object.values(feed.conn).filter((c) => c === 'live').length;
  const n = me.gateways.length;
  const last = overview?.attack?.status === 200 ? overview.attack.body.last : null;
  return (
    <nav aria-label="Console" className={`panel sticky top-3 m-3 mr-0 hidden h-[calc(100vh-1.5rem)] shrink-0 flex-col p-4 lg:flex ${collapsed ? 'w-[88px]' : 'w-[272px]'}`} style={{ transition: 'width 260ms cubic-bezier(.3,.7,.2,1)' }}>
      <div className="flex items-center justify-between gap-2 px-1 pt-1">
        <Logo small={collapsed} />
        {!collapsed && (
          <button aria-label="Collapse the menu" onClick={() => setCollapsed(true)} className="grid h-9 w-9 place-items-center rounded-full text-quiet hover:bg-ink-3 hover:text-paper">
            <ChevronLeft size={18} />
          </button>
        )}
      </div>
      {collapsed && (
        <button aria-label="Expand the menu" onClick={() => setCollapsed(false)} className="mx-auto mt-3 grid h-9 w-9 place-items-center rounded-full text-quiet hover:bg-ink-3 hover:text-paper">
          <ChevronRight size={18} />
        </button>
      )}
      {!collapsed && !projectOnly && (
        <a href="#/health" className="mt-5 flex items-center gap-3 rounded-2xl bg-ink-3/80 px-3 py-2.5 hover:bg-ink-3">
          <span className="grid h-10 w-10 place-items-center rounded-xl bg-coal text-xs font-semibold text-snow">{(me.gateways[0] || 'GW').slice(0, 2).toUpperCase()}</span>
          <span className="min-w-0 flex-1 leading-tight">
            <span className="block truncate font-medium">{me.gateways[0]}</span>
            <span className="block truncate text-sm text-quiet">
              {n} gateway{n === 1 ? '' : 's'}
              {me.idsvc ? ', identity service' : ''}
            </span>
          </span>
          <ChevronRight size={16} className="text-quiet" />
        </a>
      )}
      <div ref={list} className="relative mt-4 flex-1 overflow-y-auto pr-0.5">
        {pill && <span aria-hidden className="nav-pill absolute top-0 right-0 left-0 rounded-full bg-lime" style={{ transform: `translateY(${pill.top}px)`, height: pill.h }} />}
        {NAV.map((s) => ({ ...s, items: s.items.filter((it) => shows(it.id)) })).filter((s) => s.items.length > 0).map((s) => (
          <div key={s.section} className="relative">
            {!collapsed ? <p className="mt-2.5 mb-0.5 px-4 text-[0.7rem] font-medium tracking-[0.14em] text-dim uppercase">{s.section}</p> : <div className="my-3 border-t border-line" />}
            <ul>
              {s.items.map((it) => {
                const on = it.id === screen;
                const b = badges[it.id];
                const Icon = it.icon;
                return (
                  <li key={it.id}>
                    <a
                      href={`#/${it.id}`}
                      data-nav={it.id}
                      aria-current={on ? 'page' : undefined}
                      title={collapsed ? it.label : undefined}
                      className={`relative flex items-center gap-3.5 rounded-full py-[6px] text-[0.96rem] transition-colors duration-300 ${collapsed ? 'justify-center px-0' : 'px-4'} ${on ? 'text-coal' : 'text-paper/80 hover:text-paper'}`}
                    >
                      <Icon size={19} strokeWidth={on ? 2.2 : 1.8} aria-hidden />
                      {collapsed ? <span className="sr-only">{it.label}</span> : <span className="flex-1">{it.label}</span>}
                      {!!b && <span className={`grid h-[22px] min-w-[22px] place-items-center rounded-full px-1.5 text-[0.72rem] font-semibold ${collapsed ? 'absolute top-0.5 right-3' : ''} ${on ? 'bg-coal text-snow' : 'bg-orange text-white'}`}>{b}</span>}
                    </a>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </div>
      {!collapsed && !projectOnly && (
        <a href="#/health" className="panel-dark mt-3 block p-4 hover:brightness-110 [@media(max-height:1000px)]:hidden">
          <span className="flex items-center justify-between text-sm text-snow/60">
            <span>Gateways</span>
            <span>{live === n ? 'all live' : 'reconnecting'}</span>
          </span>
          <span className="num mt-1 block font-display text-[1.7rem] font-medium">
            {live} of {n} live
          </span>
          <span className="mt-2 block h-1.5 overflow-hidden rounded-full bg-white/15">
            <span className="block h-full rounded-full bg-lime" style={{ width: `${n ? (100 * live) / n : 0}%`, transition: 'width 500ms' }} />
          </span>
          <span className="mt-2 block text-sm text-snow/60">{last ? (last.control_ok && !last.alerts.length ? `Last attack round: all ${last.denied} refused` : 'Last attack round needs a look') : 'Every request checked'}</span>
        </a>
      )}
    </nav>
  );
}

function Palette({ open, onClose, go, feed, shows }: { open: boolean; onClose: () => void; go: Go; feed: Feed; shows: (s: ScreenId) => boolean }) {
  const [q, setQ] = useState('');
  const [i, setI] = useState(0);
  const items = useMemo(() => {
    const ql = q.trim().toLowerCase();
    const pages = SCREENS.filter((s) => shows(s.id) && (!ql || s.label.toLowerCase().includes(ql))).map((s) => ({ key: `p-${s.id}`, label: s.label, hint: 'Page', run: () => go(s.id) }));
    const seen = new Map<string, { label: string; hint: string; run: () => void; key: string }>();
    if (ql)
      for (const e of feed.events) {
        if (e.kind !== 'request') continue;
        for (const [v, kind] of [
          [e.agent, 'Agent'],
          [e.human, 'Person'],
        ] as const)
          if (v && v.toLowerCase().includes(ql) && !seen.has(v)) seen.set(v, { key: `${kind}-${v}`, label: v, hint: kind, run: () => go(kind === 'Agent' ? 'agents' : 'people', v) });
        if (seen.size > 8) break;
      }
    return [...pages, ...seen.values()].slice(0, 12);
  }, [q, feed.events, go, shows]);
  useEffect(() => {
    if (open) {
      setQ('');
      setI(0);
    }
  }, [open]);
  if (!open) return null;
  const pick = (n: number) => {
    items[n]?.run();
    onClose();
  };
  return (
    <div className="fade-in fixed inset-0 z-50 flex items-start justify-center bg-coal/25 p-4 pt-[12vh] backdrop-blur-[2px]" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label="Search" className="sheet panel w-full max-w-[620px] overflow-hidden shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <label className="flex items-center gap-3 border-b border-line px-5 py-4">
          <Search size={19} className="text-quiet" aria-hidden />
          <input
            autoFocus
            aria-label="Search pages, agents and people"
            className="w-full bg-transparent text-lg placeholder:text-dim focus:outline-none"
            placeholder="Search pages, agents and people"
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setI(0);
            }}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') setI((x) => Math.min(items.length - 1, x + 1));
              else if (e.key === 'ArrowUp') setI((x) => Math.max(0, x - 1));
              else if (e.key === 'Enter') pick(i);
              else if (e.key === 'Escape') onClose();
            }}
          />
        </label>
        <ul className="max-h-[50vh] overflow-y-auto p-2">
          {items.length === 0 && <li className="px-4 py-6 text-center text-quiet">Nothing matches.</li>}
          {items.map((x, n) => (
            <li key={x.key}>
              <button onMouseEnter={() => setI(n)} onClick={() => pick(n)} className={`flex w-full items-center justify-between gap-4 rounded-xl px-4 py-2.5 text-left ${n === i ? 'bg-ink-3' : ''}`}>
                <span className={x.hint === 'Page' ? '' : 'mono text-sm break-all'}>{x.label}</span>
                <span className="text-sm text-dim">{x.hint}</span>
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

function IconButton({ label, onClick, children, dot }: { label: string; onClick: () => void; children: ReactNode; dot?: boolean }) {
  return (
    <button aria-label={label} title={label} onClick={onClick} className="panel relative grid h-12 w-12 place-items-center rounded-full! text-paper transition hover:-translate-y-px">
      {children}
      {dot && <span aria-hidden className="absolute top-2.5 right-3 h-2 w-2 rounded-full bg-orange ring-2 ring-ink-2" />}
    </button>
  );
}

function UserMenu({ me, onSignOut, onHelp, theme, onTheme }: { me: Me; onSignOut: () => void; onHelp: () => void; theme: string; onTheme: () => void }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const f = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    const k = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('mousedown', f);
    window.addEventListener('keydown', k);
    return () => {
      document.removeEventListener('mousedown', f);
      window.removeEventListener('keydown', k);
    };
  }, [open]);
  return (
    <div ref={ref} className="relative">
      <button aria-haspopup="menu" aria-expanded={open} aria-label="Your account" onClick={() => setOpen(!open)} className="panel flex h-12 items-center gap-2.5 rounded-full! py-1.5 pr-1.5 pl-1.5 hover:-translate-y-px sm:pr-4">
        <Avatar name={me.user} size={38} />
        <span className="hidden max-w-[12rem] truncate font-medium sm:block">{me.user.split('@')[0]}</span>
        <ChevronDown size={16} className="hidden text-quiet sm:block" />
      </button>
      {open && (
        <div role="menu" className="sheet panel absolute right-0 z-30 mt-2 w-72 max-w-[calc(100vw-2rem)] p-2 shadow-xl">
          <div className="px-3 py-2.5">
            <p className="font-medium break-all">{me.user}</p>
            <p className="text-sm text-quiet">
              {me.role === 'admin' ? 'administrator' : me.role === 'project' ? 'projects you belong to' : 'read-only'}, signed in with {me.via === 'sso' ? 'your organisation account' : 'a console password'}
            </p>
          </div>
          <button
            role="menuitem"
            onClick={() => {
              setOpen(false);
              onHelp();
            }}
            className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2.5 text-left hover:bg-ink-3"
          >
            <Keyboard size={17} aria-hidden />
            Keyboard shortcuts
          </button>
          {/* small screens: the theme switch lives here instead of the top bar */}
          <button
            role="menuitem"
            onClick={() => {
              setOpen(false);
              onTheme();
            }}
            className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2.5 text-left hover:bg-ink-3 sm:hidden"
          >
            {theme === 'light' ? <Moon size={17} aria-hidden /> : <Sun size={17} aria-hidden />}
            {theme === 'light' ? 'Dark theme' : 'Light theme'}
          </button>
          <button role="menuitem" onClick={onSignOut} className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2.5 text-left hover:bg-ink-3">
            <LogOut size={17} aria-hidden />
            Sign out
          </button>
        </div>
      )}
    </div>
  );
}

const KEYS: Array<[string, ScreenId]> = [
  ['o', 'overview'], ['l', 'live'], ['t', 'traffic'], ['a', 'agents'], ['p', 'people'], ['h', 'hosts'], ['m', 'map'],
  ['j', 'projects'], ['v', 'approvals'], ['g', 'grants'], ['r', 'releases'], ['k', 'attacks'], ['u', 'audit'], ['e', 'health'], ['s', 'setup'],
];

function Shortcuts({ open, onClose, shows }: { open: boolean; onClose: () => void; shows: (s: ScreenId) => boolean }) {
  useEffect(() => {
    if (!open) return;
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [open, onClose]);
  if (!open) return null;
  const row = (k: ReactNode, what: string) => (
    <li className="flex items-center justify-between gap-4 py-1.5">
      <span>{what}</span>
      <span className="flex gap-1">{k}</span>
    </li>
  );
  const kbd = (x: string) => <kbd key={x} className="min-w-7 rounded-lg bg-ink-3 px-2 py-0.5 text-center text-sm">{x}</kbd>;
  return (
    <div className="fade-in fixed inset-0 z-50 grid place-items-center bg-coal/25 p-4 backdrop-blur-[2px]" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label="Keyboard shortcuts" className="sheet panel max-h-[85vh] w-full max-w-[560px] overflow-y-auto p-7 shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <h2 className="mb-4 font-display text-2xl font-medium">Keyboard shortcuts</h2>
        <ul className="divide-y divide-line/60 text-sm">
          {row([kbd('⌘'), kbd('K')], 'Search pages, agents and people')}
          {row([kbd('?')], 'Show this list')}
          {row([kbd('Esc')], 'Close a panel or dialog')}
          {KEYS.filter(([, id]) => shows(id)).map(([k, id]) => row([kbd('g'), kbd(k)], `Go to ${SCREENS.find((x) => x.id === id)!.label}`))}
        </ul>
        <div className="mt-5">
          <Button onClick={onClose}>Close</Button>
        </div>
      </div>
    </div>
  );
}

interface Note {
  key: string;
  tone: 'warn' | 'bad' | 'info';
  text: string;
  to: ScreenId;
  params?: Params;
}
function readSeen(): string[] {
  try {
    return JSON.parse(localStorage.getItem('aineb-seen') || '[]');
  } catch {
    return [];
  }
}
/** The bell: what needs a person, gathered from every service the console knows. */
function Notifications({ notes, go }: { notes: Note[]; go: Go }) {
  const [open, setOpen] = useState(false);
  const [seen, setSeen] = useState<string[]>(readSeen);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const f = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    const k = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('mousedown', f);
    window.addEventListener('keydown', k);
    return () => {
      document.removeEventListener('mousedown', f);
      window.removeEventListener('keydown', k);
    };
  }, [open]);
  const unread = notes.filter((n) => !seen.includes(n.key)).length;
  const markAll = () => {
    const s = [...new Set([...seen, ...notes.map((n) => n.key)])].slice(-500);
    setSeen(s);
    try {
      localStorage.setItem('aineb-seen', JSON.stringify(s));
    } catch {
      /* storage not available */
    }
  };
  return (
    <div ref={ref} className="relative">
      <button aria-label={`Notifications${unread ? `, ${unread} new` : ''}`} title="Notifications" aria-haspopup="dialog" aria-expanded={open} onClick={() => setOpen(!open)} className="panel relative grid h-12 w-12 place-items-center rounded-full! text-paper transition hover:-translate-y-px">
        <Bell size={19} aria-hidden />
        {unread > 0 && <span aria-hidden className="absolute -top-0.5 -right-0.5 grid h-5 min-w-5 place-items-center rounded-full bg-orange px-1 text-[0.7rem] font-semibold text-white ring-2 ring-ink">{unread}</span>}
      </button>
      {open && (
        <div role="dialog" aria-label="Notifications" className="sheet panel absolute right-0 z-30 mt-2 w-[380px] max-w-[calc(100vw-2rem)] p-2 shadow-xl">
          <div className="flex items-center justify-between px-3 pt-2 pb-1">
            <p className="font-display text-lg font-medium">Notifications</p>
            {unread > 0 && (
              <button onClick={markAll} className="text-sm text-quiet underline underline-offset-4 hover:text-paper">
                Mark all as read
              </button>
            )}
          </div>
          {notes.length === 0 ? (
            <p className="px-3 py-6 text-center text-sm text-quiet">Nothing needs a person right now.</p>
          ) : (
            <ul className="max-h-[60vh] overflow-y-auto">
              {notes.map((n) => (
                <li key={n.key}>
                  <button
                    onClick={() => {
                      setOpen(false);
                      go(n.to, n.params);
                    }}
                    className="flex w-full items-start gap-3 rounded-xl px-3 py-2.5 text-left hover:bg-ink-3"
                  >
                    <span aria-hidden className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${n.tone === 'bad' ? 'bg-deny' : n.tone === 'warn' ? 'bg-orange' : 'bg-olive'} ${seen.includes(n.key) ? 'opacity-30' : ''}`} />
                    <span className={`text-sm ${seen.includes(n.key) ? 'text-quiet' : ''}`}>{n.text}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

/** v2: the projects you belong to, one click away from any screen. */
function ProjectSwitcher({ go, current, onSignedOut }: { go: Go; current?: string; onSignedOut: () => void }) {
  const [open, setOpen] = useState(false);
  const [list, setList] = useState<Project[] | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    api<{ projects: Project[] }>('GET', '/api/projects').then(
      (r) => setList(r.projects.filter((p) => p.state === 'active' || p.state === 'archived')),
      (e) => (e instanceof SignedOut ? onSignedOut() : setList([])),
    );
  }, [open, current, onSignedOut]);
  useEffect(() => {
    if (!open) return;
    const f = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    const k = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('mousedown', f);
    window.addEventListener('keydown', k);
    return () => {
      document.removeEventListener('mousedown', f);
      window.removeEventListener('keydown', k);
    };
  }, [open]);
  const cur = list?.find((p) => p.id === current);
  const pick = (p?: string) => {
    setOpen(false);
    go('projects', p ? { p } : undefined);
  };
  return (
    <div ref={ref} className="relative">
      <button aria-haspopup="menu" aria-expanded={open} aria-label={cur ? `Project: ${cur.name}. Switch project` : 'Switch project'} onClick={() => setOpen(!open)} className="panel flex h-12 items-center gap-2.5 rounded-full! px-3.5 hover:-translate-y-px sm:px-4">
        <FolderKanban size={18} aria-hidden />
        <span className="hidden max-w-[11rem] truncate font-medium md:block">{cur ? cur.name : 'Projects'}</span>
        <ChevronDown size={16} className="hidden text-quiet md:block" />
      </button>
      {open && (
        <div role="menu" className="sheet panel absolute right-0 z-30 mt-2 w-80 max-w-[calc(100vw-2rem)] p-2 shadow-xl">
          <p className="px-3 pt-2 pb-1 text-sm text-quiet">Your projects</p>
          <ul className="max-h-[50vh] overflow-y-auto">
            {list?.length === 0 && <li className="px-3 py-3 text-sm text-quiet">You aren't part of any project yet.</li>}
            {list?.map((p) => (
              <li key={p.id}>
                <button role="menuitem" onClick={() => pick(p.id)} aria-current={p.id === current ? 'true' : undefined} className={`flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-left hover:bg-ink-3 ${p.id === current ? 'bg-ink-3' : ''}`}>
                  <span className="min-w-0">
                    <span className="block truncate font-medium">{p.name}</span>
                    <span className="block truncate text-xs text-quiet">{p.state === 'archived' ? 'Archived' : p.changes_waiting ? `${p.changes_waiting} change${p.changes_waiting === 1 ? '' : 's'} waiting` : p.id}</span>
                  </span>
                  {p.changes_waiting > 0 && <span aria-hidden className="h-2 w-2 shrink-0 rounded-full bg-orange" />}
                </button>
              </li>
            ))}
          </ul>
          <button role="menuitem" onClick={() => pick()} className="mt-1 flex w-full items-center gap-2.5 rounded-xl border-t border-line px-3 py-2.5 text-left hover:bg-ink-3">
            All projects and requests
          </button>
        </div>
      )}
    </div>
  );
}

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [signedOut, setSignedOut] = useState(false);
  const [target, screen, leaving, query, go, params] = useScreen();
  const [help, setHelp] = useState(false);
  const [theme, toggleTheme] = useTheme();
  const [pending, setPending] = useState<Pending[]>([]);
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [collapsed, setCollapsed] = useState(false);
  const [palette, setPalette] = useState(false);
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
  // pending approvals on every gateway (the badge and the alert), and the overview of every service
  useEffect(() => {
    if (!me || me.role === 'project') return;
    const tick = () => {
      Promise.all(
        me.gateways.map((g) =>
          api<{ approvals: Pending[] }>('GET', gw(g, '/v1/approvals?status=pending'))
            .then((r) => r.approvals.map((p) => ({ ...p, gw: g })))
            .catch((e) => (e instanceof SignedOut ? Promise.reject(e) : [])),
        ),
      )
        .then((rs) => setPending(rs.flat().sort((a, b) => b.created - a.created)))
        .catch((e) => e instanceof SignedOut && setSignedOut(true));
      api<OverviewData>('GET', '/api/overview').then(setOverview, (e) => e instanceof SignedOut && setSignedOut(true));
    };
    tick();
    const t = setInterval(tick, 5000);
    return () => clearInterval(t);
  }, [me]);
  useEffect(() => {
    let gPressed = 0;
    const k = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPalette((p) => !p);
        return;
      }
      const el = e.target as HTMLElement;
      if (e.metaKey || e.ctrlKey || e.altKey || ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName) || el.isContentEditable) return;
      if (e.key === '?') return setHelp((h) => !h);
      if (e.key === 'g') {
        gPressed = Date.now();
        return;
      }
      if (Date.now() - gPressed < 1200) {
        const t = KEYS.find(([key]) => key === e.key);
        gPressed = 0;
        if (t && showsRef.current(t[1])) go(t[1]);
      }
    };
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [go]);
  const onSignedOut = useCallback(() => setSignedOut(true), []);
  // a project-only sign-in sees the Projects screen alone; the screen is there only when the console talks to aineb-projects
  const shows = useCallback((s: ScreenId) => (me?.role === 'project' ? s === 'projects' : s !== 'projects' || !!me?.projects), [me?.role, me?.projects]);
  const showsRef = useRef(shows);
  showsRef.current = shows;
  useEffect(() => {
    if (me && !shows(target)) go(me.role === 'project' ? 'projects' : 'overview');
  }, [me, target, shows, go]);
  // small screens: keep the current page's tab in view in the scrolling menu row
  const menuRow = useRef<HTMLElement>(null);
  useEffect(() => {
    const row = menuRow.current;
    const cur = row?.querySelector<HTMLElement>('[aria-current="page"]');
    if (row && cur) row.scrollTo({ left: cur.offsetLeft - (row.clientWidth - cur.offsetWidth) / 2, behavior: 'smooth' });
  }, [target, me]);
  const signOut = () => api('POST', '/api/logout').finally(() => setSignedOut(true));

  if (signedOut) return <Login onDone={load} />;
  if (!me) return <main className="grid min-h-screen place-items-center text-quiet">Loading…</main>;
  const unconfined = (overview?.hosts || []).reduce((n, h) => n + (h.status === 200 ? h.body.counts?.unconfined || 0 : 0), 0);
  const notLive = me.gateways.filter((g) => feed.conn[g] && feed.conn[g] !== 'live');
  const badges: Partial<Record<ScreenId, number>> = { approvals: pending.length, hosts: unconfined };
  const notes: Note[] = [
    ...pending.map((p): Note => ({ key: `held-${p.id}`, tone: 'warn', text: `${p.agent.split('/').pop()} for ${p.human.split(':').pop()} wants ${p.method} ${p.path}: waiting for a person`, to: 'approvals' })),
    ...(overview?.gateways || []).filter((g) => g.status !== 200 || g.body?.status === 'fenced').map((g): Note => ({ key: `gw-${g.name}-${g.status}-${g.body?.status}`, tone: 'bad', text: g.status !== 200 ? `Gateway ${g.name} is not answering` : `Gateway ${g.name} is cut off from the revocation authority and refuses everything`, to: 'health' })),
    ...(overview?.attack?.status === 200 && overview.attack.body.last && (!overview.attack.body.last.control_ok || overview.attack.body.last.alerts.length)
      ? [{ key: `atk-${overview.attack.body.last.id}`, tone: 'bad' as const, text: `Attack round #${overview.attack.body.last.id}: ${overview.attack.body.last.control_ok ? `${overview.attack.body.last.alerts.length} attacks got through` : 'the normal request failed'}`, to: 'attacks' as ScreenId }]
      : []),
    ...(overview?.hosts || []).filter((h) => h.status === 200 && (h.body.counts?.bypass || h.body.counts?.unconfined)).map((h): Note => ({ key: `host-${h.name}-${h.body.counts.unconfined}-${h.body.counts.bypass}`, tone: h.body.counts.bypass ? 'bad' : 'warn', text: `${h.name}: ${h.body.counts.unconfined} agents not confined${h.body.counts.bypass ? `, ${h.body.counts.bypass} connections around the gateway` : ''}`, to: 'hosts' })),
    ...feed.events.filter((e) => e.kind === 'admin').slice(0, 8).map((e): Note => ({ key: `adm-${e.gw}-${e.seq}`, tone: 'info', text: `${e.decision.replace(/[._]/g, ' ')} by ${e.actor || 'an administrator'}${e.agent ? `: ${e.agent}` : ''}`, to: 'audit' })),
  ];
  const alert = pending.length
    ? { text: `${pending.length} waiting for you`, to: 'approvals' as ScreenId }
    : notLive.length && Object.keys(feed.conn).length === me.gateways.length
      ? { text: `${notLive.length} gateway${notLive.length === 1 ? '' : 's'} reconnecting`, to: 'health' as ScreenId }
      : null;

  return (
    <div className="flex min-h-screen">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:top-3 focus:left-3 focus:z-50 focus:rounded-full focus:bg-coal focus:px-4 focus:py-2 focus:text-snow">
        Skip to content
      </a>
      <Sidebar screen={target} collapsed={collapsed} setCollapsed={setCollapsed} badges={badges} me={me} feed={feed} overview={overview} shows={shows} />
      <div className="min-w-0 flex-1 px-4 pb-12 md:px-7">
        <header className="sticky top-0 z-30 -mx-4 flex items-center gap-2 bg-ink/85 px-4 py-3 backdrop-blur-md sm:gap-3 md:-mx-7 md:px-7">
          <button onClick={() => setPalette(true)} aria-label="Search agents, people and pages" className="panel flex h-12 w-12 flex-none items-center justify-center gap-3 rounded-full! text-left text-quiet hover:text-paper sm:w-auto sm:max-w-[560px] sm:flex-1 sm:justify-start sm:px-5">
            <Search size={18} aria-hidden />
            <span className="hidden flex-1 truncate sm:block">Search agents, people and pages…</span>
            <kbd className="hidden rounded-lg bg-ink-3 px-2 py-0.5 text-xs text-quiet sm:block">⌘K</kbd>
          </button>
          <div className="ml-auto flex items-center gap-2 sm:gap-2.5">
            {alert && (
              <button onClick={() => go(alert.to)} aria-label={alert.text} className="flex h-12 items-center gap-2.5 rounded-full bg-orange px-3.5 font-medium text-white sm:px-5 shadow-[0_8px_24px_-12px_var(--color-orange)] hover:brightness-105">
                <span aria-hidden className="grid h-5 w-5 place-items-center rounded-full bg-white/90">
                  <span className="h-2 w-2 rounded-full bg-orange" />
                </span>
                <span className="hidden sm:inline">{alert.text}</span>
              </button>
            )}
            {me.projects && <ProjectSwitcher go={go} current={target === 'projects' ? params.p : undefined} onSignedOut={onSignedOut} />}
            {me.role !== 'project' && <Notifications notes={notes} go={go} />}
            {/* small screens: the theme is in the account menu, Setup in the menu row below */}
            <span className="hidden sm:contents">
              <IconButton label={theme === 'light' ? 'Dark theme' : 'Light theme'} onClick={toggleTheme}>
                {theme === 'light' ? <Sun size={19} aria-hidden /> : <Moon size={19} aria-hidden />}
              </IconButton>
              {me.role !== 'project' && (
                <IconButton label="Setup" onClick={() => go('setup')}>
                  <Settings size={19} aria-hidden />
                </IconButton>
              )}
            </span>
            <UserMenu me={me} onSignOut={signOut} onHelp={() => setHelp(true)} theme={theme} onTheme={toggleTheme} />
          </div>
        </header>
        {/* small screens: the menu as a scrolling row */}
        <nav ref={menuRow} aria-label="Console (small screens)" className="-mx-1 mb-2 flex gap-1 overflow-x-auto pb-2 [scrollbar-width:none] lg:hidden">
          {SCREENS.filter((s) => shows(s.id)).map((s) => (
            <a key={s.id} href={`#/${s.id}`} aria-current={target === s.id ? 'page' : undefined} className={`rounded-full px-4 py-2 text-sm whitespace-nowrap ${target === s.id ? 'bg-lime text-coal' : 'text-quiet'}`}>
              {s.label}
            </a>
          ))}
        </nav>
        <main id="main" className={`mt-4 transition ${leaving ? 'leaving' : ''}`}>
          {me.emergency && (
            <p role="status" className="mb-6 rounded-2xl bg-orange/15 px-5 py-3 text-sm text-signal">
              You are signed in with the emergency password. This is logged. Use your organisation account when it works again.
            </p>
          )}
          <div key={screen} className="page">
            {screen === 'overview' && <Overview me={me} feed={feed} waiting={pending} overview={overview} go={go} />}
            {screen === 'live' && <Live me={me} feed={feed} go={go} waiting={pending} params={params} />}
            {screen === 'traffic' && <Traffic me={me} onSignedOut={onSignedOut} feed={feed} go={go} />}
            {screen === 'map' && <MapScreen me={me} feed={feed} go={go} />}
            {screen === 'audit' && <Audit me={me} onSignedOut={onSignedOut} />}
            {screen === 'agents' && <Agents me={me} onSignedOut={onSignedOut} initialQuery={query} go={go} />}
            {screen === 'people' && <People me={me} onSignedOut={onSignedOut} initialQuery={query} go={go} />}
            {screen === 'hosts' && <Hosts me={me} onSignedOut={onSignedOut} />}
            {screen === 'approvals' && <Approvals me={me} onSignedOut={onSignedOut} />}
            {screen === 'grants' && <Grants me={me} onSignedOut={onSignedOut} />}
            {screen === 'releases' && <Releases me={me} onSignedOut={onSignedOut} />}
            {screen === 'attacks' && <Attacks me={me} onSignedOut={onSignedOut} />}
            {screen === 'health' && <Health me={me} onSignedOut={onSignedOut} />}
            {screen === 'setup' && <Setup me={me} onSignedOut={onSignedOut} />}
            {screen === 'projects' && shows('projects') && <Projects params={params} go={go} onSignedOut={onSignedOut} email={me.email || null} />}
          </div>
        </main>
      </div>
      <Palette open={palette} onClose={() => setPalette(false)} go={go} feed={feed} shows={shows} />
      <Shortcuts open={help} onClose={() => setHelp(false)} shows={shows} />
    </div>
  );
}
