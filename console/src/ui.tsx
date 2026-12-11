import { ReactNode, useEffect, useRef, useState } from 'react';
import { Check as CheckIcon, Copy as CopyIcon, Download as DownloadIcon, RefreshCw as RefreshIcon, Search as SearchIcon, X } from 'lucide-react';

// ------------------------------------------------------------------ words for what the gateway decided

export const DECISION: Record<string, { label: string; tone: string; bar: string }> = {
  allow: { label: 'Allowed', tone: 'text-tether', bar: 'bg-olive' },
  approval_required: { label: 'Held for approval', tone: 'text-signal', bar: 'bg-orange' },
  deny: { label: 'Refused', tone: 'text-deny', bar: 'bg-deny' },
  blocked: { label: 'Blocked', tone: 'text-deny', bar: 'bg-coal' },
  unauthenticated: { label: 'No valid pass', tone: 'text-deny', bar: 'bg-deny/55' },
  sink: { label: 'Sent to decoy', tone: 'text-seal', bar: 'bg-seal' },
  rate_limited: { label: 'Too fast', tone: 'text-signal', bar: 'bg-orange/60' },
  error: { label: 'Failed closed', tone: 'text-quiet', bar: 'bg-dim' },
  issued: { label: 'Pass issued', tone: 'text-tether', bar: 'bg-olive' },
  would_deny: { label: 'Would be refused', tone: 'text-signal', bar: 'bg-orange/50' },
  would_hold: { label: 'Would be held', tone: 'text-signal', bar: 'bg-orange/50' },
  refused: { label: 'Pass refused', tone: 'text-deny', bar: 'bg-deny' },
};
// administrator actions, as they appear in the feed
const ADMIN: Record<string, string> = {
  'block.add': 'Block added',
  'block.remove': 'Block removed',
  'approval.approve': 'Approved',
  'approval.deny': 'Denied',
  'approval.reject': 'Approval refused',
  'session.reset': 'Session cleared',
  'config.apply': 'Config applied',
  'grant.add': 'Grant added',
  'grant.remove': 'Grant removed',
  'issuer.put': 'Identity provider saved',
  'issuer.remove': 'Identity provider removed',
  'release.rollback': 'Rolled back',
  'release.signed': 'Signed release applied',
  'release.auto_rollback': 'Rolled back automatically',
  'release.record_failed': 'Release not recorded',
  sign_in: 'Signed in',
  emergency_sign_in: 'Signed in with the emergency password',
  sign_in_refused: 'Sign-in refused',
  sso_refused: 'Organisation sign-in refused',
  sign_out: 'Signed out',
  revoke: 'Cancelled everywhere',
  'attack.run': 'Attack round started',
  'host.scan': 'Host scanned',
  'host.policy': 'Tetragon policy made',
  'process.stop': 'Agent process stopped',
  'grant.check': 'Grant previewed',
  'issuer.check': 'Identity provider tested',
  'config.validate': 'Configuration checked',
  'wizard.enroll': 'Approver enrolled',
  'wizard.enroll.challenge': 'Approver enrollment started',
  'wizard.approvers.remove': 'Approver removed',
  'wizard.routes': 'Route added',
  'wizard.routes.remove': 'Route removed',
  'wizard.watch': 'Watch-only switched',
};
export function decisionOf(d: string) {
  if (ADMIN[d]) return { label: ADMIN[d], tone: 'text-seal', bar: 'bg-seal' };
  return DECISION[d] || { label: d.replace(/[._]/g, ' '), tone: 'text-seal', bar: 'bg-seal' };
}

// Reasons as the gateway reports them, said plainly.
const REASONS: Record<string, string> = {
  allowed: 'within its grant',
  approved: 'approved by a person',
  approval_required: 'needs a person to approve',
  approval_denied: 'a person said no',
  BadPop: 'signed with the wrong key',
  Replay: 'a replayed request',
  RevokedAgent: 'agent cancelled',
  RevokedHuman: 'person cancelled',
  RevokedCredential: 'pass cancelled',
  BlockedAgent: 'agent blocked here',
  BlockedHuman: 'person blocked here',
  BlockedCredential: 'pass blocked here',
  Expired: 'pass expired',
  TtlInvalid: 'pass lifetime not allowed',
  no_route: 'destination not on the list',
  waf_blocked: 'web firewall rule',
  dlp_blocked: 'would leak a secret',
  denied: 'session is closed off',
  quarantined: 'session quarantined',
  rate_limited: 'over its rate',
  fenced: 'cut off from the revocation authority',
  upstream_error: 'protected system did not answer',
  MissingPopHeaders: 'no proof of key',
  MissingToken: 'no pass',
};
export const reasonText = (r: string) => REASONS[r] || r;

// ------------------------------------------------------------------ formatting

export const shortAgent = (id: string) => (id ? id.split('/').filter(Boolean).pop() || id : 'unknown agent');
export const shortHuman = (h: string) => (h ? h.split(':').slice(1).join(':') || h : 'nobody');
export function clock(ts: number) {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}
export function ago(ts: number, now = Date.now() / 1000) {
  const s = Math.max(0, Math.round(now - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
export function useNow(ms = 5000) {
  const [n, setN] = useState(Date.now() / 1000);
  useEffect(() => {
    const t = setInterval(() => setN(Date.now() / 1000), ms);
    return () => clearInterval(t);
  }, [ms]);
  return n;
}

// ------------------------------------------------------------------ pieces

/** A decision as a coloured dot and its words. */
export function Mark({ d }: { d: string }) {
  const x = decisionOf(d);
  return (
    <span className={`inline-flex items-center gap-2 font-medium ${x.tone}`}>
      <span aria-hidden className={`h-2 w-2 rounded-full ${x.bar}`} />
      {x.label}
    </span>
  );
}

/** Page heading: a large title that slides up into view, a one-line summary, actions on the right. */
export function Title({ children, sub, right }: { children: ReactNode; sub?: ReactNode; right?: ReactNode }) {
  return (
    <header className="relative z-[15] mb-7 flex flex-wrap items-end justify-between gap-x-6 gap-y-4">
      <div className="min-w-0">
        <h1 className="font-display text-[2.6rem] leading-[1.05] font-medium tracking-[-0.03em] md:text-[3.1rem]">
          <span className="title-mask">
            <span>{children}</span>
          </span>
        </h1>
        {sub && <p className="mt-2 max-w-[78ch] text-[1.02rem] text-quiet">{sub}</p>}
      </div>
      {right && <div className="flex flex-wrap items-center gap-2.5">{right}</div>}
    </header>
  );
}

type Kind = 'plain' | 'go' | 'stop' | 'quiet' | 'lime';
export const buttonCls = (kind: Kind = 'plain', size: 'md' | 'lg' = 'md') => {
  const k = {
    plain: 'bg-ink-2 text-paper ring-1 ring-line hover:ring-paper/30',
    go: 'bg-coal text-snow hover:bg-[#2a2d2c] [[data-theme=dark]_&]:bg-lime [[data-theme=dark]_&]:text-coal',
    stop: 'bg-deny text-white hover:brightness-110',
    quiet: 'text-quiet hover:text-paper underline underline-offset-4 px-1!',
    lime: 'bg-lime text-coal hover:brightness-105',
  }[kind];
  const sz = size === 'lg' ? 'px-5 py-2.5 text-[0.98rem]' : 'px-4 py-2 text-sm';
  return `inline-flex items-center justify-center gap-2 rounded-full font-medium transition active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-40 disabled:active:scale-100 ${sz} ${k}`;
};
export function Button({ children, onClick, kind = 'plain', disabled, type = 'button', title, size = 'md' }: { children: ReactNode; onClick?: () => void; kind?: Kind; disabled?: boolean; type?: 'button' | 'submit'; title?: string; size?: 'md' | 'lg' }) {
  return (
    <button type={type} title={title} disabled={disabled} onClick={onClick} className={buttonCls(kind, size)}>
      {children}
    </button>
  );
}

/** A white panel. `tone` picks the dark card or the warm gradient one. */
export function Card({ children, className = '', tone = 'light', onClick, label }: { children: ReactNode; className?: string; tone?: 'light' | 'dark' | 'glow' | 'lime'; onClick?: () => void; label?: string }) {
  const t = { light: 'panel', dark: 'panel-dark', glow: 'panel-glow', lime: 'panel bg-lime! text-coal' }[tone];
  const cls = `${t} p-6 ${className}`;
  if (onClick)
    return (
      <button aria-label={label} onClick={onClick} className={`${cls} block w-full text-left transition hover:-translate-y-0.5 hover:shadow-[0_12px_30px_-18px_rgb(0_0_0/0.35)]`}>
        {children}
      </button>
    );
  return <section className={cls}>{children}</section>;
}

export function CardHead({ title, sub, right, dark }: { title: ReactNode; sub?: ReactNode; right?: ReactNode; dark?: boolean }) {
  return (
    <div className="mb-4 flex items-start justify-between gap-3">
      <div className="min-w-0">
        <h2 className="font-display text-[1.3rem] leading-tight font-medium tracking-[-0.01em]">{title}</h2>
        {sub && <p className={`mt-0.5 text-[0.95rem] ${dark ? 'text-snow/60' : 'text-quiet'}`}>{sub}</p>}
      </div>
      {right}
    </div>
  );
}

/** Underlined tabs with optional counts (a lime dot on the selected one). */
export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: Array<{ id: T; label: string; count?: number }>; value: T; onChange: (t: T) => void }) {
  return (
    <div role="tablist" className="mb-6 flex gap-7 border-b border-line">
      {tabs.map((t) => (
        <button key={t.id} role="tab" aria-selected={value === t.id} onClick={() => onChange(t.id)} className={`-mb-px flex items-center gap-2 border-b-2 px-1 pb-3 text-[1.02rem] transition-colors ${value === t.id ? 'border-paper text-paper' : 'border-transparent text-quiet hover:text-paper'}`}>
          {t.label}
          {t.count !== undefined && <span className={`grid h-6 min-w-6 place-items-center rounded-full px-1.5 text-xs font-semibold ${value === t.id ? 'bg-lime text-coal' : 'bg-ink-3 text-quiet'}`}>{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

/** Segmented filter with counts, in one soft capsule. */
export function Chips<T extends string>({ items, value, onChange, label }: { items: Array<{ id: T; label: string; count?: number }>; value: T; onChange: (t: T) => void; label: string }) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap items-center gap-1 rounded-full bg-ink-3/70 p-1">
      {items.map((x) => (
        <button key={x.id} aria-pressed={value === x.id} onClick={() => onChange(x.id)} className={`flex items-center gap-2 rounded-full px-3.5 py-1.5 text-sm transition ${value === x.id ? 'bg-ink-2 text-paper shadow-sm ring-1 ring-line' : 'text-quiet hover:text-paper'}`}>
          {x.label}
          {x.count !== undefined && <span className="text-xs text-dim">{x.count}</span>}
        </button>
      ))}
    </div>
  );
}

/** Small segmented control (24h / 7d / 30d style). */
export function Segmented<T extends string>({ items, value, onChange, dark, label }: { items: Array<{ id: T; label: string }>; value: T; onChange: (t: T) => void; dark?: boolean; label: string }) {
  return (
    <div role="group" aria-label={label} className={`flex gap-0.5 rounded-full p-1 ${dark ? 'bg-white/10' : 'bg-ink-3'}`}>
      {items.map((x) => (
        <button key={x.id} aria-pressed={value === x.id} onClick={() => onChange(x.id)} className={`rounded-full px-3.5 py-1 text-sm transition ${value === x.id ? (dark ? 'bg-snow text-coal' : 'bg-ink-2 text-paper shadow-sm') : dark ? 'text-snow/60 hover:text-snow' : 'text-quiet hover:text-paper'}`}>
          {x.label}
        </button>
      ))}
    </div>
  );
}

export function SearchBox({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder: string }) {
  return (
    <label className="flex min-w-[16rem] flex-1 items-center gap-3 rounded-full bg-ink-2 px-5 py-3 ring-1 ring-line focus-within:ring-paper/40">
      <SearchIcon aria-hidden size={18} className="text-quiet" />
      <input aria-label={placeholder} className="w-full bg-transparent text-[0.98rem] placeholder:text-dim focus:outline-none" placeholder={placeholder} value={value} onChange={(e) => onChange(e.target.value)} />
      {value && (
        <button aria-label="Clear" onClick={() => onChange('')} className="text-quiet hover:text-paper">
          <X size={16} />
        </button>
      )}
    </label>
  );
}

/** "● Live" style status. */
export function Status({ tone, children }: { tone: 'good' | 'warn' | 'bad' | 'idle'; children: ReactNode }) {
  const t = { good: ['bg-lime-soft text-tether', 'bg-olive'], warn: ['bg-orange/15 text-signal', 'bg-orange'], bad: ['bg-deny/12 text-deny', 'bg-deny'], idle: ['bg-ink-3 text-quiet', 'bg-dim'] }[tone];
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[0.82rem] font-medium whitespace-nowrap ${t[0]}`}>
      <span aria-hidden className={`h-1.5 w-1.5 rounded-full ${t[1]}`} />
      {children}
    </span>
  );
}

/** Soft tag (model names in the video): lime-tinted or outlined. */
export function Tag({ children, soft }: { children: ReactNode; soft?: boolean }) {
  return <span className={`inline-flex max-w-full items-center truncate rounded-full px-3 py-1 text-[0.85rem] ${soft ? 'bg-lime-soft text-tether' : 'ring-1 ring-line'}`}>{children}</span>;
}

const AVATAR = ['#c1eb5a', '#f5a25d', '#9fc4f0', '#e7b7f2', '#f2d65b', '#9fe0cf'];
export function Avatar({ name, size = 36 }: { name: string; size?: number }) {
  const clean = name.replace(/^[a-z]+:/, '').split(/[@/]/)[0] || name;
  const parts = clean.split(/[\s._-]+/).filter(Boolean);
  const ini = ((parts[0]?.[0] || '?') + (parts[1]?.[0] || '')).toUpperCase();
  let h = 0;
  for (const c of name) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return (
    <span aria-hidden className="grid shrink-0 place-items-center rounded-full font-semibold text-coal" style={{ width: size, height: size, background: AVATAR[h % AVATAR.length], fontSize: size * 0.38 }}>
      {ini}
    </span>
  );
}

/** A round dark badge holding an icon (the agent icons in the video). */
export function IconDot({ children, tone = 'dark', size = 52 }: { children: ReactNode; tone?: 'dark' | 'lime' | 'light'; size?: number }) {
  const t = { dark: 'bg-coal text-snow', lime: 'bg-lime text-coal', light: 'bg-ink-3 text-paper' }[tone];
  return (
    <span aria-hidden className={`grid shrink-0 place-items-center rounded-full ${t}`} style={{ width: size, height: size }}>
      {children}
    </span>
  );
}

/** A label over a large number. */
export function Stat({ label, value, tone }: { label: string; value: ReactNode; tone?: string }) {
  return (
    <div className="min-w-0">
      <p className="text-[0.88rem] text-quiet">{label}</p>
      <p className={`num mt-0.5 font-display text-[1.55rem] leading-tight font-medium ${tone || ''}`}>{value}</p>
    </div>
  );
}

/** Numbers count up to their value when they first appear (not under reduced motion). */
export function CountUp({ value, format = (n: number) => Math.round(n).toLocaleString() }: { value: number; format?: (n: number) => string }) {
  const [shown, setShown] = useState(value);
  const from = useRef(0);
  useEffect(() => {
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return setShown(value);
    const a = from.current;
    const t0 = performance.now();
    let raf = 0;
    const step = (t: number) => {
      const k = Math.min(1, (t - t0) / 700);
      const e = 1 - Math.pow(1 - k, 3);
      setShown(a + (value - a) * e);
      if (k < 1) raf = requestAnimationFrame(step);
      else from.current = value;
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [value]);
  return <>{format(shown)}</>;
}

export function Empty({ children, title }: { children: ReactNode; title: string }) {
  return (
    <div className="panel px-6 py-12 text-center">
      <p className="font-display text-xl font-medium">{title}</p>
      <div className="mx-auto mt-2 max-w-[56ch] text-quiet">{children}</div>
    </div>
  );
}

export function Problem({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <p role="alert" className="rounded-2xl bg-deny/10 px-4 py-2.5 text-sm text-deny">
      {(error as Error).message || String(error)}
    </p>
  );
}

/** A side sheet for one thing (an agent, an approval). Esc closes it. */
export function Drawer({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode }) {
  useEffect(() => {
    if (!open) return;
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fade-in fixed inset-0 z-40 flex justify-end bg-coal/25 p-3 backdrop-blur-[2px]" onClick={onClose}>
      <aside role="dialog" aria-modal="true" aria-label={typeof title === 'string' ? title : 'details'} className="sheet panel h-full w-full max-w-[580px] overflow-y-auto p-7 shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="mb-6 flex items-start justify-between gap-4">
          <h2 className="font-display text-2xl font-medium tracking-[-0.01em] break-all">{title}</h2>
          <button onClick={onClose} className="grid h-10 w-10 shrink-0 place-items-center rounded-full ring-1 ring-line hover:bg-ink-3" aria-label="Close">
            <X size={18} />
            <span className="sr-only">Close</span>
          </button>
        </div>
        {children}
      </aside>
    </div>
  );
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-sm text-quiet">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-dim">{hint}</span>}
    </label>
  );
}
export const inputCls = 'w-full rounded-xl bg-ink-2 px-3.5 py-2.5 text-paper ring-1 ring-line placeholder:text-dim focus:ring-paper/40 focus:outline-none';

/** Proportions of decisions as one capsule (the counts are written next to it). */
export function DecisionBar({ counts, order = ['allow', 'approval_required', 'deny', 'blocked', 'unauthenticated', 'sink'] }: { counts: Record<string, number>; order?: string[] }) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  if (!total) return <div className="h-2 rounded-full bg-ink-3" />;
  const keys = [...order.filter((k) => counts[k]), ...Object.keys(counts).filter((k) => !order.includes(k) && counts[k])];
  return (
    <div className="flex h-2 gap-0.5 overflow-hidden rounded-full bg-ink-3" aria-hidden>
      {keys.map((k) => (
        <span key={k} className={`${decisionOf(k).bar} first:rounded-l-full last:rounded-r-full`} style={{ width: `${(100 * counts[k]) / total}%` }} />
      ))}
    </div>
  );
}

/** One coloured share of a whole, as a capsule (the success bar on the agent cards). */
export function Meter({ value, tone = 'bg-olive' }: { value: number; tone?: string }) {
  return (
    <div className="h-2 overflow-hidden rounded-full bg-ink-3" aria-hidden>
      <div className={`h-full rounded-full ${tone}`} style={{ width: `${Math.max(0, Math.min(100, value))}%`, transition: 'width 600ms cubic-bezier(.2,.8,.2,1)' }} />
    </div>
  );
}

// ------------------------------------------------------------------ phase 21: shared tools for every page

/** 1536 -> "1.5 KB" */
export function bytes(n: number | undefined | null): string {
  if (n === undefined || n === null || !isFinite(n)) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

/** Save rows as a file the browser downloads. */
export function download(name: string, text: string, type: string) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(a.href);
    a.remove();
  }, 0);
}
export function toCsv(rows: Array<Record<string, unknown>>): string {
  const cols = [...new Set(rows.flatMap((r) => Object.keys(r)))];
  const cell = (v: unknown) => {
    const s = v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v);
    // quote, and stop a spreadsheet from treating a value as a formula
    const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
    return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
  };
  return [cols.join(','), ...rows.map((r) => cols.map((c) => cell(r[c])).join(','))].join('\n');
}
const stamp = () => new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');

/** "Export" with CSV and JSON. `rows` is called when clicked, so it exports what the page shows then. */
export function Export({ name, rows, label = 'Export' }: { name: string; rows: () => Array<Record<string, unknown>>; label?: string }) {
  const [open, setOpen] = useState(false);
  const [n, setN] = useState(0);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const f = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    document.addEventListener('mousedown', f);
    return () => document.removeEventListener('mousedown', f);
  }, [open]);
  const go = (kind: 'csv' | 'json') => {
    const r = rows();
    if (kind === 'csv') download(`${name}-${stamp()}.csv`, toCsv(r), 'text/csv');
    else download(`${name}-${stamp()}.json`, JSON.stringify(r, null, 2), 'application/json');
    setOpen(false);
  };
  return (
    <div ref={ref} className="relative">
      <button
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => {
          if (!open) setN(rows().length);
          setOpen(!open);
        }}
        className={buttonCls('plain')}
      >
        <DownloadIcon size={15} aria-hidden />
        {label}
      </button>
      {open && (
        <div role="menu" className="sheet panel absolute right-0 z-30 mt-2 w-52 p-1.5 shadow-xl">
          {n === 0 ? (
            <p className="px-3 py-2 text-sm text-quiet">Nothing to export yet.</p>
          ) : (
            <>
          <p className="px-3 pt-1.5 pb-1 text-xs text-dim">{n} {n === 1 ? 'row' : 'rows'}</p>
          <button role="menuitem" onClick={() => go('csv')} className="w-full rounded-xl px-3 py-2 text-left text-sm hover:bg-ink-3">
            CSV (spreadsheets)
          </button>
          <button role="menuitem" onClick={() => go('json')} className="w-full rounded-xl px-3 py-2 text-left text-sm hover:bg-ink-3">
            JSON
          </button>
            </>
          )}
        </div>
      )}
    </div>
  );
}

export function CopyButton({ text, label = 'Copy', small }: { text: string; label?: string; small?: boolean }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      aria-label={`${label}: ${text.slice(0, 40)}`}
      title={label}
      onClick={() =>
        navigator.clipboard?.writeText(text).then(
          () => {
            setDone(true);
            setTimeout(() => setDone(false), 1400);
          },
          () => {},
        )
      }
      className={small ? 'inline-grid h-7 w-7 shrink-0 place-items-center rounded-full text-quiet hover:bg-ink-3 hover:text-paper' : buttonCls('plain')}
    >
      {done ? <CheckIcon size={small ? 14 : 15} aria-hidden /> : <CopyIcon size={small ? 14 : 15} aria-hidden />}
      {!small && (done ? 'Copied' : label)}
    </button>
  );
}

/** A change that cannot be taken back asks once more, in place. */
export function ConfirmButton({ children, confirm, onConfirm, kind = 'quiet', disabled }: { children: ReactNode; confirm: string; onConfirm: () => void; kind?: Kind; disabled?: boolean }) {
  const [ask, setAsk] = useState(false);
  if (!ask)
    return (
      <Button kind={kind} disabled={disabled} onClick={() => setAsk(true)}>
        {children}
      </Button>
    );
  return (
    <span className="fade-in inline-flex flex-wrap items-center gap-2 rounded-full bg-deny/10 py-1 pr-1 pl-3 text-sm">
      <span className="text-deny">{confirm}</span>
      <button
        onClick={() => {
          setAsk(false);
          onConfirm();
        }}
        className="rounded-full bg-deny px-3 py-1 font-medium text-white"
      >
        Yes
      </button>
      <button autoFocus onClick={() => setAsk(false)} className="rounded-full px-3 py-1 text-quiet hover:text-paper">
        Cancel
      </button>
    </span>
  );
}

/** "Updated 4 s ago" with a refresh button. */
export function Updated({ at, onRefresh }: { at: number | null; onRefresh?: () => void }) {
  const now = useNow(1000);
  return (
    <span className="inline-flex items-center gap-2 text-sm text-quiet" aria-live="off">
      {at ? `Updated ${Math.max(0, Math.round(now - at / 1000))} s ago` : 'Loading…'}
      {onRefresh && (
        <button aria-label="Refresh now" title="Refresh now" onClick={onRefresh} className="grid h-8 w-8 place-items-center rounded-full hover:bg-ink-3 hover:text-paper">
          <RefreshIcon size={15} />
        </button>
      )}
    </span>
  );
}

/** A small labelled select for sorting. */
export function SortBy<T extends string>({ value, onChange, items }: { value: T; onChange: (v: T) => void; items: Array<{ id: T; label: string }> }) {
  return (
    <label className="flex items-center gap-2 text-sm text-quiet">
      Sort by
      <select value={value} onChange={(e) => onChange(e.target.value as T)} className="rounded-full bg-ink-2 px-3 py-2 text-paper ring-1 ring-line">
        {items.map((x) => (
          <option key={x.id} value={x.id}>
            {x.label}
          </option>
        ))}
      </select>
    </label>
  );
}
