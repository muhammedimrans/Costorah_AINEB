import { ReactNode, useEffect, useState } from 'react';

// ------------------------------------------------------------------ words for what the gateway decided

export const DECISION: Record<string, { label: string; tone: string; bar: string }> = {
  allow: { label: 'Allowed', tone: 'text-tether', bar: 'bg-tether' },
  approval_required: { label: 'Held for approval', tone: 'text-signal', bar: 'bg-signal' },
  deny: { label: 'Refused', tone: 'text-deny', bar: 'bg-deny' },
  blocked: { label: 'Blocked', tone: 'text-deny', bar: 'bg-deny' },
  unauthenticated: { label: 'No valid pass', tone: 'text-deny', bar: 'bg-deny/60' },
  sink: { label: 'Sent to decoy', tone: 'text-seal', bar: 'bg-seal' },
  rate_limited: { label: 'Too fast', tone: 'text-signal', bar: 'bg-signal/60' },
  error: { label: 'Failed closed', tone: 'text-quiet', bar: 'bg-quiet' },
  issued: { label: 'Pass issued', tone: 'text-tether', bar: 'bg-tether' },
  would_deny: { label: 'Would be refused', tone: 'text-signal', bar: 'bg-signal/50' },
  would_hold: { label: 'Would be held', tone: 'text-signal', bar: 'bg-signal/50' },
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

export function Mark({ d }: { d: string }) {
  const x = decisionOf(d);
  return (
    <span className={`inline-flex items-center gap-2 font-medium ${x.tone}`}>
      <span aria-hidden className={`h-2.5 w-2.5 rounded-full ${x.bar}`} />
      {x.label}
    </span>
  );
}

export function Title({ children, sub, right }: { children: ReactNode; sub?: ReactNode; right?: ReactNode }) {
  return (
    <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="font-display text-[2rem] leading-tight font-semibold tracking-[-0.01em]">{children}</h1>
        {sub && <p className="mt-1 max-w-[68ch] text-quiet">{sub}</p>}
      </div>
      {right}
    </header>
  );
}

export function Button({ children, onClick, kind = 'plain', disabled, type = 'button', title }: { children: ReactNode; onClick?: () => void; kind?: 'plain' | 'go' | 'stop' | 'quiet'; disabled?: boolean; type?: 'button' | 'submit'; title?: string }) {
  const k = {
    plain: 'bg-ink-3 hover:bg-line text-paper border border-line',
    go: 'bg-tether text-ink hover:bg-[#8de6d0] font-semibold',
    stop: 'bg-deny text-ink hover:bg-[#ff9a93] font-semibold',
    quiet: 'text-quiet hover:text-paper underline underline-offset-4',
  }[kind];
  return (
    <button type={type} title={title} disabled={disabled} onClick={onClick} className={`rounded-md px-3.5 py-2 text-sm transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${k}`}>
      {children}
    </button>
  );
}

export function Empty({ children, title }: { children: ReactNode; title: string }) {
  return (
    <div className="rounded-lg border border-dashed border-line px-6 py-10 text-center">
      <p className="font-display text-lg font-semibold">{title}</p>
      <div className="mx-auto mt-2 max-w-[56ch] text-quiet">{children}</div>
    </div>
  );
}

export function Problem({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <p role="alert" className="rounded-md border border-deny/40 bg-deny/10 px-3 py-2 text-sm text-[#ffbcb7]">
      {(error as Error).message || String(error)}
    </p>
  );
}

/** A side panel for one thing (an agent, an approval). Esc closes it. */
export function Drawer({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode }) {
  useEffect(() => {
    if (!open) return;
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/50" onClick={onClose}>
      <aside role="dialog" aria-modal="true" aria-label={typeof title === 'string' ? title : 'details'} className="h-full w-full max-w-[560px] overflow-y-auto border-l border-line bg-ink-2 p-6" onClick={(e) => e.stopPropagation()}>
        <div className="mb-5 flex items-start justify-between gap-4">
          <h2 className="font-display text-xl font-semibold break-all">{title}</h2>
          <Button kind="quiet" onClick={onClose}>
            Close
          </Button>
        </div>
        {children}
      </aside>
    </div>
  );
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block">
      <span className="mb-1 block text-sm text-quiet">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-dim">{hint}</span>}
    </label>
  );
}
export const inputCls = 'w-full rounded-md border border-line bg-ink px-3 py-2 text-paper placeholder:text-dim focus:border-seal focus:outline-none';

/** Proportions of decisions as one bar (the counts are written next to it). */
export function DecisionBar({ counts, order = ['allow', 'approval_required', 'deny', 'blocked', 'unauthenticated', 'sink'] }: { counts: Record<string, number>; order?: string[] }) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  if (!total) return <div className="h-1.5 rounded-full bg-ink-3" />;
  const keys = [...order.filter((k) => counts[k]), ...Object.keys(counts).filter((k) => !order.includes(k) && counts[k])];
  return (
    <div className="flex h-1.5 overflow-hidden rounded-full bg-ink-3" aria-hidden>
      {keys.map((k) => (
        <span key={k} className={decisionOf(k).bar} style={{ width: `${(100 * counts[k]) / total}%` }} />
      ))}
    </div>
  );
}
