// Talks only to the console server (same origin). The server holds every service token.

export class SignedOut extends Error {}
export class ApiError extends Error {
  constructor(public status: number, public body: any) {
    super(body?.detail || body?.error || `HTTP ${status}`);
  }
}

export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(path, {
    method,
    headers: { 'content-type': 'application/json', 'x-aineb-console': '1' },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
  });
  const t = await r.text();
  let j: any = null;
  try {
    j = t ? JSON.parse(t) : null;
  } catch {
    j = { error: t };
  }
  if (r.status === 401 && path !== '/api/login') throw new SignedOut();
  if (r.status >= 400) throw new ApiError(r.status, j);
  return j as T;
}

export const gw = (name: string, p: string) => `/api/gw/${encodeURIComponent(name)}${p}`;

export interface Me {
  /** 'project': signed in only to use the projects they belong to (v2) */
  role: 'admin' | 'viewer' | 'project';
  user: string;
  via: 'password' | 'sso';
  emergency: boolean;
  sso: boolean;
  gateways: string[];
  idsvc: boolean;
  ra: boolean;
  attack: boolean;
  hosts: string[];
  grafana: string | null;
  /** v2: the console talks to aineb-projects */
  projects?: boolean;
  /** who aineb-projects sees: the verified e-mail address, or the configured actor of a password sign-in */
  email?: string | null;
}

export interface Ev {
  seq: number;
  ts: number;
  kind: string;
  decision: string;
  reason: string;
  status: number;
  agent: string;
  human: string;
  method: string;
  path: string;
  route: string;
  peer: string;
  approval_id?: string;
  actor?: string;
  grant?: string;
  bytes_in?: number;
  bytes_out?: number;
  ms?: number;
  gw?: string; // added by the console: which gateway
}

export interface Agent {
  agent: string;
  human: string;
  authn: string;
  first_seen: number;
  last_seen: number;
  requests: number;
  peers: string[];
  decisions: Record<string, number>;
  last_decision: string;
  last_route: string;
  session: string;
  session_state: { mode: string; untrusted_seen: boolean; sensitive_seen: boolean; taint_epoch: number };
  blocked: Block | null;
  gw: string;
}

export interface Block {
  kind: string;
  subject: string;
  reason: string;
  by: string;
  created: number;
  expires?: number | null;
}

export interface Pending {
  id: string;
  created: number;
  expires: number;
  status: string;
  agent: string;
  human: string;
  method: string;
  path: string;
  route: string;
  effect: string;
  tool?: string;
  arguments?: unknown;
  body_preview: string;
  body_len: number;
  body_sha256: string;
  session: string;
  action_hash: string;
  taint_epoch: number;
  decided_by?: string;
  decided_at?: number;
  note?: string;
  gw: string;
}

export interface Grant {
  id: string;
  issuer: string;
  subject?: string;
  group?: string;
  agent: string;
  tenant: string;
  policy_class: number;
  net_class: number;
  risk: number;
  note?: string;
  source: string;
  created?: number;
  created_by?: string;
}
