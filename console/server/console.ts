// Costorah AINEB console server. It is the only thing the browser talks to:
//  - it holds the service tokens (gateway, identity service, revocation authority) and never sends them to the browser
//  - people sign in with the console password (admin) or the viewer password (read-only) and get a session cookie
//  - it passes through an ALLOWLIST of management-API calls, fans blocks out to every gateway, relays event streams
//  - it serves the built single-page app
// Security: HttpOnly SameSite=Strict session cookie; every change also needs the X-Aineb-Console header and, when the
// browser sends one, a same-origin Origin header; failed sign-ins are rate limited; a strict Content-Security-Policy.

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync, existsSync, statSync } from 'node:fs';
import http, { IncomingMessage, ServerResponse } from 'node:http';
import path from 'node:path';

export interface Service {
  name: string;
  url: string; // http://host:port of the admin API
  token: string;
}
export interface ConsoleConfig {
  adminPassword: string;
  viewerPassword?: string;
  gateways: Service[];
  idsvc?: Service;
  ra: Service[]; // revocation authority admin APIs (a cluster: every node; the leader answers)
  staticDir?: string;
  secureCookie: boolean;
  sessionIdleMs: number;
  sessionMaxMs: number;
}

type Role = 'admin' | 'viewer';
interface Session {
  role: Role;
  created: number;
  last: number;
}

const COOKIE = 'aineb_console';
const MAX_BODY = 256 * 1024;

function sha(s: string): Buffer {
  return createHash('sha256').update(s, 'utf8').digest();
}
function sameSecret(a: string, b: string): boolean {
  return timingSafeEqual(sha(a), sha(b));
}

function readSecret(file: string | undefined, what: string): string | undefined {
  if (!file) return undefined;
  const v = readFileSync(file, 'utf8').trim();
  if (!v) throw new Error(`${what}: ${file} is empty`);
  return v;
}

/** Configuration from the environment (see README.md). Secrets are read from files, never from variables. */
export function configFromEnv(env = process.env): ConsoleConfig {
  const adminPassword = readSecret(env.CONSOLE_PASSWORD_FILE, 'CONSOLE_PASSWORD_FILE');
  if (!adminPassword || adminPassword.length < 12) throw new Error('CONSOLE_PASSWORD_FILE must hold a password of 12+ characters');
  const viewerPassword = readSecret(env.CONSOLE_VIEWER_PASSWORD_FILE, 'CONSOLE_VIEWER_PASSWORD_FILE');
  if (viewerPassword && (viewerPassword.length < 12 || viewerPassword === adminPassword)) throw new Error('the viewer password must have 12+ characters and differ from the admin password');
  const svc = (v: { name?: string; url: string; token_file: string }, i: number, kind: string): Service => {
    if (!/^http:\/\/[^/]+$/.test(v.url)) throw new Error(`${kind} ${i}: url must be http://host:port`);
    return { name: v.name || `${kind}-${i + 1}`, url: v.url, token: readSecret(v.token_file, `${kind} token_file`)! };
  };
  const gateways = (JSON.parse(env.CONSOLE_GATEWAYS || '[]') as any[]).map((g, i) => svc(g, i, 'gateway'));
  if (gateways.length === 0) throw new Error('CONSOLE_GATEWAYS: name at least one gateway');
  if (new Set(gateways.map((g) => g.name)).size !== gateways.length) throw new Error('CONSOLE_GATEWAYS: names must be unique');
  const idsvc = env.CONSOLE_IDSVC ? svc(JSON.parse(env.CONSOLE_IDSVC), 0, 'idsvc') : undefined;
  const ra = (JSON.parse(env.CONSOLE_RA || '[]') as any[]).map((r, i) => svc(r, i, 'ra'));
  return {
    adminPassword,
    viewerPassword,
    gateways,
    idsvc,
    ra,
    staticDir: env.CONSOLE_STATIC_DIR || path.resolve('dist'),
    secureCookie: env.CONSOLE_SECURE_COOKIE === '1',
    sessionIdleMs: 30 * 60_000,
    sessionMaxMs: 12 * 3600_000,
  };
}

// Which management-API calls the browser may make, per service. Everything else is refused here.
const GW_READ = [/^\/v1\/(health|metrics|agents|people|blocks|config)$/, /^\/v1\/events$/, /^\/v1\/approvals$/, /^\/v1\/approvals\/[0-9a-f]{24}$/];
const GW_WRITE: Array<[string, RegExp]> = [
  ['POST', /^\/v1\/approvals\/[0-9a-f]{24}\/(approve|deny)$/],
  ['POST', /^\/v1\/sessions\/reset$/],
  ['POST', /^\/v1\/config\/validate$/],
];
const IDS_READ = [/^\/v1\/(health|grants|people|events)$/];
const IDS_WRITE: Array<[string, RegExp]> = [
  ['POST', /^\/v1\/grants$/],
  ['POST', /^\/v1\/grants\/explain$/],
  ['DELETE', /^\/v1\/grants\/g-[0-9a-f]{12}$/],
];

const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.woff': 'font/woff', '.png': 'image/png', '.json': 'application/json', '.ico': 'image/x-icon' };

export function createConsole(cfg: ConsoleConfig) {
  const sessions = new Map<string, Session>();
  const failures = new Map<string, { n: number; t: number }>();

  function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
    const b = Buffer.from(JSON.stringify(body));
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', 'content-length': String(b.length), ...headers });
    res.end(b);
  }

  function session(req: IncomingMessage): [string, Session] | undefined {
    const m = /(?:^|;\s*)aineb_console=([0-9a-f]{64})/.exec(req.headers.cookie || '');
    if (!m) return undefined;
    const s = sessions.get(m[1]);
    const now = Date.now();
    if (!s || now - s.last > cfg.sessionIdleMs || now - s.created > cfg.sessionMaxMs) {
      sessions.delete(m[1]);
      return undefined;
    }
    s.last = now;
    return [m[1], s];
  }

  function cookie(v: string, maxAge: number) {
    return `${COOKIE}=${v}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${cfg.secureCookie ? '; Secure' : ''}`;
  }

  async function body(req: IncomingMessage): Promise<any> {
    const chunks: Buffer[] = [];
    let n = 0;
    for await (const c of req) {
      n += (c as Buffer).length;
      if (n > MAX_BODY) throw new Error('body too large');
      chunks.push(c as Buffer);
    }
    if (n === 0) return null;
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  }

  /** A change must come from this console's own pages: custom header (no cross-site form can set it) + same origin. */
  function sameOrigin(req: IncomingMessage): boolean {
    if (req.headers['x-aineb-console'] !== '1') return false;
    const o = req.headers.origin;
    if (!o) return true;
    try {
      return new URL(o).host === req.headers.host;
    } catch {
      return false;
    }
  }

  async function call(s: Service, method: string, p: string, b?: unknown): Promise<{ status: number; body: any }> {
    try {
      const r = await fetch(s.url + p, {
        method,
        headers: { authorization: `Bearer ${s.token}`, 'content-type': 'application/json' },
        body: b === undefined ? undefined : JSON.stringify(b),
        signal: AbortSignal.timeout(8000),
      });
      const t = await r.text();
      let j: any = t;
      try {
        j = JSON.parse(t);
      } catch {
        /* not json */
      }
      return { status: r.status, body: j };
    } catch (e: any) {
      return { status: 502, body: { error: 'unreachable', detail: `${s.name}: ${e?.cause?.code || e?.name || 'error'}` } };
    }
  }

  async function relay(res: ServerResponse, s: Service, p: string, req: IncomingMessage) {
    const ac = new AbortController();
    req.on('close', () => ac.abort());
    try {
      const h: Record<string, string> = { authorization: `Bearer ${s.token}` };
      const last = req.headers['last-event-id'];
      if (typeof last === 'string' && /^\d+$/.test(last)) h['last-event-id'] = last;
      const r = await fetch(s.url + p, { headers: h, signal: ac.signal });
      if (r.status !== 200 || !r.body) return send(res, r.status === 200 ? 502 : r.status, { error: 'stream_unavailable' });
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', 'x-accel-buffering': 'no' });
      for await (const chunk of r.body as any) {
        if (!res.write(chunk)) await new Promise((ok) => res.once('drain', ok));
      }
      res.end();
    } catch {
      if (!res.headersSent) send(res, 502, { error: 'unreachable' });
      else res.end();
    }
  }

  function serveStatic(req: IncomingMessage, res: ServerResponse) {
    const dir = cfg.staticDir;
    const u = new URL(req.url || '/', 'http://x');
    let f = dir ? path.join(dir, path.normalize(decodeURIComponent(u.pathname)).replace(/^(\.\.(\/|\\|$))+/, '')) : '';
    if (!dir || !f.startsWith(dir) || !existsSync(f) || statSync(f).isDirectory()) f = dir ? path.join(dir, 'index.html') : '';
    if (!f || !existsSync(f)) return send(res, 404, { error: 'not_found' });
    const ext = path.extname(f);
    res.writeHead(200, { 'content-type': TYPES[ext] || 'application/octet-stream', 'cache-control': ext === '.html' ? 'no-store' : 'public, max-age=31536000, immutable' });
    res.end(readFileSync(f));
  }

  async function handle(req: IncomingMessage, res: ServerResponse) {
    res.setHeader('content-security-policy', CSP);
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('referrer-policy', 'no-referrer');
    res.setHeader('x-frame-options', 'DENY');
    const u = new URL(req.url || '/', 'http://x');
    const p = u.pathname;
    const m = req.method || 'GET';
    if (!p.startsWith('/api/')) return serveStatic(req, res);

    // ---- sign in / out
    if (p === '/api/login' && m === 'POST') {
      if (!sameOrigin(req)) return send(res, 403, { error: 'forbidden' });
      const ip = req.socket.remoteAddress || '?';
      const f = failures.get(ip);
      if (f && Date.now() - f.t < 60_000 && f.n >= 5) return send(res, 429, { error: 'too_many_attempts', detail: 'wait a minute' });
      let b: any;
      try {
        b = await body(req);
      } catch {
        return send(res, 400, { error: 'bad_request' });
      }
      const pw = typeof b?.password === 'string' ? b.password : '';
      const role: Role | undefined = sameSecret(pw, cfg.adminPassword) ? 'admin' : cfg.viewerPassword && sameSecret(pw, cfg.viewerPassword) ? 'viewer' : undefined;
      if (!role) {
        const cur = f && Date.now() - f.t < 60_000 ? f : { n: 0, t: Date.now() };
        failures.set(ip, { n: cur.n + 1, t: cur.t });
        return send(res, 401, { error: 'wrong_password' });
      }
      failures.delete(ip);
      const sid = randomBytes(32).toString('hex');
      sessions.set(sid, { role, created: Date.now(), last: Date.now() });
      return send(res, 200, { role }, { 'set-cookie': cookie(sid, Math.floor(cfg.sessionMaxMs / 1000)) });
    }
    const s = session(req);
    if (p === '/api/logout' && m === 'POST') {
      if (s) sessions.delete(s[0]);
      return send(res, 200, { ok: true }, { 'set-cookie': cookie('', 0) });
    }
    if (!s) return send(res, 401, { error: 'signed_out' });
    const role = s[1].role;
    if (m !== 'GET') {
      if (!sameOrigin(req)) return send(res, 403, { error: 'forbidden', detail: 'cross-site request' });
      if (role !== 'admin') return send(res, 403, { error: 'forbidden', detail: 'you are signed in read-only' });
    }
    let b: any = null;
    if (m !== 'GET') {
      try {
        b = await body(req);
      } catch {
        return send(res, 400, { error: 'bad_request' });
      }
    }

    // ---- console-level calls
    if (p === '/api/me' && m === 'GET') {
      return send(res, 200, { role, gateways: cfg.gateways.map((g) => g.name), idsvc: !!cfg.idsvc, ra: cfg.ra.length > 0 });
    }
    if (p === '/api/overview' && m === 'GET') {
      const gws = await Promise.all(cfg.gateways.map(async (g) => ({ name: g.name, ...(await call(g, 'GET', '/v1/health')) })));
      const ids = cfg.idsvc ? await call(cfg.idsvc, 'GET', '/v1/health') : null;
      const ra = await Promise.all(cfg.ra.map(async (r) => ({ name: r.name, ...(await call(r, 'GET', '/status')) })));
      return send(res, 200, { gateways: gws, idsvc: ids, ra });
    }
    // blocks go to EVERY gateway (a block is per gateway); the answer says where it took effect
    if (p === '/api/blocks' && (m === 'POST' || m === 'DELETE')) {
      const q = m === 'DELETE' ? `?kind=${encodeURIComponent(b?.kind || '')}&subject=${encodeURIComponent(b?.subject || '')}` : '';
      const out = await Promise.all(cfg.gateways.map(async (g) => ({ name: g.name, ...(await call(g, m, '/v1/blocks' + q, m === 'POST' ? b : undefined)) })));
      const ok = out.every((r) => r.status < 300);
      return send(res, ok ? 200 : 207, { results: out });
    }
    // fleet-wide, permanent: the revocation authority (any node; a follower names the leader)
    if (p === '/api/revoke' && m === 'POST') {
      if (cfg.ra.length === 0) return send(res, 501, { error: 'no_revocation_authority' });
      let last: any;
      for (const r of cfg.ra) {
        last = await call(r, 'POST', '/revoke', { kind: b?.kind, subject: b?.subject });
        if (last.status === 200) return send(res, 200, { ...last.body, via: r.name });
      }
      return send(res, last.status, last.body);
    }

    // ---- pass-through to one gateway / the identity service, allowlisted
    const gm = /^\/api\/gw\/([^/]+)(\/.*)$/.exec(p);
    if (gm) {
      const g = cfg.gateways.find((x) => x.name === decodeURIComponent(gm[1]));
      if (!g) return send(res, 404, { error: 'no_such_gateway' });
      const sub = gm[2];
      if (m === 'GET' && sub === '/v1/events/stream') return relay(res, g, sub + u.search, req);
      const allowed = m === 'GET' ? GW_READ.some((r) => r.test(sub)) : GW_WRITE.some(([mm, r]) => mm === m && r.test(sub));
      if (!allowed) return send(res, 404, { error: 'not_available_in_console' });
      const r = await call(g, m, sub + (m === 'GET' ? u.search : ''), m === 'GET' ? undefined : b);
      return send(res, r.status, r.body);
    }
    const im = /^\/api\/ids(\/.*)$/.exec(p);
    if (im) {
      if (!cfg.idsvc) return send(res, 501, { error: 'no_identity_service' });
      const sub = im[1];
      if (m === 'GET' && sub === '/v1/events/stream') return relay(res, cfg.idsvc, sub + u.search, req);
      const allowed = m === 'GET' ? IDS_READ.some((r) => r.test(sub)) : IDS_WRITE.some(([mm, r]) => mm === m && r.test(sub));
      if (!allowed) return send(res, 404, { error: 'not_available_in_console' });
      const r = await call(cfg.idsvc, m, sub + (m === 'GET' ? u.search : ''), m === 'GET' || m === 'DELETE' ? undefined : b);
      return send(res, r.status, r.body);
    }
    return send(res, 404, { error: 'not_found' });
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch(() => {
      if (!res.headersSent) send(res, 500, { error: 'internal' });
      else res.end();
    });
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 0; // event streams stay open
  return server;
}
