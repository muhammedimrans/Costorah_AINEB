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
import { Oidc, OidcConfig, oidcFromEnv, SsoError } from './oidc.ts';
import { createWizard } from './wizard.ts';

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
  /** the attack runner service (aineb-attack --serve) */
  attack?: Service;
  /** host agents (aineb-hostd), one per machine where people run AI agents */
  hosts?: Service[];
  /** where the Grafana traffic dashboard is (a link only; the console never talks to Grafana) */
  grafanaUrl?: string;
  staticDir?: string;
  secureCookie: boolean;
  /** exact origins (scheme://host[:port]) of a proxy in front of the console that rewrites Host, such as Cloud
   *  Shell's Web Preview: their pages count as this console's own (CONSOLE_TRUSTED_ORIGINS, space separated) */
  trustedOrigins?: string[];
  sessionIdleMs: number;
  sessionMaxMs: number;
  /** sign-in with Entra ID / another OpenID Connect provider */
  oidc?: OidcConfig;
  /** the console passwords: always usable, emergency only (shown behind a link, every use logged), or off */
  passwordMode: 'always' | 'emergency' | 'off';
  /** v2: the projects service (aineb-projects) */
  projects?: ProjectsConfig;
}

export interface ProjectsConfig {
  svc: Service; // its token is the console's service token on aineb-projects
  /** who a password sign-in acts as on the projects service (a trial without single sign-on) */
  passwordActors: { admin?: string; viewer?: string };
  /** verified e-mail domains whose people may sign in only to request a project */
  requestDomains: string[];
}

/** admin and viewer: the whole console. project: someone with no console role who belongs to a project (or may
 *  request one): only /api/me and the projects screens. */
type Role = 'admin' | 'viewer' | 'project';
interface Session {
  role: Role;
  created: number;
  last: number;
  user: string;
  via: 'password' | 'sso';
  /** v2: the verified e-mail address and groups ("issuer:id") the projects service sees */
  email?: string;
  groups?: string[];
}

const COOKIE = 'aineb_console';
const MAX_BODY = 256 * 1024;
const MAX_BUNDLE = 1024 * 1024; // a signed release bundle, base64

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

function grafanaUrl(v: string | undefined): string | undefined {
  if (!v) return undefined;
  if (!/^https?:\/\/[^\s"'<>]+$/.test(v)) throw new Error('CONSOLE_GRAFANA_URL must be an http(s) address');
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
  const attack = env.CONSOLE_ATTACK ? svc(JSON.parse(env.CONSOLE_ATTACK), 0, 'attack') : undefined;
  const hosts = (JSON.parse(env.CONSOLE_HOSTS || '[]') as any[]).map((h, i) => svc(h, i, 'host'));
  if (new Set(hosts.map((h) => h.name)).size !== hosts.length) throw new Error('CONSOLE_HOSTS: names must be unique');
  const oidc = oidcFromEnv(env.CONSOLE_OIDC, env.CONSOLE_OIDC_ALLOW_HTTP === '1');
  const passwordMode = (env.CONSOLE_PASSWORD_MODE || (oidc ? 'emergency' : 'always')) as ConsoleConfig['passwordMode'];
  if (!['always', 'emergency', 'off'].includes(passwordMode)) throw new Error('CONSOLE_PASSWORD_MODE: always | emergency | off');
  if (passwordMode === 'off' && !oidc) throw new Error('CONSOLE_PASSWORD_MODE=off needs CONSOLE_OIDC (otherwise nobody can sign in)');
  let projects: ProjectsConfig | undefined;
  if (env.CONSOLE_PROJECTS) {
    const j = JSON.parse(env.CONSOLE_PROJECTS);
    const email = (x: unknown) => (typeof x === 'string' && /^[^\s@,]+@[^\s@,]+\.[^\s@,]+$/.test(x) ? x.toLowerCase() : undefined);
    projects = {
      svc: svc({ name: 'projects', url: j.url, token_file: j.token_file }, 0, 'projects'),
      passwordActors: { admin: email(j.password_actors?.admin), viewer: email(j.password_actors?.viewer) },
      requestDomains: Array.isArray(j.request_domains) ? j.request_domains.map((d: string) => String(d).toLowerCase()) : [],
    };
  }
  return {
    oidc,
    projects,
    passwordMode,
    adminPassword,
    viewerPassword,
    gateways,
    idsvc,
    ra,
    attack,
    hosts,
    grafanaUrl: grafanaUrl(env.CONSOLE_GRAFANA_URL),
    staticDir: env.CONSOLE_STATIC_DIR || path.resolve('dist'),
    secureCookie: env.CONSOLE_SECURE_COOKIE === '1',
    trustedOrigins: (env.CONSOLE_TRUSTED_ORIGINS || '').split(/\s+/).filter(Boolean).map((o) => {
      const u = new URL(o);
      if (u.origin !== o.replace(/\/$/, '') || u.protocol !== 'https:') throw new Error(`CONSOLE_TRUSTED_ORIGINS: ${o} is not an https origin`);
      return u.origin;
    }),
    sessionIdleMs: 30 * 60_000,
    sessionMaxMs: 12 * 3600_000,
  };
}

// Which management-API calls the browser may make, per service. Everything else is refused here.
const GW_READ = [/^\/v1\/(health|metrics|agents|people|blocks|config|checks|releases|traffic)$/, /^\/v1\/events$/, /^\/v1\/approvals$/, /^\/v1\/approvals\/[0-9a-f]{24}$/, /^\/v1\/releases\/\d{1,9}$/];
const GW_WRITE: Array<[string, RegExp]> = [
  ['POST', /^\/v1\/approvals\/[0-9a-f]{24}\/(approve|deny)$/],
  ['POST', /^\/v1\/sessions\/reset$/],
  ['POST', /^\/v1\/config\/validate$/],
  ['POST', /^\/v1\/releases\/\d{1,9}\/rollback$/],
  ['POST', /^\/v1\/releases\/signed$/],
];
const ATK_READ = [/^\/v1\/(health|runs)$/, /^\/v1\/runs\/\d{1,9}$/];
const ATK_WRITE: Array<[string, RegExp]> = [['POST', /^\/v1\/run$/]];
const HOST_READ = [/^\/v1\/(health|host|events)$/];
const HOST_WRITE: Array<[string, RegExp]> = [
  ['POST', /^\/v1\/scan$/],
  ['POST', /^\/v1\/policy$/],
  ['POST', /^\/v1\/processes\/\d{1,10}\/stop$/],
];
const IDS_READ = [/^\/v1\/(health|grants|people|events|issuers)$/];
const IDS_WRITE: Array<[string, RegExp]> = [
  ['POST', /^\/v1\/issuers\/check$/],
  ['PUT', /^\/v1\/issuers\/[a-z0-9][a-z0-9_-]{0,63}$/],
  ['DELETE', /^\/v1\/issuers\/[a-z0-9][a-z0-9_-]{0,63}$/],
  ['POST', /^\/v1\/grants\/preview$/],
  ['POST', /^\/v1\/grants$/],
  ['POST', /^\/v1\/grants\/explain$/],
  ['DELETE', /^\/v1\/grants\/g-[0-9a-f]{12}$/],
];

const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.woff': 'font/woff', '.png': 'image/png', '.json': 'application/json', '.ico': 'image/x-icon' };

export function createConsole(cfg: ConsoleConfig) {
  const sessions = new Map<string, Session>();
  const failures = new Map<string, { n: number; t: number }>();
  const oidc = cfg.oidc ? new Oidc(cfg.oidc) : undefined;
  // what people did through this console (newest last): the gateways only see "the console's admin token"
  const trail: Array<Record<string, unknown>> = [];
  const log = (event: string, x: Record<string, unknown>) => {
    console.log(JSON.stringify({ ts: new Date().toISOString(), event, ...x }));
    if (['sign_in', 'emergency_sign_in', 'sso_refused', 'sign_in_refused', 'sign_out'].includes(event)) remember({ ts: Date.now(), action: event, ...x });
  };
  const remember = (x: Record<string, unknown>) => {
    trail.push(x);
    if (trail.length > 2000) trail.splice(0, trail.length - 2000);
  };
  // the few fields of a change worth keeping; never passwords, tokens or signed approvals
  const KEEP = ['kind', 'subject', 'reason', 'ttl_secs', 'name', 'prefix', 'template', 'on', 'note', 'agent', 'group', 'issuer', 'force'];
  const summary = (b: any) => (b && typeof b === 'object' ? Object.fromEntries(Object.entries(b).filter(([k, v]) => KEEP.includes(k) && (typeof v !== 'object' || v === null)).map(([k, v]) => [k, typeof v === 'string' ? v.slice(0, 200) : v])) : {});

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

  async function body(req: IncomingMessage, max = MAX_BODY): Promise<any> {
    const chunks: Buffer[] = [];
    let n = 0;
    for await (const c of req) {
      n += (c as Buffer).length;
      if (n > max) throw new Error('body too large');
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
    if (cfg.trustedOrigins?.includes(o)) return true;
    try {
      return new URL(o).host === req.headers.host;
    } catch {
      return false;
    }
  }

  async function call(s: Service, method: string, p: string, b?: unknown, extra: Record<string, string> = {}): Promise<{ status: number; body: any }> {
    try {
      const r = await fetch(s.url + p, {
        method,
        headers: { authorization: `Bearer ${s.token}`, 'content-type': 'application/json', ...extra },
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

  /** v2: who the projects service sees: the verified e-mail of a single sign-on, or the configured actor for a
   *  password sign-in (trials without single sign-on). Nobody else. */
  function actorOf(se: Session): string | undefined {
    if (se.via === 'sso') return se.email;
    if (se.role === 'admin' || se.role === 'viewer') return cfg.projects?.passwordActors[se.role];
    return undefined;
  }
  function projectGroups(groups: string[] | undefined): string[] {
    const iss = cfg.oidc?.issuer || '';
    return (groups || []).filter((g) => /^[A-Za-z0-9._@:-]{1,200}$/.test(g)).slice(0, 200).map((g) => (g.includes(':') && g.startsWith(iss) ? g : `${iss}:${g}`));
  }
  function projectHeaders(actor: string, groups: string[]): Record<string, string> {
    const h: Record<string, string> = { 'x-aineb-actor': actor };
    if (groups.length) h['x-aineb-groups'] = groups.join(',');
    return h;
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

    // ---- how to sign in (public), and single sign-on
    if (p === '/api/auth/options' && m === 'GET') return send(res, 200, { sso: !!oidc, password: cfg.passwordMode });
    if (p === '/api/sso/start' && m === 'GET') {
      if (!oidc) return send(res, 404, { error: 'not_configured' });
      try {
        const st = await oidc.start();
        res.writeHead(302, { location: st.url, 'cache-control': 'no-store', 'set-cookie': `aineb_sso=${st.state}; Path=/api/sso; HttpOnly; SameSite=Lax; Max-Age=600${cfg.secureCookie ? '; Secure' : ''}` });
        return res.end();
      } catch (e: any) {
        log('sso_error', { code: e.code || 'provider', detail: e.message });
        res.writeHead(302, { location: '/?sso_error=provider', 'cache-control': 'no-store' });
        return res.end();
      }
    }
    if (p === '/api/sso/callback' && m === 'GET') {
      if (!oidc) return send(res, 404, { error: 'not_configured' });
      const clear = `aineb_sso=; Path=/api/sso; HttpOnly; SameSite=Lax; Max-Age=0${cfg.secureCookie ? '; Secure' : ''}`;
      const cs = /(?:^|;\s*)aineb_sso=([A-Za-z0-9_-]+)/.exec(req.headers.cookie || '')?.[1];
      try {
        if (u.searchParams.get('error')) throw new SsoError('provider', `the provider said: ${u.searchParams.get('error')}`);
        let who: { role: Role; user: string; email?: string; groups?: string[] };
        try {
          who = await oidc.finish(u.searchParams.get('code') || '', u.searchParams.get('state') || '', cs);
        } catch (e: any) {
          // v2: no console role, but a project member (or someone from a domain that may request a project)
          if (!(e instanceof SsoError) || e.code !== 'no_role' || !cfg.projects || !e.who?.email) throw e;
          const groups = projectGroups(e.who.groups);
          const r = await call(cfg.projects.svc, 'GET', '/v1/projects', undefined, projectHeaders(e.who.email, groups));
          const member = r.status === 200 && Array.isArray(r.body?.projects) && r.body.projects.length > 0;
          const domain = cfg.projects.requestDomains.includes(e.who.email.split('@')[1] || '');
          if (!member && !domain) throw e;
          who = { role: 'project', user: e.who.user, email: e.who.email, groups: e.who.groups };
        }
        const sid = randomBytes(32).toString('hex');
        sessions.set(sid, { role: who.role, created: Date.now(), last: Date.now(), user: who.user, via: 'sso', email: who.email, groups: projectGroups(who.groups) });
        log('sign_in', { via: 'sso', user: who.user, role: who.role, ip: req.socket.remoteAddress });
        res.writeHead(302, { location: who.role === 'project' ? '/#/projects' : '/#/live', 'cache-control': 'no-store', 'set-cookie': [cookie(sid, Math.floor(cfg.sessionMaxMs / 1000)), clear] });
        return res.end();
      } catch (e: any) {
        const code = e instanceof SsoError ? e.code : 'error';
        log('sso_refused', { code, detail: e.message, ip: req.socket.remoteAddress });
        res.writeHead(302, { location: `/?sso_error=${encodeURIComponent(code)}`, 'cache-control': 'no-store', 'set-cookie': clear });
        return res.end();
      }
    }

    // ---- sign in / out
    if (p === '/api/login' && m === 'POST') {
      if (!sameOrigin(req)) return send(res, 403, { error: 'forbidden' });
      if (cfg.passwordMode === 'off') return send(res, 403, { error: 'password_sign_in_off', detail: 'sign in with your organisation account' });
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
        remember({ ts: Date.now(), action: 'sign_in_refused', via: 'password', ip });
        return send(res, 401, { error: 'wrong_password' });
      }
      failures.delete(ip);
      const sid = randomBytes(32).toString('hex');
      sessions.set(sid, { role, created: Date.now(), last: Date.now(), user: role === 'admin' ? 'console password' : 'viewer password', via: 'password' });
      // with single sign-on in place, the password is the break-glass account: every use is logged loudly
      log(cfg.passwordMode === 'emergency' ? 'emergency_sign_in' : 'sign_in', { via: 'password', role, ip });
      return send(res, 200, { role, emergency: cfg.passwordMode === 'emergency' }, { 'set-cookie': cookie(sid, Math.floor(cfg.sessionMaxMs / 1000)) });
    }
    const s = session(req);
    if (p === '/api/logout' && m === 'POST') {
      if (s) {
        sessions.delete(s[0]);
        remember({ ts: Date.now(), action: 'sign_out', user: s[1].user });
      }
      return send(res, 200, { ok: true }, { 'set-cookie': cookie('', 0) });
    }
    if (!s) return send(res, 401, { error: 'signed_out' });
    const role = s[1].role;
    // v2: the projects service decides what anyone may do in a project; the console only names who is asking
    const projPath = p === '/api/baseline' || p === '/api/projects' || p.startsWith('/api/projects/');
    if (role === 'project' && !projPath && p !== '/api/me') return send(res, 403, { error: 'forbidden', detail: 'you can use the projects you belong to' });
    if (m !== 'GET') {
      if (!sameOrigin(req)) return send(res, 403, { error: 'forbidden', detail: 'cross-site request' });
      if (role !== 'admin' && !projPath) return send(res, 403, { error: 'forbidden', detail: 'you are signed in read-only' });
    }
    let b: any = null;
    if (m !== 'GET') {
      try {
        b = await body(req, /^\/api\/gw\/[^/]+\/v1\/releases\/signed$/.test(p) ? MAX_BUNDLE : MAX_BODY);
      } catch {
        // the rest of an oversized body is not read: close the connection rather than leave it half-read
        return send(res, 400, { error: 'bad_request', detail: 'the body is not JSON or is too large' }, { connection: 'close' });
      }
    }
    const who = s[1].user;
    if (m !== 'GET') {
      const what = summary(b);
      res.on('finish', () => remember({ ts: Date.now(), action: 'change', user: who, role, via: s[1].via, method: m, path: p, status: res.statusCode, ...what }));
    }
    // ---- what people did through the console
    if (p === '/api/audit' && m === 'GET') return send(res, 200, { entries: trail.slice(-1000).reverse() });

    // ---- console-level calls
    if (p === '/api/me' && m === 'GET') {
      const se = s[1];
      const console_ = role !== 'project';
      return send(res, 200, { role, user: se.user, via: se.via, emergency: se.via === 'password' && cfg.passwordMode === 'emergency', sso: !!oidc, gateways: console_ ? cfg.gateways.map((g) => g.name) : [], idsvc: console_ && !!cfg.idsvc, ra: console_ && cfg.ra.length > 0, attack: console_ && !!cfg.attack, hosts: console_ ? (cfg.hosts || []).map((h) => h.name) : [], grafana: console_ ? cfg.grafanaUrl || null : null, projects: !!cfg.projects, email: actorOf(se) || null });
    }
    // ---- v2: projects, through aineb-projects, as the signed-in person
    if (projPath) {
      if (!cfg.projects) return send(res, 501, { error: 'projects_not_configured' });
      const actor = actorOf(s[1]);
      if (!actor) return send(res, 403, { error: 'projects_need_identity', detail: 'sign in with your organisation account to use projects' });
      const sub = '/v1' + p.slice('/api'.length);
      if (!['GET', 'POST', 'DELETE'].includes(m) || !/^\/v1\/(baseline|projects(\/[A-Za-z0-9._@:~-]+){0,6})$/.test(sub)) return send(res, 404, { error: 'not_available_in_console' });
      const r = await call(cfg.projects.svc, m, sub + u.search, m === 'POST' ? b || {} : undefined, projectHeaders(actor, s[1].groups || []));
      return send(res, r.status, r.body);
    }
    if (p.startsWith('/api/wizard/')) {
      const r = await wizard.handle(p, m, b, s[0]);
      if (r) return send(res, r[0], r[1]);
      return send(res, 404, { error: 'not_found' });
    }
    if (p === '/api/overview' && m === 'GET') {
      const gws = await Promise.all(cfg.gateways.map(async (g) => ({ name: g.name, ...(await call(g, 'GET', '/v1/health')) })));
      const ids = cfg.idsvc ? await call(cfg.idsvc, 'GET', '/v1/health') : null;
      const ra = await Promise.all(cfg.ra.map(async (r) => ({ name: r.name, ...(await call(r, 'GET', '/status')) })));
      const attack = cfg.attack ? await call(cfg.attack, 'GET', '/v1/health') : null;
      const hosts = await Promise.all((cfg.hosts || []).map(async (h) => ({ name: h.name, ...(await call(h, 'GET', '/v1/health')) })));
      return send(res, 200, { gateways: gws, idsvc: ids, ra, attack, hosts });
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
      // who did it goes into the release record (the gateway itself only knows "the console's admin token")
      if (/\/rollback$/.test(sub)) b = { ...(b || {}), note: `${String(b?.note || '').slice(0, 300) || 'rollback'} (console: ${who})` };
      if (/\/rollback$|\/releases\/signed$/.test(sub)) log('release_change', { gateway: g.name, call: sub, user: who });
      const r = await call(g, m, sub + (m === 'GET' ? u.search : ''), m === 'GET' ? undefined : b);
      return send(res, r.status, r.body);
    }
    // ---- the attack runner and the host agents, allowlisted
    if (p.startsWith('/api/attack/')) {
      if (!cfg.attack) return send(res, 501, { error: 'no_attack_runner' });
      const sub = p.slice('/api/attack'.length);
      const allowed = m === 'GET' ? ATK_READ.some((r) => r.test(sub)) : ATK_WRITE.some(([mm, r]) => mm === m && r.test(sub));
      if (!allowed) return send(res, 404, { error: 'not_available_in_console' });
      if (m !== 'GET') log('attack_run', { user: who });
      const r = await call(cfg.attack, m, sub, m === 'GET' ? undefined : {});
      return send(res, r.status, r.body);
    }
    const hm = /^\/api\/hosts\/([^/]+)(\/.*)$/.exec(p);
    if (hm) {
      const h = (cfg.hosts || []).find((x) => x.name === decodeURIComponent(hm[1]));
      if (!h) return send(res, 404, { error: 'no_such_host' });
      const sub = hm[2];
      const allowed = m === 'GET' ? HOST_READ.some((r) => r.test(sub)) : HOST_WRITE.some(([mm, r]) => mm === m && r.test(sub));
      if (!allowed) return send(res, 404, { error: 'not_available_in_console' });
      if (/\/stop$/.test(sub)) {
        const reason = String(b?.reason || '').trim().slice(0, 400);
        if (!reason) return send(res, 400, { error: 'bad_request', detail: 'give a reason' });
        b = { force: b?.force === true, reason: `${reason} (console: ${who})` };
        log('process_stop', { host: h.name, call: sub, user: who });
      }
      const r = await call(h, m, sub + (m === 'GET' ? u.search : ''), m === 'GET' ? undefined : b || {});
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

  const wizard = createWizard(cfg.gateways, cfg.idsvc, call);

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
