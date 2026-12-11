// v2 projects in the console server: who may sign in for projects only, what such a session can reach, and what
// the projects service is told about the person. Fake identity provider, fake projects service, fake gateway.
// Run: npm test
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { after, before, test } from 'node:test';
import { ConsoleConfig, createConsole } from './console.ts';
import { oidcFromEnv } from './oidc.ts';

const TENANT = '11111111-2222-3333-4444-555555555555';
const CLIENT = 'console-client-id';
const PW = 'admin-password-123';
const VPW = 'viewer-password-456';
const key = generateKeyPairSync('rsa', { modulusLength: 2048 });
let idp: http.Server, proj: http.Server, gw: http.Server, con: http.Server, ISS = '', base = '';
let next: Record<string, unknown> = {};
const codes = new Map<string, string>();
// the fake projects service: who it was told is asking, and who is in a project
const asked: Array<{ method: string; url: string; actor: string; groups: string; auth: string }> = [];
const MEMBERS = new Set(['fm@acme.test']);

function jwt(claims: object) {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'JWT' })).toString('base64url');
  const c = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return `${h}.${c}.${sign('RSA-SHA256', Buffer.from(`${h}.${c}`), key.privateKey).toString('base64url')}`;
}
const listen = (s: http.Server) => new Promise<void>((ok) => s.listen(0, '127.0.0.1', () => ok()));
const url = (s: http.Server) => `http://127.0.0.1:${(s.address() as AddressInfo).port}`;

before(async () => {
  idp = http.createServer(async (req, res) => {
    const u = new URL(req.url!, 'http://x');
    let body = '';
    for await (const c of req) body += c;
    const j = (s: number, v: unknown) => {
      res.writeHead(s, { 'content-type': 'application/json' });
      res.end(JSON.stringify(v));
    };
    if (u.pathname.endsWith('/.well-known/openid-configuration')) return j(200, { issuer: ISS, authorization_endpoint: `${ISS}/authorize`, token_endpoint: `${ISS}/token`, jwks_uri: `${ISS}/keys` });
    if (u.pathname.endsWith('/keys')) return j(200, { keys: [{ ...key.publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig' }] });
    if (u.pathname.endsWith('/token')) {
      const f = new URLSearchParams(body);
      const nonce = codes.get(f.get('code') || '');
      if (!nonce) return j(400, { error: 'invalid_grant' });
      const now = Math.floor(Date.now() / 1000);
      return j(200, { id_token: jwt({ iss: ISS, aud: CLIENT, tid: TENANT, sub: 's', oid: 'o', iat: now, exp: now + 600, nonce, ...next }), token_type: 'Bearer' });
    }
    j(404, {});
  });
  proj = http.createServer(async (req, res) => {
    let body = '';
    for await (const c of req) body += c;
    const actor = String(req.headers['x-aineb-actor'] || '');
    asked.push({ method: req.method!, url: req.url!, actor, groups: String(req.headers['x-aineb-groups'] || ''), auth: String(req.headers.authorization || '') });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(req.url === '/v1/projects' && req.method === 'GET' ? { projects: MEMBERS.has(actor) ? [{ id: 'finance' }] : [] } : { ok: true, url: req.url }));
  });
  gw = http.createServer((_q, r) => r.end('{"ok":true}'));
  await Promise.all([listen(idp), listen(proj), listen(gw)]);
  ISS = `${url(idp)}/${TENANT}/v2.0`;
  const oidc = oidcFromEnv(JSON.stringify({ issuer: ISS, client_id: CLIENT, redirect_uri: 'http://console.test/api/sso/callback', tenant: TENANT, admin_users: ['ca@acme.test'] }), true)!;
  const cfg: ConsoleConfig = {
    adminPassword: PW,
    viewerPassword: VPW,
    gateways: [{ name: 'gw', url: url(gw), token: 't' }],
    ra: [],
    secureCookie: false,
    sessionIdleMs: 60_000,
    sessionMaxMs: 120_000,
    oidc,
    passwordMode: 'always',
    projects: { svc: { name: 'projects', url: url(proj), token: 'PROJECTS-CONSOLE-TOKEN-0123456789abcdef' }, passwordActors: { admin: 'ca@acme.test' }, requestDomains: ['newco.test'] },
  };
  con = createConsole(cfg);
  await listen(con);
  base = url(con);
});
after(() => [idp, proj, gw, con].forEach((s) => s.close()));

async function signIn(claims: Record<string, unknown>) {
  next = claims;
  const r = await fetch(`${base}/api/sso/start`, { redirect: 'manual' });
  const q = new URL(r.headers.get('location')!).searchParams;
  const code = `c-${Math.random()}`;
  codes.set(code, q.get('nonce')!);
  const cb = await fetch(`${base}/api/sso/callback?code=${code}&state=${q.get('state')}`, { redirect: 'manual', headers: { cookie: r.headers.get('set-cookie')!.split(';')[0] } });
  const session = (cb.headers.getSetCookie?.() || []).find((c) => c.startsWith('aineb_console=') && !c.startsWith('aineb_console=;'));
  return { where: cb.headers.get('location') || '', cookie: session?.split(';')[0] };
}
async function call(method: string, p: string, cookie?: string, body?: unknown, extra: Record<string, string> = {}) {
  const h: Record<string, string> = { 'content-type': 'application/json', 'x-aineb-console': '1', ...extra };
  if (cookie) h.cookie = cookie;
  if (method !== 'GET') h.origin = base;
  const r = await fetch(base + p, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: r.status, body: await r.json().catch(() => null) };
}
async function password(pw: string) {
  const r = await fetch(`${base}/api/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-aineb-console': '1', origin: base }, body: JSON.stringify({ password: pw }) });
  return r.headers.get('set-cookie')!.split(';')[0];
}

test('a project member with no console role signs in for projects only', async () => {
  const s = await signIn({ email: 'fm@acme.test', email_verified: true, groups: ['g-fin'] });
  assert.equal(s.where, '/#/projects');
  const me = await call('GET', '/api/me', s.cookie);
  assert.equal(me.body.role, 'project');
  assert.deepEqual(me.body.gateways, []);
  assert.equal(me.body.email, 'fm@acme.test');
  for (const p of ['/api/gw/gw/v1/health', '/api/overview', '/api/audit', '/api/ids/v1/health']) assert.equal((await call('GET', p, s.cookie)).status, 403, p);
  assert.equal((await call('POST', '/api/blocks', s.cookie, { kind: 'agent', subject: 'x' })).status, 403);
  asked.length = 0;
  const r = await call('GET', '/api/projects/finance/routes', s.cookie);
  assert.equal(r.status, 200);
  assert.equal(asked[0].actor, 'fm@acme.test');
  assert.equal(asked[0].groups, `${ISS}:g-fin`);
  assert.equal(asked[0].auth, 'Bearer PROJECTS-CONSOLE-TOKEN-0123456789abcdef');
});

test('the person is named by the console, never by the browser', async () => {
  const s = await signIn({ email: 'fm@acme.test', email_verified: true });
  asked.length = 0;
  await call('POST', '/api/projects/finance/changes', s.cookie, { diff: [] }, { 'x-aineb-actor': 'ca@acme.test', 'x-aineb-groups': 'evil:admins' });
  assert.equal(asked[0].actor, 'fm@acme.test');
  assert.equal(asked[0].groups, '');
});

test('no console role and no project: refused, unless the domain may request projects', async () => {
  const s = await signIn({ email: 'stranger@other.test', email_verified: true });
  assert.equal(s.cookie, undefined);
  assert.equal(s.where, '/?sso_error=no_role');
  const n = await signIn({ email: 'new@newco.test', email_verified: true });
  assert.equal((await call('GET', '/api/me', n.cookie)).body.role, 'project');
  const u = await signIn({ email: 'fm@acme.test', email_verified: false });
  assert.equal(u.cookie, undefined, 'an unverified address never counts');
});

test('console administrators reach projects as themselves; password sign-ins only with a configured actor', async () => {
  const ca = await signIn({ email: 'ca@acme.test', email_verified: true });
  assert.equal((await call('GET', '/api/me', ca.cookie)).body.role, 'admin');
  asked.length = 0;
  await call('GET', '/api/projects', ca.cookie);
  assert.equal(asked[0].actor, 'ca@acme.test');
  const adm = await password(PW);
  asked.length = 0;
  await call('GET', '/api/projects', adm);
  assert.equal(asked[0].actor, 'ca@acme.test');
  const viewer = await password(VPW);
  assert.equal((await call('GET', '/api/projects', viewer)).status, 403);
  // a read-only console role does not stop a project action: the projects service decides
  const fm = await signIn({ email: 'fm@acme.test', email_verified: true });
  assert.equal((await call('POST', '/api/projects/finance/keys', fm.cookie, { scopes: ['read'] })).status, 200);
});

test('only projects-service paths and methods pass, and changes need the console header and origin', async () => {
  const s = await signIn({ email: 'fm@acme.test', email_verified: true });
  assert.equal((await call('GET', '/api/projects/finance/x%2Fy', s.cookie)).status, 404);
  assert.equal((await call('PUT', '/api/projects/finance', s.cookie, {})).status, 404);
  assert.equal((await call('GET', '/api/projects/a/b/c/d/e/f/g/h', s.cookie)).status, 404);
  const r = await fetch(`${base}/api/projects/finance/keys`, { method: 'POST', headers: { cookie: s.cookie!, 'content-type': 'application/json', origin: 'https://evil.test' }, body: '{}' });
  assert.equal(r.status, 403);
});
