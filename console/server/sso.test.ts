// Console sign-in with an OpenID Connect provider (Entra ID shaped), against a fake provider that checks PKCE.
// Every way a sign-in must fail, and the emergency password.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, KeyObject, sign } from 'node:crypto';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { after, before, test } from 'node:test';
import { ConsoleConfig, createConsole } from './console.ts';
import { Oidc, oidcFromEnv } from './oidc.ts';

const TENANT = '11111111-2222-3333-4444-555555555555';
const CLIENT = 'console-client-id';
const PW = 'emergency-password-1';
const key = generateKeyPairSync('rsa', { modulusLength: 2048 });
const rogue = generateKeyPairSync('rsa', { modulusLength: 2048 });

let idp: http.Server, con: http.Server, gw: http.Server, ISS = '', base = '';
// what the fake provider will put in the next ID token (each test sets it), and what it saw
let next: { claims: Record<string, unknown>; nonce?: string; signer?: KeyObject; kid?: string } = { claims: {} };
const codes = new Map<string, { challenge: string; nonce: string }>();
let lastVerifierOk = false;

function jwt(claims: object, signer: KeyObject, kid = 'k1') {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid, typ: 'JWT' })).toString('base64url');
  const c = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return `${h}.${c}.${sign('RSA-SHA256', Buffer.from(`${h}.${c}`), signer).toString('base64url')}`;
}

before(async () => {
  idp = http.createServer(async (req, res) => {
    const u = new URL(req.url!, 'http://x');
    let body = '';
    for await (const c of req) body += c;
    const j = (s: number, v: unknown) => {
      res.writeHead(s, { 'content-type': 'application/json' });
      res.end(JSON.stringify(v));
    };
    if (u.pathname.endsWith('/.well-known/openid-configuration'))
      return j(200, { issuer: ISS, authorization_endpoint: `${ISS}/authorize`, token_endpoint: `${ISS}/token`, jwks_uri: `${ISS}/keys` });
    if (u.pathname.endsWith('/keys')) return j(200, { keys: [{ ...key.publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig' }] });
    if (u.pathname.endsWith('/token')) {
      const f = new URLSearchParams(body);
      const c = codes.get(f.get('code') || '');
      if (!c) return j(400, { error: 'invalid_grant' });
      codes.delete(f.get('code')!);
      lastVerifierOk = createHash('sha256').update(f.get('code_verifier') || '').digest('base64url') === c.challenge;
      if (!lastVerifierOk) return j(400, { error: 'invalid_grant', error_description: 'PKCE verifier' });
      const now = Math.floor(Date.now() / 1000);
      const claims = { iss: ISS, aud: CLIENT, tid: TENANT, sub: 'sub-1', oid: 'oid-priya', preferred_username: 'priya@acme.test', iat: now, exp: now + 3600, nonce: next.nonce ?? c.nonce, ...next.claims };
      return j(200, { id_token: jwt(claims, next.signer ?? key.privateKey, next.kid), token_type: 'Bearer' });
    }
    j(404, {});
  });
  await new Promise<void>((ok) => idp.listen(0, '127.0.0.1', () => ok()));
  ISS = `http://127.0.0.1:${(idp.address() as AddressInfo).port}/${TENANT}/v2.0`;
  gw = http.createServer((_q, r) => r.end('{}'));
  await new Promise<void>((ok) => gw.listen(0, '127.0.0.1', () => ok()));
  const oidc = oidcFromEnv(JSON.stringify({ issuer: ISS, client_id: CLIENT, redirect_uri: 'http://console.test/api/sso/callback', tenant: TENANT, admin_groups: ['g-admins'] }), true)!;
  const cfg: ConsoleConfig = {
    adminPassword: PW,
    gateways: [{ name: 'gw', url: `http://127.0.0.1:${(gw.address() as AddressInfo).port}`, token: 't' }],
    ra: [],
    secureCookie: false,
    sessionIdleMs: 60_000,
    sessionMaxMs: 120_000,
    oidc,
    passwordMode: 'emergency',
  };
  con = createConsole(cfg);
  await new Promise<void>((ok) => con.listen(0, '127.0.0.1', () => ok()));
  base = `http://127.0.0.1:${(con.address() as AddressInfo).port}`;
});
after(() => [idp, con, gw].forEach((s) => s.close()));

/** The browser's round trip: start, the provider "signs the person in" and redirects back with a code. */
async function signIn(opts: { badState?: boolean; noCookie?: boolean; verifierBroken?: boolean } = {}) {
  const r = await fetch(`${base}/api/sso/start`, { redirect: 'manual' });
  assert.equal(r.status, 302);
  const loc = new URL(r.headers.get('location')!);
  const ssoCookie = r.headers.get('set-cookie')!.split(';')[0];
  const q = loc.searchParams;
  assert.equal(q.get('code_challenge_method'), 'S256');
  assert.equal(q.get('client_id'), CLIENT);
  const code = `code-${Math.random()}`;
  codes.set(code, { challenge: opts.verifierBroken ? 'x' : q.get('code_challenge')!, nonce: q.get('nonce')! });
  const state = opts.badState ? 'forged-state' : q.get('state')!;
  const cb = await fetch(`${base}/api/sso/callback?code=${encodeURIComponent(code)}&state=${state}`, { redirect: 'manual', headers: opts.noCookie ? {} : { cookie: ssoCookie } });
  const where = cb.headers.get('location') || '';
  const session = (cb.headers.getSetCookie?.() || []).find((c) => c.startsWith('aineb_console=') && !c.startsWith('aineb_console=;'));
  return { where, session: session?.split(';')[0] };
}
async function me(cookie?: string) {
  const r = await fetch(`${base}/api/me`, { headers: cookie ? { cookie } : {} });
  return { status: r.status, body: r.status === 200 ? await r.json() : null };
}

test('the login page learns that single sign-on is on and the password is emergency-only', async () => {
  const r = await (await fetch(`${base}/api/auth/options`)).json();
  assert.deepEqual(r, { sso: true, password: 'emergency' });
});

test('an app role AINEB.Admin signs in as administrator (PKCE checked by the provider)', async () => {
  next = { claims: { roles: ['AINEB.Admin'] } };
  const s = await signIn();
  assert.equal(s.where, '/#/live');
  assert.ok(lastVerifierOk);
  const m = await me(s.session);
  assert.equal(m.body.role, 'admin');
  assert.equal(m.body.user, 'priya@acme.test');
  assert.equal(m.body.via, 'sso');
});

test('AINEB.Viewer is read-only; an admin group also works', async () => {
  next = { claims: { roles: ['AINEB.Viewer'] } };
  assert.equal((await me((await signIn()).session)).body.role, 'viewer');
  next = { claims: { groups: ['g-staff', 'g-admins'] } };
  assert.equal((await me((await signIn()).session)).body.role, 'admin');
});

test('no role: refused (strict), with a reason the page can show', async () => {
  next = { claims: { roles: ['Something.Else'], groups: ['g-staff'] } };
  const s = await signIn();
  assert.equal(s.session, undefined);
  assert.equal(s.where, '/?sso_error=no_role');
});

test('groups left out of the token (overage) never count as membership', async () => {
  next = { claims: { _claim_names: { groups: 'src1' } } };
  const s = await signIn();
  assert.equal(s.session, undefined);
  assert.equal(s.where, '/?sso_error=groups_overage');
});

for (const [name, n, code] of [
  ['another tenant', { claims: { roles: ['AINEB.Admin'], tid: 'other-tenant' } }, 'token'],
  ['another application (aud)', { claims: { roles: ['AINEB.Admin'], aud: 'someone-else' } }, 'token'],
  ['another issuer', { claims: { roles: ['AINEB.Admin'], iss: 'https://evil.example/v2.0' } }, 'token'],
  ['expired', { claims: { roles: ['AINEB.Admin'], exp: Math.floor(Date.now() / 1000) - 3600 } }, 'token'],
  ['wrong nonce (a token from another sign-in)', { claims: { roles: ['AINEB.Admin'] }, nonce: 'replayed' }, 'token'],
  ['signed by a key the provider does not publish', { claims: { roles: ['AINEB.Admin'] }, signer: rogue.privateKey, kid: 'k1' }, 'token'],
] as const) {
  test(`refused: ${name}`, async () => {
    next = n as any;
    const s = await signIn();
    assert.equal(s.session, undefined, name);
    assert.equal(s.where, `/?sso_error=${code}`);
  });
}

test('refused: a callback whose state was not started in this browser, or without the state cookie', async () => {
  next = { claims: { roles: ['AINEB.Admin'] } };
  assert.equal((await signIn({ badState: true })).where, '/?sso_error=state');
  assert.equal((await signIn({ noCookie: true })).where, '/?sso_error=state');
});

test('refused: a code exchanged without the right PKCE verifier', async () => {
  next = { claims: { roles: ['AINEB.Admin'] } };
  const s = await signIn({ verifierBroken: true });
  assert.equal(s.session, undefined);
  assert.equal(lastVerifierOk, false);
});

test('the emergency password still works and says so', async () => {
  const r = await fetch(`${base}/api/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-aineb-console': '1' }, body: JSON.stringify({ password: PW }) });
  assert.equal(r.status, 200);
  const c = r.headers.get('set-cookie')!.split(';')[0];
  const m = await me(c);
  assert.equal(m.body.emergency, true);
  assert.equal(m.body.via, 'password');
});

test('configuration: https is required for the provider and the callback', () => {
  assert.throws(() => oidcFromEnv(JSON.stringify({ issuer: 'http://idp', client_id: 'c', redirect_uri: 'https://x/cb' })));
  assert.throws(() => oidcFromEnv(JSON.stringify({ issuer: 'https://idp', client_id: 'c', redirect_uri: 'http://x/cb' })));
  assert.ok(oidcFromEnv(JSON.stringify({ issuer: 'https://idp', client_id: 'c', redirect_uri: 'https://x/cb' })));
  // a loopback redirect (console through a tunnel) may be http; any other host may not, nor a look-alike
  for (const r of ['http://localhost:8080/api/sso/callback', 'http://127.0.0.1:8080/api/sso/callback', 'http://[::1]:8080/api/sso/callback'])
    assert.ok(oidcFromEnv(JSON.stringify({ issuer: 'https://idp', client_id: 'c', redirect_uri: r })), r);
  for (const r of ['http://localhost.evil.example/cb', 'http://localhost@evil.example/cb', 'http://10.0.0.1:8080/cb'])
    assert.throws(() => oidcFromEnv(JSON.stringify({ issuer: 'https://idp', client_id: 'c', redirect_uri: r })), r);
  assert.throws(() => oidcFromEnv(JSON.stringify({ issuer: 'http://localhost:9000', client_id: 'c', redirect_uri: 'http://localhost:8080/cb' })));
});

test('Google: verified e-mail addresses and Workspace domains (hd) map to roles; unverified ones never do', () => {
  const o = new Oidc(oidcFromEnv(JSON.stringify({
    issuer: 'https://accounts.google.com', client_id: 'c', redirect_uri: 'https://x/api/sso/callback',
    admin_users: ['Owner@Gmail.com'], viewer_users: ['auditor@example.org'], viewer_domains: ['acme.test'],
  }))!);
  const g = (x: object) => ({ iss: 'https://accounts.google.com', sub: 's-1', ...x });
  assert.equal(o.role(g({ email: 'owner@gmail.com', email_verified: true })).role, 'admin');
  assert.equal(o.role(g({ email: 'auditor@example.org', email_verified: true })).role, 'viewer');
  assert.equal(o.role(g({ email: 'dev@acme.test', email_verified: true, hd: 'acme.test' })).role, 'viewer');
  // not verified: the address and the domain do not count
  assert.throws(() => o.role(g({ email: 'owner@gmail.com', email_verified: false })), /not assigned/);
  assert.throws(() => o.role(g({ email: 'dev@acme.test', hd: 'acme.test' })), /not assigned/);
  // a domain counts only from hd, never from the address: a consumer account can use any address
  assert.throws(() => o.role(g({ email: 'someone@acme.test', email_verified: true })), /not assigned/);
  // the roles and groups mapping still wins first
  assert.equal(o.role(g({ email: 'auditor@example.org', email_verified: true, roles: ['AINEB.Admin'] })).role, 'admin');
});
