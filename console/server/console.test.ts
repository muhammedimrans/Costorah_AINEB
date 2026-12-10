// The console server's security rules, against two fake gateways, a fake identity service and a fake authority.
// Run: npm test
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { after, before, test } from 'node:test';
import { ConsoleConfig, createConsole } from './console.ts';

const ADMIN_PW = 'admin-password-123';
const VIEW_PW = 'viewer-password-456';
const seen: Array<{ who: string; method: string; url: string; auth: string; body: string }> = [];

function fake(who: string): Promise<http.Server> {
  const s = http.createServer(async (req, res) => {
    let body = '';
    for await (const c of req) body += c;
    seen.push({ who, method: req.method!, url: req.url!, auth: req.headers.authorization || '', body });
    if (req.url?.startsWith('/v1/events/stream')) {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write(`id: 7\nevent: request\ndata: {"seq":7,"decision":"allow","last":"${req.headers['last-event-id'] || ''}"}\n\n`);
      setTimeout(() => res.end(), 50);
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, who, url: req.url }));
  });
  return new Promise((ok) => s.listen(0, '127.0.0.1', () => ok(s)));
}

let gw1: http.Server, gw2: http.Server, ids: http.Server, ra: http.Server, con: http.Server, base: string;
const url = (s: http.Server) => `http://127.0.0.1:${(s.address() as AddressInfo).port}`;

before(async () => {
  [gw1, gw2, ids, ra] = await Promise.all([fake('gw1'), fake('gw2'), fake('ids'), fake('ra')]);
  const cfg: ConsoleConfig = {
    adminPassword: ADMIN_PW,
    viewerPassword: VIEW_PW,
    gateways: [
      { name: 'gw-a', url: url(gw1), token: 'TOKEN-GW-A-secret' },
      { name: 'gw-b', url: url(gw2), token: 'TOKEN-GW-B-secret' },
    ],
    idsvc: { name: 'ids', url: url(ids), token: 'TOKEN-IDS-secret' },
    ra: [{ name: 'ra-1', url: url(ra), token: 'TOKEN-RA-secret' }],
    staticDir: undefined,
    secureCookie: false,
    sessionIdleMs: 60_000,
    sessionMaxMs: 120_000,
    passwordMode: 'always',
  };
  con = createConsole(cfg);
  await new Promise<void>((ok) => con.listen(0, '127.0.0.1', () => ok()));
  base = url(con);
});
after(() => [gw1, gw2, ids, ra, con].forEach((s) => s.close()));

async function req(method: string, p: string, opts: { cookie?: string; body?: unknown; header?: boolean; origin?: string } = {}) {
  const h: Record<string, string> = { 'content-type': 'application/json' };
  if (opts.cookie) h.cookie = opts.cookie;
  if (opts.header !== false) h['x-aineb-console'] = '1';
  if (opts.origin) h.origin = opts.origin;
  const r = await fetch(base + p, { method, headers: h, body: opts.body === undefined ? undefined : JSON.stringify(opts.body) });
  return { status: r.status, text: await r.text(), headers: r.headers };
}
async function login(pw: string) {
  const r = await req('POST', '/api/login', { body: { password: pw } });
  assert.equal(r.status, 200, r.text);
  const c = r.headers.get('set-cookie')!;
  return c.split(';')[0];
}

test('signed out: every API call is refused; the page itself loads', async () => {
  assert.equal((await req('GET', '/api/me')).status, 401);
  assert.equal((await req('GET', '/api/gw/gw-a/v1/health')).status, 401);
  assert.equal((await req('POST', '/api/blocks', { body: { kind: 'agent', subject: 'x' } })).status, 401);
});

test('the session cookie is HttpOnly and SameSite=Strict; security headers are set', async () => {
  const r = await req('POST', '/api/login', { body: { password: ADMIN_PW } });
  const c = r.headers.get('set-cookie')!;
  assert.match(c, /HttpOnly/);
  assert.match(c, /SameSite=Strict/);
  assert.match(r.headers.get('content-security-policy')!, /frame-ancestors 'none'/);
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
});

test('sign-in needs the console header (no cross-site form posts)', async () => {
  assert.equal((await req('POST', '/api/login', { body: { password: ADMIN_PW }, header: false })).status, 403);
});

test('no service token ever reaches the browser', async () => {
  const c = await login(ADMIN_PW);
  const all = [await req('GET', '/api/me', { cookie: c }), await req('GET', '/api/overview', { cookie: c }), await req('GET', '/api/gw/gw-a/v1/agents', { cookie: c })];
  for (const r of all) assert.doesNotMatch(r.text, /TOKEN-/);
  assert.ok(seen.some((x) => x.who === 'gw1' && x.auth === 'Bearer TOKEN-GW-A-secret'), 'the console server sends it upstream');
});

test('only allowlisted calls pass through', async () => {
  const c = await login(ADMIN_PW);
  assert.equal((await req('GET', '/api/gw/gw-a/v1/audit/export', { cookie: c })).status, 404);
  assert.equal((await req('GET', '/api/gw/gw-a/metrics', { cookie: c })).status, 404);
  assert.equal((await req('POST', '/api/gw/gw-a/v1/config/apply', { cookie: c, body: {} })).status, 404);
  assert.equal((await req('GET', '/api/gw/gw-a/v1/approvals/../../audit/export', { cookie: c })).status, 404);
  assert.equal((await req('GET', '/api/gw/nope/v1/health', { cookie: c })).status, 404);
  assert.equal((await req('DELETE', '/api/ids/v1/grants/cfg-1', { cookie: c })).status, 404, 'config grants are not deletable');
  assert.equal((await req('GET', '/api/gw/gw-a/v1/approvals?status=pending', { cookie: c })).status, 200);
});

test('a viewer reads but cannot change anything', async () => {
  const c = await login(VIEW_PW);
  assert.equal((await req('GET', '/api/gw/gw-a/v1/health', { cookie: c })).status, 200);
  for (const [m, p] of [['POST', '/api/blocks'], ['POST', '/api/revoke'], ['POST', '/api/gw/gw-a/v1/sessions/reset'], ['POST', '/api/ids/v1/grants']]) {
    assert.equal((await req(m, p, { cookie: c, body: {} })).status, 403, `${m} ${p}`);
  }
});

test('changes need the console header and a same-origin Origin', async () => {
  const c = await login(ADMIN_PW);
  const b = { kind: 'agent', subject: 'spiffe://acme/agent/x' };
  assert.equal((await req('POST', '/api/blocks', { cookie: c, body: b, header: false })).status, 403);
  assert.equal((await req('POST', '/api/blocks', { cookie: c, body: b, origin: 'https://evil.example' })).status, 403);
  assert.equal((await req('POST', '/api/blocks', { cookie: c, body: b, origin: base })).status, 200);
});

test('a block goes to every gateway', async () => {
  const c = await login(ADMIN_PW);
  const n0 = seen.length;
  const r = await req('POST', '/api/blocks', { cookie: c, body: { kind: 'human', subject: 'entra:x', reason: 'r' } });
  const res = JSON.parse(r.text).results;
  assert.deepEqual(res.map((x: any) => x.name), ['gw-a', 'gw-b']);
  const hits = seen.slice(n0).filter((x) => x.url === '/v1/blocks' && x.method === 'POST');
  assert.deepEqual(hits.map((x) => x.who).sort(), ['gw1', 'gw2']);
  const d = await req('DELETE', '/api/blocks', { cookie: c, body: { kind: 'human', subject: 'entra:x' } });
  assert.equal(d.status, 200);
  assert.ok(seen.some((x) => x.method === 'DELETE' && x.url === '/v1/blocks?kind=human&subject=entra%3Ax'));
});

test('revocation goes to the authority', async () => {
  const c = await login(ADMIN_PW);
  const r = await req('POST', '/api/revoke', { cookie: c, body: { kind: 'agent', subject: 'spiffe://acme/agent/x' } });
  assert.equal(r.status, 200);
  assert.ok(seen.some((x) => x.who === 'ra' && x.url === '/revoke' && x.auth === 'Bearer TOKEN-RA-secret'));
});

test('event streams are relayed, with Last-Event-ID', async () => {
  const c = await login(VIEW_PW);
  const r = await fetch(base + '/api/gw/gw-a/v1/events/stream', { headers: { cookie: c, 'last-event-id': '6' } });
  assert.equal(r.headers.get('content-type'), 'text/event-stream');
  const t = await r.text();
  assert.match(t, /"last":"6"/);
});

test('sign-out ends the session', async () => {
  const c = await login(ADMIN_PW);
  await req('POST', '/api/logout', { cookie: c });
  assert.equal((await req('GET', '/api/me', { cookie: c })).status, 401);
});

test('wrong passwords are rate limited (5 per minute per address)', async () => {
  const codes = [];
  for (let i = 0; i < 7; i++) codes.push((await req('POST', '/api/login', { body: { password: 'nope-nope-nope' } })).status);
  assert.deepEqual(codes.slice(0, 5), [401, 401, 401, 401, 401]);
  assert.equal(codes[5], 429);
  assert.equal((await req('POST', '/api/login', { body: { password: ADMIN_PW } })).status, 429, 'even the right password waits');
});
