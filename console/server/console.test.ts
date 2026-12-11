// The console server's security rules, against two fake gateways, a fake identity service and a fake authority.
// Run: npm test
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { after, before, test } from 'node:test';
import { ConsoleConfig, configFromEnv, createConsole } from './console.ts';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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

let gw1: http.Server, gw2: http.Server, ids: http.Server, ra: http.Server, atk: http.Server, host1: http.Server, con: http.Server, base: string;
const url = (s: http.Server) => `http://127.0.0.1:${(s.address() as AddressInfo).port}`;

before(async () => {
  [gw1, gw2, ids, ra, atk, host1] = await Promise.all([fake('gw1'), fake('gw2'), fake('ids'), fake('ra'), fake('atk'), fake('host1')]);
  const cfg: ConsoleConfig = {
    adminPassword: ADMIN_PW,
    viewerPassword: VIEW_PW,
    gateways: [
      { name: 'gw-a', url: url(gw1), token: 'TOKEN-GW-A-secret' },
      { name: 'gw-b', url: url(gw2), token: 'TOKEN-GW-B-secret' },
    ],
    idsvc: { name: 'ids', url: url(ids), token: 'TOKEN-IDS-secret' },
    ra: [{ name: 'ra-1', url: url(ra), token: 'TOKEN-RA-secret' }],
    attack: { name: 'attack', url: url(atk), token: 'TOKEN-ATK-secret' },
    hosts: [{ name: 'laptop-7', url: url(host1), token: 'TOKEN-HOST-secret' }],
    staticDir: undefined,
    secureCookie: false,
    trustedOrigins: ['https://8080-cs-1.cloudshell.dev'],
    sessionIdleMs: 60_000,
    sessionMaxMs: 120_000,
    passwordMode: 'always',
  };
  con = createConsole(cfg);
  await new Promise<void>((ok) => con.listen(0, '127.0.0.1', () => ok()));
  base = url(con);
});
after(() => [gw1, gw2, ids, ra, atk, host1, con].forEach((s) => s.close()));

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
  // a configured proxy origin (Cloud Shell Web Preview rewrites Host) counts as the console's own; look-alikes do not
  assert.equal((await req('POST', '/api/blocks', { cookie: c, body: b, origin: 'https://8080-cs-1.cloudshell.dev' })).status, 200);
  assert.equal((await req('POST', '/api/blocks', { cookie: c, body: b, origin: 'https://8080-cs-1.cloudshell.dev.evil.example' })).status, 403);
  assert.equal((await req('POST', '/api/blocks', { cookie: c, body: b, origin: 'http://8080-cs-1.cloudshell.dev' })).status, 403);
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

test('releases: history and detail are readable; rollback and signed bundles are admin changes that name the person', async () => {
  const v = await login(VIEW_PW);
  assert.equal((await req('GET', '/api/gw/gw-a/v1/releases', { cookie: v })).status, 200);
  assert.equal((await req('GET', '/api/gw/gw-a/v1/releases/12', { cookie: v })).status, 200);
  assert.equal((await req('GET', '/api/gw/gw-a/v1/releases/x', { cookie: v })).status, 404);
  assert.equal((await req('POST', '/api/gw/gw-a/v1/releases/3/rollback', { cookie: v, body: { if_version: 'v' } })).status, 403);
  const a = await login(ADMIN_PW);
  const n0 = seen.length;
  assert.equal((await req('POST', '/api/gw/gw-a/v1/releases/3/rollback', { cookie: a, body: { if_version: 'v', note: 'bad route' } })).status, 200);
  const hit = seen.slice(n0).find((x) => x.url === '/v1/releases/3/rollback')!;
  assert.deepEqual(JSON.parse(hit.body), { if_version: 'v', note: 'bad route (console: console password)' });
  assert.equal((await req('POST', '/api/gw/gw-a/v1/releases/signed', { cookie: a, body: { manifest: 'm', signature: 's', files: { 'gateway.json': 'x'.repeat(400_000) } } })).status, 200, 'a bundle may be larger than other bodies');
  assert.equal((await req('POST', '/api/gw/gw-a/v1/blocks', { cookie: a, body: { files: 'x'.repeat(400_000) } })).status, 400, 'other bodies keep the small limit');
  assert.equal((await req('POST', '/api/gw/gw-a/v1/releases/3', { cookie: a, body: {} })).status, 404);
});

test('attack runner: rounds are readable; only an admin starts one', async () => {
  const v = await login(VIEW_PW);
  for (const p of ['/api/attack/v1/health', '/api/attack/v1/runs', '/api/attack/v1/runs/4']) assert.equal((await req('GET', p, { cookie: v })).status, 200, p);
  assert.equal((await req('POST', '/api/attack/v1/run', { cookie: v, body: {} })).status, 403);
  assert.equal((await req('GET', '/api/attack/v1/runs/4/outcomes', { cookie: v })).status, 404);
  const a = await login(ADMIN_PW);
  const r = await req('POST', '/api/attack/v1/run', { cookie: a, body: {} });
  assert.equal(r.status, 200);
  assert.doesNotMatch(r.text, /TOKEN-/);
  assert.ok(seen.some((x) => x.who === 'atk' && x.url === '/v1/run' && x.auth === 'Bearer TOKEN-ATK-secret'));
});

test('host agents: scans are readable; stop needs an admin and a reason, and names the person', async () => {
  const v = await login(VIEW_PW);
  for (const p of ['/api/hosts/laptop-7/v1/host', '/api/hosts/laptop-7/v1/health', '/api/hosts/laptop-7/v1/events?since=3']) assert.equal((await req('GET', p, { cookie: v })).status, 200, p);
  assert.ok(seen.some((x) => x.who === 'host1' && x.url === '/v1/events?since=3'));
  assert.equal((await req('GET', '/api/hosts/nope/v1/host', { cookie: v })).status, 404);
  assert.equal((await req('POST', '/api/hosts/laptop-7/v1/processes/77/stop', { cookie: v, body: { reason: 'x' } })).status, 403);
  const a = await login(ADMIN_PW);
  assert.equal((await req('POST', '/api/hosts/laptop-7/v1/processes/77/stop', { cookie: a, body: {} })).status, 400);
  assert.equal((await req('POST', '/api/hosts/laptop-7/v1/processes/77/kill', { cookie: a, body: { reason: 'x' } })).status, 404);
  const n0 = seen.length;
  assert.equal((await req('POST', '/api/hosts/laptop-7/v1/processes/77/stop', { cookie: a, body: { reason: 'unconfined agent', force: 'yes', extra: 1 } })).status, 200);
  const hit = seen.slice(n0).find((x) => x.url === '/v1/processes/77/stop')!;
  assert.deepEqual(JSON.parse(hit.body), { force: false, reason: 'unconfined agent (console: console password)' });
  assert.equal((await req('POST', '/api/hosts/laptop-7/v1/scan', { cookie: a, body: {} })).status, 200);
  const me = JSON.parse((await req('GET', '/api/me', { cookie: a })).text);
  assert.equal(me.attack, true);
  assert.deepEqual(me.hosts, ['laptop-7']);
});

test('the console keeps a trail of who changed what, without secrets', async () => {
  const a = await login(ADMIN_PW);
  await req('POST', '/api/blocks', { cookie: a, body: { kind: 'agent', subject: 'spiffe://acme/agent/trail', reason: 'trail test', password: 'nope', token: 'TOKEN-x' } });
  const v = await login(VIEW_PW);
  const r = JSON.parse((await req('GET', '/api/audit', { cookie: v })).text);
  const e = r.entries.find((x: any) => x.subject === 'spiffe://acme/agent/trail');
  assert.ok(e, 'the block is in the trail');
  assert.equal(e.user, 'console password');
  assert.equal(e.path, '/api/blocks');
  assert.equal(e.status, 200);
  assert.equal(e.reason, 'trail test');
  assert.equal(e.password, undefined);
  assert.equal(e.token, undefined);
  assert.ok(r.entries.some((x: any) => x.action === 'sign_in'), 'sign-ins are there too');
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

test('CONSOLE_TRUSTED_ORIGINS takes exact https origins only', () => {
  const d = mkdtempSync(join(tmpdir(), 'con-'));
  writeFileSync(join(d, 'a'), 'a'.repeat(16)); writeFileSync(join(d, 'v'), 'v'.repeat(16)); writeFileSync(join(d, 't'), 'token');
  const env = { CONSOLE_PASSWORD_FILE: join(d, 'a'), CONSOLE_VIEWER_PASSWORD_FILE: join(d, 'v'),
    CONSOLE_GATEWAYS: JSON.stringify([{ name: 'gw', url: 'http://127.0.0.1:1', token_file: join(d, 't') }]) } as any;
  assert.deepEqual(configFromEnv({ ...env, CONSOLE_TRUSTED_ORIGINS: 'https://a.example https://b.example:8443/' }).trustedOrigins, ['https://a.example', 'https://b.example:8443']);
  for (const o of ['http://a.example', 'https://a.example/path', 'a.example'])
    assert.throws(() => configFromEnv({ ...env, CONSOLE_TRUSTED_ORIGINS: o }), o);
});
