// The setup wizard's server side against two fake gateways (configuration with versions) and a fake identity service.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { after, before, test } from 'node:test';
import { ConsoleConfig, createConsole } from './console.ts';

const PW = 'wizard-admin-password';
const VPW = 'wizard-viewer-password';
const IDS_KEY = 'aa'.repeat(32);
interface FakeGw {
  srv: http.Server;
  cfg: any;
  ver: number;
  applies: number;
  conflictOnce?: boolean;
}
const gws: FakeGw[] = [];
let ids: http.Server, con: http.Server, base = '', cookie = '';

function fakeGw(trusts: boolean, waf: boolean): Promise<FakeGw> {
  const g: FakeGw = { srv: null as any, ver: 1, applies: 0, cfg: { routes: [{ prefix: '/files', methods: ['GET'], effect: 'read' }], approvers: [], service_keys: [{ kid: 1, pubkey: trusts ? IDS_KEY : 'bb'.repeat(32) }], watch_only: false, ...(waf ? { waf: { addr: '127.0.0.1:8099' } } : {}) } };
  g.srv = http.createServer(async (req, res) => {
    let body = '';
    for await (const c of req) body += c;
    const j = (s: number, v: unknown) => {
      res.writeHead(s, { 'content-type': 'application/json' });
      res.end(JSON.stringify(v));
    };
    if (req.url === '/v1/config' && req.method === 'GET') return j(200, { version: `v${g.ver}`, config: g.cfg, apply_enabled: true });
    if (req.url === '/v1/config/apply') {
      const b = JSON.parse(body);
      if (g.conflictOnce) {
        // someone else changed the configuration between our read and our apply
        g.conflictOnce = false;
        g.ver++;
      }
      if (b.if_version !== `v${g.ver}`) return j(409, { error: 'version_conflict' });
      g.cfg = b.config;
      g.ver++;
      g.applies++;
      return j(200, { applied: true, version: `v${g.ver}` });
    }
    if (req.url === '/v1/checks') return j(200, { checks: [{ id: 'waf', level: waf ? 'ok' : 'warn' }], summary: { ok: 1, warn: 0, fail: 0 } });
    j(404, {});
  });
  return new Promise((ok) => g.srv.listen(0, '127.0.0.1', () => ok(g)));
}

before(async () => {
  gws.push(await fakeGw(true, true), await fakeGw(false, false));
  ids = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url === '/v1/health') return res.end(JSON.stringify({ signing_key: { kid: 1, pubkey: IDS_KEY }, iss: 'svc', aud: 'gw' }));
    if (req.url === '/v1/issuers') return res.end(JSON.stringify({ issuers: [{ source: 'managed', config: { name: 'entra' } }] }));
    if (req.url === '/v1/grants') return res.end(JSON.stringify({ grants: [{ id: 'g-1' }] }));
    res.end('{}');
  });
  await new Promise<void>((ok) => ids.listen(0, '127.0.0.1', () => ok()));
  const url = (s: http.Server) => `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  const cfg: ConsoleConfig = {
    adminPassword: PW,
    viewerPassword: VPW,
    gateways: gws.map((g, i) => ({ name: `gw-${i + 1}`, url: url(g.srv), token: 't' })),
    idsvc: { name: 'ids', url: url(ids), token: 't' },
    ra: [],
    secureCookie: false,
    sessionIdleMs: 60_000,
    sessionMaxMs: 120_000,
    passwordMode: 'always',
  };
  con = createConsole(cfg);
  await new Promise<void>((ok) => con.listen(0, '127.0.0.1', () => ok()));
  base = url(con);
  const r = await fetch(`${base}/api/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-aineb-console': '1' }, body: JSON.stringify({ password: PW }) });
  cookie = r.headers.get('set-cookie')!.split(';')[0];
});
after(() => [...gws.map((g) => g.srv), ids, con].forEach((s) => s.close()));

async function post(p: string, b: unknown, c = cookie) {
  const r = await fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', 'x-aineb-console': '1', cookie: c }, body: JSON.stringify(b) });
  return { status: r.status, body: await r.json() };
}

test('state: what is set up, and whether each gateway trusts the identity service signing key', async () => {
  const s = await (await fetch(`${base}/api/wizard/state`, { headers: { cookie } })).json();
  assert.deepEqual(s.trust, [{ name: 'gw-1', trusts: true }, { name: 'gw-2', trusts: false }]);
  assert.equal(s.idsvc.issuers.length, 1);
  assert.equal(s.gateways.length, 2);
  assert.ok(s.templates.payments);
});

test('approver enrollment needs proof of possession, once, and reaches every gateway', async () => {
  const k = generateKeyPairSync('ed25519');
  const pub = Buffer.from(k.publicKey.export({ format: 'jwk' }).x!, 'base64url').toString('hex');
  const proof = (ch: string, key = k.privateKey) => sign(null, Buffer.concat([Buffer.from('aineb-approver-enroll-v1\0'), Buffer.from(ch, 'hex')]), key).toString('hex');
  assert.equal((await post('/api/wizard/enroll', { name: 'priya-phone', response: `${pub} ${'00'.repeat(64)}` })).status, 409, 'no challenge yet');
  const ch = (await post('/api/wizard/enroll/challenge', {})).body.challenge;
  const other = generateKeyPairSync('ed25519');
  assert.equal((await post('/api/wizard/enroll', { name: 'priya-phone', response: `${pub} ${proof(ch, other.privateKey)}` })).status, 403, 'signed by another key');
  assert.equal((await post('/api/wizard/enroll', { name: 'Priya Phone!', response: `${pub} ${proof(ch)}` })).status, 400, 'bad name');
  const ok = await post('/api/wizard/enroll', { name: 'priya-phone', response: `${pub} ${proof(ch)}` });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  for (const g of gws) assert.deepEqual(g.cfg.approvers, [{ name: 'priya-phone', pubkey: pub }]);
  assert.equal((await post('/api/wizard/enroll', { name: 'priya-phone', response: `${pub} ${proof(ch)}` })).status, 409, 'a challenge is used once');
});

test('a route template is applied to every gateway; WAF enforce only where a WAF exists', async () => {
  const r = await post('/api/wizard/routes', { template: 'payments', prefix: '/invoices/pay' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(gws[0].cfg.routes.at(-1), { prefix: '/invoices/pay', methods: ['POST'], effect: 'money', waf: 'enforce' });
  assert.deepEqual(gws[1].cfg.routes.at(-1), { prefix: '/invoices/pay', methods: ['POST'], effect: 'money' });
  const dup = await post('/api/wizard/routes', { template: 'read', prefix: '/invoices/pay' });
  assert.equal(dup.status, 207);
  assert.match(dup.body.results[0].body.detail, /exists already/);
  assert.equal((await post('/api/wizard/routes', { template: 'read', prefix: 'no-slash' })).status, 400);
  assert.equal((await post('/api/wizard/routes', { template: 'teleport', prefix: '/x' })).status, 400);
});

test('a version conflict is retried once with the fresh configuration', async () => {
  gws[0].conflictOnce = true;
  const before = gws[0].applies;
  const r = await post('/api/wizard/watch', { on: true });
  assert.equal(r.status, 200);
  assert.equal(gws[0].cfg.watch_only, true);
  assert.equal(gws[1].cfg.watch_only, true);
  assert.equal(gws[0].applies, before + 1);
  assert.equal((await post('/api/wizard/watch', { on: false })).status, 200);
  assert.equal(gws[0].cfg.watch_only, false);
});

test('the wizard changes nothing for a read-only sign-in, or a signed-out caller', async () => {
  const r = await fetch(`${base}/api/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-aineb-console': '1' }, body: JSON.stringify({ password: VPW }) });
  const vc = r.headers.get('set-cookie')!.split(';')[0];
  const applies = gws.map((g) => g.applies);
  assert.equal((await post('/api/wizard/watch', { on: true }, vc)).status, 403);
  assert.equal((await post('/api/wizard/enroll/challenge', {}, vc)).status, 403);
  assert.equal((await post('/api/wizard/watch', { on: true }, 'aineb_console=' + '0'.repeat(64))).status, 401);
  assert.deepEqual(gws.map((g) => g.applies), applies);
  assert.equal((await fetch(`${base}/api/wizard/state`, { headers: { cookie: vc } })).status, 200, 'but may look');
});
