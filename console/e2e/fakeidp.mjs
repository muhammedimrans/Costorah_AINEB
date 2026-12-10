// A stand-in for Microsoft Entra ID, over HTTPS with its own CA: discovery, signing keys, a sign-in page,
// the token endpoint (checks PKCE), and test access tokens for the AINEB API (for the wizard's "test with a real token").
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import https from 'node:https';
const [port, dir] = [Number(process.argv[2]), process.argv[3]];
const TENANT = '7f3c2a10-5b6e-4d8a-9c1f-2e4b6a8d0c13';
const ISS = `https://127.0.0.1:${port}/${TENANT}/v2.0`;
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const PEOPLE = {
  priya: { oid: 'a1b2c3d4-0001-4000-8000-00000000priya', name: 'Priya Shah', upn: 'priya@acme.test', groups: ['grp-finance-7c1e', 'grp-staff-02aa'], roles: ['AINEB.Admin'] },
  sam: { oid: 'a1b2c3d4-0002-4000-8000-0000000000sam', name: 'Sam Okafor', upn: 'sam@acme.test', groups: ['grp-staff-02aa'], roles: ['AINEB.Viewer'] },
  li: { oid: 'a1b2c3d4-0003-4000-8000-00000000000li', name: 'Li Wei', upn: 'li@acme.test', groups: ['grp-staff-02aa'], roles: [] },
  ana: { oid: 'a1b2c3d4-0004-4000-8000-0000000000ana', name: 'Ana Ruiz', upn: 'ana@acme.test', overage: true, roles: [] },
};
const codes = new Map();
const jwt = (c) => {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'stand-in-1', typ: 'JWT' })).toString('base64url');
  const b = Buffer.from(JSON.stringify(c)).toString('base64url');
  return `${h}.${b}.${sign('RSA-SHA256', Buffer.from(`${h}.${b}`), privateKey).toString('base64url')}`;
};
const base = (p, aud) => {
  const now = Math.floor(Date.now() / 1000);
  const c = { iss: ISS, aud, tid: TENANT, oid: p.oid, sub: `sub-${p.oid}`, name: p.name, preferred_username: p.upn, iat: now, nbf: now, exp: now + 3600, ver: '2.0' };
  if (p.overage) c._claim_names = { groups: 'src1' };
  else c.groups = p.groups;
  return c;
};
writeFileSync(`${dir}/idp.json`, JSON.stringify({ issuer: ISS, tenant: TENANT, port }));
https
  .createServer({ key: readFileSync(`${dir}/idp.key`), cert: readFileSync(`${dir}/idp.pem`) }, async (req, res) => {
    const u = new URL(req.url, ISS);
    let body = '';
    for await (const c of req) body += c;
    const j = (s, v) => (res.writeHead(s, { 'content-type': 'application/json' }), res.end(JSON.stringify(v)));
    const p = u.pathname.replace(`/${TENANT}/v2.0`, '');
    if (p === '/.well-known/openid-configuration') return j(200, { issuer: ISS, authorization_endpoint: `${ISS}/authorize`, token_endpoint: `${ISS}/token`, jwks_uri: `${ISS}/keys` });
    if (p === '/keys') return j(200, { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'stand-in-1', use: 'sig', alg: 'RS256' }] });
    if (p === '/authorize') {
      const q = u.searchParams;
      if (q.get('code_challenge_method') !== 'S256') return j(400, { error: 'invalid_request', error_description: 'PKCE S256 required' });
      const pick = q.get('who');
      if (!pick) {
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end(`<!doctype html><title>Stand-in identity provider</title><body style="font-family:sans-serif;max-width:30rem;margin:4rem auto"><h1>Stand-in identity provider</h1><p>Pick who signs in (Entra ID would ask for a password here).</p>${Object.entries(PEOPLE).map(([k, v]) => `<p><a href="?${q}&who=${k}">${v.name}</a> (${v.roles.join(', ') || 'no AINEB role'})</p>`).join('')}</body>`);
      }
      const code = Buffer.from(crypto.getRandomValues(new Uint8Array(18))).toString('base64url');
      codes.set(code, { nonce: q.get('nonce'), challenge: q.get('code_challenge'), who: pick, client: q.get('client_id'), redirect: q.get('redirect_uri') });
      res.writeHead(302, { location: `${q.get('redirect_uri')}?code=${code}&state=${encodeURIComponent(q.get('state'))}` });
      return res.end();
    }
    if (p === '/token') {
      const f = new URLSearchParams(body);
      const c = codes.get(f.get('code'));
      codes.delete(f.get('code'));
      if (!c || f.get('redirect_uri') !== c.redirect || f.get('client_id') !== c.client) return j(400, { error: 'invalid_grant' });
      if (createHash('sha256').update(f.get('code_verifier') || '').digest('base64url') !== c.challenge) return j(400, { error: 'invalid_grant', error_description: 'PKCE' });
      if (f.get('client_secret') !== readFileSync(`${dir}/console_oidc_secret.txt`, 'utf8').trim()) return j(401, { error: 'invalid_client' });
      const pp = PEOPLE[c.who];
      return j(200, { token_type: 'Bearer', id_token: jwt({ ...base(pp, c.client), nonce: c.nonce, roles: pp.roles }) });
    }
    if (p === '/test-token') {
      // what `az account get-access-token --scope <AINEB API>/agent.delegate` returns for this person
      const pp = PEOPLE[u.searchParams.get('who')];
      return j(200, { access_token: jwt({ ...base(pp, u.searchParams.get('aud')), scp: 'agent.delegate' }) });
    }
    j(404, { error: 'not_found' });
  })
  .listen(port, '127.0.0.1', () => console.log(`stand-in IdP ${ISS}`));
