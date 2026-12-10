// An agent's token exchange, exactly as the protocol specifies: the person's access token + the agent's SPIFFE
// JWT-SVID (signed by a stand-in SPIRE key) + proof that the agent holds a fresh Ed25519 key -> an AINEB pass.
// usage: node exchange.mjs <idsvc url> <person access token file> <spiffe id> <out dir>
import { createHash, createPrivateKey, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
const [idsvc, tokFile, agent, out] = process.argv.slice(2);
const dir = process.env.E2E_DIR || new URL('.', import.meta.url).pathname;
if (!existsSync(`${dir}/spire.pem`)) {
  const k = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  writeFileSync(`${dir}/spire.pem`, k.privateKey.export({ format: 'pem', type: 'pkcs8' }));
  writeFileSync(`${dir}/bundle.json`, JSON.stringify({ keys: [{ ...k.publicKey.export({ format: 'jwk' }), kid: 'spire-1', use: 'jwt-svid' }] }));
}
if (!idsvc) process.exit(0);
const spire = createPrivateKey(readFileSync(`${dir}/spire.pem`));
const now = Math.floor(Date.now() / 1000);
const h = Buffer.from(JSON.stringify({ alg: 'ES256', kid: 'spire-1', typ: 'JWT' })).toString('base64url');
const c = Buffer.from(JSON.stringify({ sub: agent, aud: ['aineb-idsvc'], iat: now, exp: now + 300 })).toString('base64url');
const svid = `${h}.${c}.${sign('SHA256', Buffer.from(`${h}.${c}`), { key: spire, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
const person = readFileSync(tokFile, 'utf8').trim();
const ed = generateKeyPairSync('ed25519');
const jw = ed.privateKey.export({ format: 'jwk' });
const cnf = Buffer.from(jw.x, 'base64url');
const nonce = randomBytes(16);
const ts = Buffer.alloc(8);
ts.writeBigUInt64BE(BigInt(now));
const msg = Buffer.concat([Buffer.from('aineb-exchange-v1\0'), Buffer.from('aineb-trial'), Buffer.from([0]), createHash('sha256').update(person).digest(), createHash('sha256').update(svid).digest(), cnf, ts, nonce]);
const form = new URLSearchParams({
  grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
  subject_token: person,
  subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
  actor_token: svid,
  actor_token_type: 'urn:ietf:params:oauth:token-type:jwt',
  cnf: cnf.toString('base64url'),
  ts: String(now),
  nonce: nonce.toString('base64url'),
  pop: sign(null, msg, ed.privateKey).toString('base64url'),
});
const r = await fetch(`${idsvc}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form });
const j = await r.json();
console.log(r.status, j.error_description || j.error || `pass for ${j.human} -> ${j.agent}`);
if (r.ok) {
  writeFileSync(`${out}/pass.txt`, j.access_token);
  writeFileSync(`${out}/agent.key`, Buffer.from(jw.d, 'base64url').toString('hex'));
}
