// Setup wizard, server side. Everything goes through the management APIs; configuration changes use validate-then-apply
// with the version the change was based on, on EVERY gateway, and report per gateway.
//  - state: what is set up already (identity providers, grants, keys and whether gateways trust the identity
//    service's key, approvers, checks, routes, watch-only)
//  - approver enrollment with proof of possession: the approver signs a fresh challenge with their own key
//    (aineb-tool enroll); only then is their public key added to the gateways. The key never reaches the console.
//  - route templates, and watch-only on or off

import { createPublicKey, randomBytes, verify as cverify } from 'node:crypto';
import type { Service } from './console.ts';

type Call = (s: Service, method: string, p: string, b?: unknown) => Promise<{ status: number; body: any }>;

export const TEMPLATES: Record<string, { label: string; route: (prefix: string) => any; waf: boolean }> = {
  read: { label: 'Read internal data', route: (p) => ({ prefix: p, methods: ['GET'], effect: 'read' }), waf: false },
  sensitive: { label: 'Read sensitive data', route: (p) => ({ prefix: p, methods: ['GET'], effect: 'read', response_sensitive: true }), waf: false },
  web: { label: 'Read outside content (the web, email, tickets)', route: (p) => ({ prefix: p, methods: ['GET'], effect: 'read', response_untrusted: true }), waf: false },
  write: { label: 'Change data that can be undone', route: (p) => ({ prefix: p, methods: ['POST', 'PUT', 'PATCH'], effect: 'write_reversible' }), waf: true },
  irreversible: { label: 'Changes that cannot be undone', route: (p) => ({ prefix: p, methods: ['POST', 'DELETE'], effect: 'write_irreversible' }), waf: true },
  payments: { label: 'Move money', route: (p) => ({ prefix: p, methods: ['POST'], effect: 'money' }), waf: true },
};
const ENROLL_DOMAIN = Buffer.from('aineb-approver-enroll-v1\0');

export function createWizard(gateways: Service[], idsvc: Service | undefined, call: Call) {
  const challenges = new Map<string, { c: Buffer; at: number }>();

  /** Change the configuration of every gateway (validate + apply, retry once on a version conflict). */
  async function applyAll(mutate: (cfg: any) => any): Promise<{ results: Array<{ name: string; status: number; body: any }> }> {
    const results = [];
    for (const g of gateways) {
      let r: { status: number; body: any } = { status: 0, body: null };
      for (let attempt = 0; attempt < 2; attempt++) {
        const cur = await call(g, 'GET', '/v1/config');
        if (cur.status !== 200) {
          r = cur;
          break;
        }
        let next;
        try {
          next = mutate(structuredClone(cur.body.config));
        } catch (e: any) {
          r = { status: 409, body: { error: 'not_applied', detail: e.message } };
          break;
        }
        r = await call(g, 'POST', '/v1/config/apply', { config: next, if_version: cur.body.version });
        if (!(r.status === 409 && r.body?.error === 'version_conflict')) break;
      }
      results.push({ name: g.name, ...r });
    }
    return { results };
  }

  async function state() {
    const gws = await Promise.all(
      gateways.map(async (g) => {
        const [ck, cfg] = await Promise.all([call(g, 'GET', '/v1/checks'), call(g, 'GET', '/v1/config')]);
        return { name: g.name, checks: ck.status === 200 ? ck.body : null, error: ck.status === 200 ? undefined : ck.body, config: cfg.status === 200 ? cfg.body.config : null, apply_enabled: cfg.body?.apply_enabled };
      }),
    );
    let ids: any = null;
    if (idsvc) {
      const [h, iss, gr] = await Promise.all([call(idsvc, 'GET', '/v1/health'), call(idsvc, 'GET', '/v1/issuers'), call(idsvc, 'GET', '/v1/grants')]);
      ids = { reachable: h.status === 200, signing_key: h.body?.signing_key, iss: h.body?.iss, aud: h.body?.aud, issuers: iss.body?.issuers || [], grants: gr.body?.grants?.length ?? 0, error: h.status === 200 ? undefined : h.body };
    }
    // every gateway must trust the identity service's signing key, or every pass it issues is refused
    const trust = ids?.signing_key
      ? gws.map((g) => ({ name: g.name, trusts: !!g.config?.service_keys?.some((k: any) => k.pubkey === ids.signing_key.pubkey && k.kid === ids.signing_key.kid) }))
      : [];
    return { gateways: gws, idsvc: ids, trust, templates: Object.fromEntries(Object.entries(TEMPLATES).map(([k, t]) => [k, t.label])) };
  }

  async function handle(p: string, m: string, b: any, sid: string): Promise<[number, unknown] | null> {
    if (p === '/api/wizard/state' && m === 'GET') return [200, await state()];

    if (p === '/api/wizard/enroll/challenge' && m === 'POST') {
      const c = randomBytes(32);
      challenges.set(sid, { c, at: Date.now() });
      return [200, { challenge: c.toString('hex'), expires_in: 600 }];
    }
    if (p === '/api/wizard/enroll' && m === 'POST') {
      const ch = challenges.get(sid);
      if (!ch || Date.now() - ch.at > 600_000) return [409, { error: 'no_challenge', detail: 'ask for a new challenge first (they last 10 minutes)' }];
      const name = String(b?.name || '');
      if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(name)) return [400, { error: 'invalid_request', detail: 'name: lower-case letters, digits, . _ -' }];
      const [pub, sig] = String(b?.response || '').trim().split(/\s+/);
      if (!/^[0-9a-f]{64}$/.test(pub || '') || !/^[0-9a-f]{128}$/.test(sig || '')) return [400, { error: 'invalid_request', detail: 'paste the two values aineb-tool enroll printed' }];
      const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(pub, 'hex').toString('base64url') }, format: 'jwk' });
      const ok = cverify(null, Buffer.concat([ENROLL_DOMAIN, ch.c]), key, Buffer.from(sig, 'hex'));
      if (!ok) return [403, { error: 'proof_failed', detail: 'the signature does not match this challenge and key' }];
      challenges.delete(sid); // one use
      const r = await applyAll((cfg) => {
        cfg.approvers = (cfg.approvers || []).filter((a: any) => a.name !== name);
        cfg.approvers.push({ name, pubkey: pub });
        return cfg;
      });
      return [r.results.every((x) => x.status === 200) ? 200 : 207, { name, pubkey: pub, ...r }];
    }
    if (p === '/api/wizard/approvers/remove' && m === 'POST') {
      const name = String(b?.name || '');
      const r = await applyAll((cfg) => {
        cfg.approvers = (cfg.approvers || []).filter((a: any) => a.name !== name);
        return cfg;
      });
      return [r.results.every((x) => x.status === 200) ? 200 : 207, r];
    }
    if (p === '/api/wizard/routes' && m === 'POST') {
      const t = TEMPLATES[String(b?.template)];
      const prefix = String(b?.prefix || '');
      if (!t) return [400, { error: 'invalid_request', detail: 'unknown template' }];
      if (!/^\/[A-Za-z0-9._~\/-]{1,200}$/.test(prefix) || prefix.includes('//') || prefix.includes('/../')) return [400, { error: 'invalid_request', detail: 'prefix: a path such as /invoices' }];
      const r = await applyAll((cfg) => {
        if (cfg.routes.some((x: any) => x.prefix === prefix)) throw new Error(`a route ${prefix} exists already`);
        const route = t.route(prefix);
        if (t.waf && cfg.waf) route.waf = 'enforce';
        cfg.routes.push(route);
        return cfg;
      });
      return [r.results.every((x) => x.status === 200) ? 200 : 207, r];
    }
    if (p === '/api/wizard/routes/remove' && m === 'POST') {
      const prefix = String(b?.prefix || '');
      const r = await applyAll((cfg) => {
        if (cfg.route_policies?.some((x: any) => x.prefix === prefix)) throw new Error('this route has a route policy; change it in the configuration');
        cfg.routes = cfg.routes.filter((x: any) => x.prefix !== prefix);
        return cfg;
      });
      return [r.results.every((x) => x.status === 200) ? 200 : 207, r];
    }
    if (p === '/api/wizard/watch' && m === 'POST') {
      const on = b?.on === true;
      const r = await applyAll((cfg) => ({ ...cfg, watch_only: on }));
      return [r.results.every((x) => x.status === 200) ? 200 : 207, { watch_only: on, ...r }];
    }
    return null;
  }
  return { handle };
}
