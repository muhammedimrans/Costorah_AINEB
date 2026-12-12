// Console sign-in with an OpenID Connect provider (Microsoft Entra ID first; Okta and others work the same way).
// Authorization code flow with PKCE (S256), as Grafana and oauth2-proxy do. The ID token is checked here:
// signature against the provider's published keys, exact issuer, audience = our client id, nonce, expiry, and
// (Entra ID) the tenant. Roles come from the token's app roles (`roles`, Microsoft's recommendation: no groups
// overage) or from group ids; with no matching role the sign-in is refused (strict, like Grafana's
// role_attribute_strict). A token that left the groups out (overage) never counts as membership.
// Google puts no roles or groups in its ID tokens: map verified e-mail addresses (admin_users, viewer_users) or
// Workspace domains from the `hd` claim (admin_domains, viewer_domains) instead.

import { createHash, createPublicKey, randomBytes, verify as cverify, JsonWebKey } from 'node:crypto';
import { readFileSync } from 'node:fs';

export interface OidcConfig {
  issuer: string; // e.g. https://login.microsoftonline.com/<tenant id>/v2.0
  client_id: string;
  client_secret?: string; // read from client_secret_file
  redirect_uri: string; // https://console.example/api/sso/callback
  admin_roles: string[];
  viewer_roles: string[];
  admin_groups: string[];
  viewer_groups: string[];
  groups_claim: string;
  // Providers without roles or groups in the ID token (Google): verified e-mail addresses, and Google Workspace
  // domains from the `hd` claim (never from the address's suffix, which a consumer account can choose freely)
  admin_users: string[];
  viewer_users: string[];
  admin_domains: string[];
  viewer_domains: string[];
  tenant?: string; // Entra ID: required tid
  scopes: string;
  allow_http?: boolean; // tests only
}

const lower = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x) => typeof x === 'string').map((x: string) => x.trim().toLowerCase()) : []);

export function oidcFromEnv(v: string | undefined, allowHttp = false): OidcConfig | undefined {
  if (!v) return undefined;
  const j = JSON.parse(v);
  for (const k of ['issuer', 'client_id', 'redirect_uri']) if (!j[k]) throw new Error(`CONSOLE_OIDC: ${k} is required`);
  // http is allowed for a loopback redirect only (RFC 8252 7.3; Google and Entra ID accept it): the console reached
  // through an SSH or IAP tunnel at http://localhost:PORT. The browser never sends the code off the machine.
  const loopback = /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?\//.test(j.redirect_uri);
  if (!allowHttp && (!j.issuer.startsWith('https://') || !(j.redirect_uri.startsWith('https://') || loopback)))
    throw new Error('CONSOLE_OIDC: issuer must be https://, and redirect_uri https:// or http://localhost');
  const c: OidcConfig = {
    issuer: j.issuer.replace(/\/$/, ''),
    client_id: j.client_id,
    client_secret: j.client_secret_file ? readFileSync(j.client_secret_file, 'utf8').trim() : undefined,
    redirect_uri: j.redirect_uri,
    admin_roles: j.admin_roles ?? ['AINEB.Admin'],
    viewer_roles: j.viewer_roles ?? ['AINEB.Viewer'],
    admin_groups: j.admin_groups ?? [],
    viewer_groups: j.viewer_groups ?? [],
    groups_claim: j.groups_claim ?? 'groups',
    admin_users: lower(j.admin_users),
    viewer_users: lower(j.viewer_users),
    admin_domains: lower(j.admin_domains),
    viewer_domains: lower(j.viewer_domains),
    tenant: j.tenant,
    scopes: j.scopes ?? 'openid profile email',
    allow_http: allowHttp,
  };
  return c;
}

interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}
interface Pending {
  nonce: string;
  verifier: string;
  created: number;
}
export interface SsoUser {
  role: 'admin' | 'viewer';
  user: string;
  subject: string;
  /** v2 projects: the verified e-mail address (only when the provider says it verified it) and the groups */
  email?: string;
  groups?: string[];
}
export class SsoError extends Error {
  /** for no_role: who signed in, so the console can still let a project member in with the project role */
  public who?: { user: string; subject: string; email?: string; groups: string[] };
  constructor(public code: string, message: string) {
    super(message);
  }
}

const b64u = (b: Buffer) => b.toString('base64url');

export class Oidc {
  private disc?: { d: Discovery; at: number };
  private jwks?: { keys: any[]; at: number };
  private lastJwksFetch = 0;
  private pending = new Map<string, Pending>();
  constructor(public cfg: OidcConfig) {}

  private async getJson(url: string, init?: RequestInit): Promise<any> {
    if (!this.cfg.allow_http && !url.startsWith('https://')) throw new SsoError('provider', `refusing a non-https provider URL: ${url}`);
    const r = await fetch(url, { ...init, signal: AbortSignal.timeout(8000) });
    const t = await r.text();
    let j: any;
    try {
      j = JSON.parse(t);
    } catch {
      throw new SsoError('provider', `${url} did not answer with JSON (${r.status})`);
    }
    if (!r.ok) throw new SsoError('provider', `${url}: ${j.error_description || j.error || r.status}`);
    return j;
  }

  async discovery(): Promise<Discovery> {
    if (this.disc && Date.now() - this.disc.at < 3600_000) return this.disc.d;
    const d = (await this.getJson(`${this.cfg.issuer}/.well-known/openid-configuration`)) as Discovery;
    // the document must describe exactly the issuer we trust (Entra ID: one tenant, never "common")
    if (d.issuer !== this.cfg.issuer) throw new SsoError('provider', `the provider says its issuer is ${d.issuer}, not ${this.cfg.issuer}`);
    this.disc = { d, at: Date.now() };
    return d;
  }

  private async key(kid: string): Promise<any> {
    const d = await this.discovery();
    const find = () => this.jwks?.keys.find((k) => k.kid === kid);
    if (!this.jwks || Date.now() - this.jwks.at > 3600_000 || (!find() && Date.now() - this.lastJwksFetch > 30_000)) {
      this.lastJwksFetch = Date.now();
      const j = await this.getJson(d.jwks_uri);
      this.jwks = { keys: Array.isArray(j.keys) ? j.keys : [], at: Date.now() };
    }
    const k = find();
    if (!k) throw new SsoError('token', 'the token was signed with a key the provider does not publish');
    return k;
  }

  /** Where to send the browser, and the state value to bind to it (a cookie). */
  async start(): Promise<{ url: string; state: string }> {
    const d = await this.discovery();
    const now = Date.now();
    for (const [s, p] of this.pending) if (now - p.created > 600_000) this.pending.delete(s);
    if (this.pending.size > 10_000) throw new SsoError('busy', 'too many sign-ins in progress');
    const state = b64u(randomBytes(24));
    const nonce = b64u(randomBytes(24));
    const verifier = b64u(randomBytes(48));
    this.pending.set(state, { nonce, verifier, created: now });
    const q = new URLSearchParams({
      response_type: 'code',
      client_id: this.cfg.client_id,
      redirect_uri: this.cfg.redirect_uri,
      scope: this.cfg.scopes,
      state,
      nonce,
      code_challenge: b64u(createHash('sha256').update(verifier).digest()),
      code_challenge_method: 'S256',
      response_mode: 'query',
    });
    return { url: `${d.authorization_endpoint}?${q}`, state };
  }

  /** The provider sent the browser back: exchange the code, check the ID token, decide the role. */
  async finish(code: string, state: string, cookieState: string | undefined): Promise<SsoUser> {
    const p = this.pending.get(state);
    if (!p || !cookieState || cookieState !== state) throw new SsoError('state', 'this sign-in was not started from this browser, or it took too long');
    this.pending.delete(state); // one use
    if (Date.now() - p.created > 600_000) throw new SsoError('state', 'the sign-in took too long');
    const d = await this.discovery();
    const form = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: this.cfg.redirect_uri, client_id: this.cfg.client_id, code_verifier: p.verifier });
    if (this.cfg.client_secret) form.set('client_secret', this.cfg.client_secret);
    const t = await this.getJson(d.token_endpoint, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form.toString() });
    if (typeof t.id_token !== 'string') throw new SsoError('token', 'the provider returned no ID token');
    const claims = await this.verifyIdToken(t.id_token, p.nonce);
    return this.role(claims);
  }

  async verifyIdToken(jwt: string, nonce: string): Promise<any> {
    const parts = jwt.split('.');
    if (parts.length !== 3) throw new SsoError('token', 'not a JWT');
    let hdr: any, c: any;
    try {
      hdr = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
      c = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
    } catch {
      throw new SsoError('token', 'unreadable token');
    }
    const algs: Record<string, string> = { RS256: 'RSA-SHA256', ES256: 'SHA256' };
    if (!algs[hdr.alg] || typeof hdr.kid !== 'string') throw new SsoError('token', `token algorithm ${hdr.alg} is not accepted`);
    const jwk = await this.key(hdr.kid);
    if ((hdr.alg === 'RS256' && jwk.kty !== 'RSA') || (hdr.alg === 'ES256' && jwk.kty !== 'EC')) throw new SsoError('token', 'key type does not match the algorithm');
    const pub = createPublicKey({ key: jwk as JsonWebKey, format: 'jwk' });
    const ok = cverify(algs[hdr.alg], Buffer.from(`${parts[0]}.${parts[1]}`), hdr.alg === 'ES256' ? { key: pub, dsaEncoding: 'ieee-p1363' } : pub, Buffer.from(parts[2], 'base64url'));
    if (!ok) throw new SsoError('token', 'bad signature');
    const now = Math.floor(Date.now() / 1000);
    const d = await this.discovery();
    if (c.iss !== d.issuer) throw new SsoError('token', `issuer ${c.iss} is not ${d.issuer}`);
    const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
    if (!aud.includes(this.cfg.client_id)) throw new SsoError('token', 'the token is for another application');
    if (aud.length > 1 && c.azp !== this.cfg.client_id) throw new SsoError('token', 'the token was issued to another application (azp)');
    if (typeof c.exp !== 'number' || c.exp < now - 60) throw new SsoError('token', 'the token has expired');
    if (typeof c.iat === 'number' && c.iat > now + 120) throw new SsoError('token', 'the token is from the future');
    if (c.nonce !== nonce) throw new SsoError('token', 'the token does not belong to this sign-in (nonce)');
    if (this.cfg.tenant && c.tid !== this.cfg.tenant) throw new SsoError('token', 'the token is from another tenant');
    return c;
  }

  role(c: any): SsoUser {
    const roles: string[] = Array.isArray(c.roles) ? c.roles.filter((x: unknown) => typeof x === 'string') : [];
    const overage = (c._claim_names && typeof c._claim_names === 'object' && this.cfg.groups_claim in c._claim_names) || c.hasgroups === true || c.hasgroups === 'true';
    const groups: string[] = !overage && Array.isArray(c[this.cfg.groups_claim]) ? c[this.cfg.groups_claim].filter((x: unknown) => typeof x === 'string') : [];
    const has = (want: string[], have: string[]) => want.some((w) => have.includes(w));
    const user = c.preferred_username || c.email || c.upn || c.name || c.sub;
    const subject = c.oid || c.sub;
    // an e-mail address or domain counts only when the provider says it verified the address
    const verified = c.email_verified === true || c.email_verified === 'true';
    const email = verified && typeof c.email === 'string' ? [c.email.toLowerCase()] : [];
    const hd = verified && typeof c.hd === 'string' ? [c.hd.toLowerCase()] : [];
    const extra = { email: email[0], groups };
    if (has(this.cfg.admin_roles, roles) || has(this.cfg.admin_groups, groups) || has(this.cfg.admin_users ?? [], email) || has(this.cfg.admin_domains ?? [], hd))
      return { role: 'admin', user, subject, ...extra };
    if (has(this.cfg.viewer_roles, roles) || has(this.cfg.viewer_groups, groups) || has(this.cfg.viewer_users ?? [], email) || has(this.cfg.viewer_domains ?? [], hd))
      return { role: 'viewer', user, subject, ...extra };
    if (overage && (this.cfg.admin_groups.length || this.cfg.viewer_groups.length))
      throw new SsoError('groups_overage', 'your account is in too many groups for them to be in the token; ask for the AINEB app role instead');
    const e = new SsoError('no_role', `you are not assigned to this console (app role ${this.cfg.admin_roles[0]} or ${this.cfg.viewer_roles[0]})`);
    e.who = { user, subject, email: email[0], groups };
    throw e;
  }
}
