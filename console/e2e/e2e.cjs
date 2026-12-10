// Setup wizard and console sign-in end to end, in a real browser against the real binaries and a stand-in Entra ID over HTTPS.
const { chromium } = require('playwright');
const { execFileSync, execSync } = require('child_process');
const fs = require('fs');
// E: this run's working folder (stand-in IdP state, keys, screenshots); T: the native trial folder (deploy/compose run
// natively); B: the engine's release binaries. See README.md in this folder.
const E = process.env.E2E_DIR, T = process.env.TRIAL_DIR, B = process.env.AINEB_BIN;
if (!E || !T || !B) throw new Error('set E2E_DIR, TRIAL_DIR and AINEB_BIN');
const idp = JSON.parse(fs.readFileSync(`${E}/idp.json`));
const tool = (...a) => execFileSync(`${B}/aineb-tool`, a).toString().trim();
const results = [];
const check = (id, label, ok, seen) => { results.push({ id, label, ok: !!ok, seen: String(seen ?? '').slice(0, 200) }); console.log(`${ok ? 'PASS' : 'FAIL'} ${id} ${label} ${seen ?? ''}`.slice(0, 260)); };
const personToken = (who, aud = 'api://aineb') => JSON.parse(execSync(`curl -s --cacert ${E}/ca.pem "${idp.issuer}/test-token?who=${who}&aud=${encodeURIComponent(aud)}"`).toString()).access_token;
const exchange = (who, agent) => {
  fs.writeFileSync(`${E}/person-${who}.txt`, personToken(who));
  fs.mkdirSync(`${E}/agent-${who}`, { recursive: true });
  return execFileSync('node', [`${__dirname}/exchange.mjs`, 'http://127.0.0.1:7440', `${E}/person-${who}.txt`, agent, `${E}/agent-${who}`]).toString().trim();
};
const send = (who, method, path, body) => {
  const a = ['request', '--sk', `${E}/agent-${who}/agent.key`, '--token', fs.readFileSync(`${E}/agent-${who}/pass.txt`, 'utf8'), '--gw-id', 'gw-trial', '--method', method, '--url', `http://127.30.77.13:8443${path}`];
  if (body) a.push('--body', body);
  const out = tool(...a);
  return { status: Number(out.split(' ')[1]), body: out.split('\n').slice(1).join('\n') };
};
const shot = async (p, name) => p.screenshot({ path: `${E}/shots/${name}.png`, fullPage: false });

(async () => {
  fs.mkdirSync(`${E}/shots`, { recursive: true });
  const b = await chromium.launch();
  const ctx = await b.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, ignoreHTTPSErrors: true });
  const p = await ctx.newPage();
  const errors = [];
  p.on('pageerror', (e) => errors.push(e.message));

  // ---------------------------------------------------------------- console sign-in with the identity provider
  const ssoAs = async (who) => {
    await p.goto('http://127.0.0.1:8080/');
    await p.click('text=Sign in with your organisation account');
    await p.click(`text=${who}`);
    await p.waitForLoadState('networkidle');
  };
  await p.goto('http://127.0.0.1:8080/');
  await p.waitForSelector('text=Sign in with your organisation account');
  check('S1', 'sign-in page offers the organisation account; the password is behind emergency access', (await p.isVisible('text=Emergency access with the console password')) && !(await p.isVisible('input[type=password]')));
  await shot(p, '01-sign-in');
  await ssoAs('Li Wei');
  check('S2', 'a person with no AINEB app role is refused, and told why', await p.isVisible('text=not assigned to this console'), p.url());
  await ssoAs('Ana Ruiz');
  check('S3', 'groups overage without an app role is refused', await p.isVisible('text=not assigned') || await p.isVisible('text=too many groups'), p.url());
  await ssoAs('Sam Okafor');
  await p.click('[aria-label="Your account"]');
  await p.waitForSelector('[role=menu] >> text=read-only');
  check('S4', 'AINEB.Viewer signs in read-only', await p.isVisible('[role=menu] >> text=sam@acme.test'));
  await p.click('[role=menu] >> text=Sign out');
  await ssoAs('Priya Shah');
  await p.click('[aria-label="Your account"]');
  await p.waitForSelector('[role=menu] >> text=administrator');
  check('S5', 'AINEB.Admin signs in as administrator', await p.isVisible('[role=menu] >> text=priya@acme.test'));
  await p.keyboard.press('Escape');

  // ---------------------------------------------------------------- 1. connect the identity provider
  await p.goto('http://127.0.0.1:8080/#/setup');
  await p.waitForSelector('text=Connect your identity provider');
  await p.click('text=Another OpenID Connect provider');
  const fill = (label, v) => p.fill(`label:has-text("${label}") >> input`, v);
  await fill('Name in AINEB', 'entra');
  await fill('Issuer', idp.issuer);
  await fill('Signing keys (JWKS) URL', `${idp.issuer}/keys`);
  await fill("Claim with the person's id", 'oid');
  await fill('Claim with their groups', 'groups');
  await fill('CA certificate file', `${E}/ca.pem`);
  await fill('Audience', 'api://aineb');
  await p.fill('label:has-text("A real token") >> textarea', personToken('priya', 'api://wrong'));
  await p.click('button:text-is("Test")');
  await p.waitForSelector('text=Not working yet');
  check('P1', 'a token for the wrong audience fails the test, saying why', await p.isVisible('text=aud'), await p.textContent('[role=status]'));
  check('P2', 'nothing can be saved before a test passes', await p.isDisabled('button:has-text("Save the provider")'));
  await p.fill('label:has-text("A real token") >> textarea', personToken('ana'));
  await p.click('button:text-is("Test")');
  await p.waitForSelector('text=groups overage');
  check('P3', 'the test shows a groups overage with what to do about it', await p.isVisible('text=groups assigned to the application'));
  await p.fill('label:has-text("A real token") >> textarea', personToken('priya'));
  await p.click('button:text-is("Test")');
  await p.waitForSelector('text=The token is valid');
  check('P4', "a real token is verified: who it is and their groups", (await p.isVisible('text=priya@acme.test')) && (await p.isVisible('text=grp-finance-7c1e')), await p.textContent('[role=status]'));
  await shot(p, '02-provider-tested');
  await p.click('button:has-text("Save the provider")');
  await p.waitForSelector('text=entra is connected');
  check('P5', 'saved: the identity service accepts the provider at once', true);

  // ---------------------------------------------------------------- 2. groups to agents
  await p.reload();
  await p.waitForSelector('text=Decide which groups may use which agents');
  await fill('Group id', 'grp-finance-7c1e');
  await fill('Agents', 'spiffe://trial.local/agent/finance/*');
  await p.fill('section:has-text("Decide which groups") label:has-text("Tenant") >> input', 'trial');
  await p.click('button:text-is("Preview")');
  await p.waitForSelector('text=Nobody seen so far');
  check('G1', 'preview before anyone has exchanged: nobody affected yet', true);
  await p.click('button:has-text("Add the grant")');
  await p.waitForSelector('text=Added g-');
  const ex1 = exchange('priya', 'spiffe://trial.local/agent/finance/ledger');
  check('G2', 'Priya (finance group) gets a pass for a finance agent through the group grant', ex1.startsWith('200'), ex1);
  const ex2 = exchange('sam', 'spiffe://trial.local/agent/finance/ledger');
  check('G3', 'Sam (not in finance) is refused', ex2.startsWith('403'), ex2);
  const ex3 = exchange('ana', 'spiffe://trial.local/agent/finance/ledger');
  check('G4', 'Ana (groups overage) is refused, with the reason', ex3.includes('overage'), ex3);
  await p.fill('section:has-text("Decide which groups") label:has-text("Group id") >> input', 'grp-staff-02aa');
  await p.fill('section:has-text("Decide which groups") label:has-text("Agents") >> input', 'spiffe://trial.local/agent/finance/ledger');
  await p.fill('section:has-text("Decide which groups") label:has-text("Policy class") >> input', '3');
  await p.click('button:text-is("Preview")');
  await p.waitForSelector('text=For the');
  const pvText = await p.textContent('section:has-text("Decide which groups") [role=status]');
  check('G5', 'preview of a staff grant names who would gain access now that people have been seen (Sam: no access to this grant), and that Priya would move to the more specific grant', /0000000000sam with ledger: no access → this grant/.test(pvText) && /priya with ledger: grant g-[0-9a-f]+ → this grant/.test(pvText), pvText);
  await shot(p, '03-grant-preview');

  // ---------------------------------------------------------------- 3. keys and approvers
  check('K1', 'the gateway trusts the identity service signing key', await p.isVisible("text=gw-trial trusts the identity service's key"));
  await p.fill('section:has-text("Keys and approvers") label:has-text("name") >> input', 'priya-laptop');
  await p.click('button:has-text("Start enrolling")');
  const pre = await p.textContent('pre:has-text("aineb-tool enroll")');
  const ch = pre.match(/--challenge ([0-9a-f]{64})/)[1];
  try { fs.unlinkSync(`${E}/priya-laptop.key`); } catch {}
  tool('keygen', `${E}/priya-laptop.key`);
  const forged = tool('enroll', '--sk', `${T}/secrets/agent.key`, '--challenge', ch).split(' ');
  const real = tool('enroll', '--sk', `${E}/priya-laptop.key`, '--challenge', ch).split(' ');
  await p.fill('label:has-text("Paste the line") >> input', `${real[0]} ${forged[1]}`);
  await p.click('button:text-is("Enroll")');
  await p.waitForSelector('text=does not match');
  check('K2', 'a signature by another key does not enroll the approver', true);
  await p.fill('label:has-text("Paste the line") >> input', real.join(' '));
  await p.click('button:text-is("Enroll")');
  await p.waitForSelector('text=priya-laptop can approve now');
  check('K3', 'the approver proves possession and is added to every gateway', true);

  // ---------------------------------------------------------------- 4. checks
  const checksText = await p.textContent('section:has-text("Check every dependency")');
  check('C1', 'Redis answers a real write', /redis answered a write/.test(checksText), '');
  check('C2', 'the WAF passes an ordinary request and blocks a SQL injection probe', /blocks a SQL injection probe/.test(checksText), '');
  check('C3', 'the revocation heartbeat is fresh', /heartbeat \d+ ms ago/.test(checksText), '');
  await p.locator('section:has-text("Check every dependency")').screenshot({ path: `${E}/shots/04-checks.png` });

  // ---------------------------------------------------------------- 5. routes
  const addRoute = async (label, prefix) => {
    await p.selectOption('section:has-text("Add the destinations") select', { label });
    await p.fill('section:has-text("Add the destinations") label:has-text("Path") >> input', prefix);
    await p.click('button:has-text("Add to every gateway")');
    await p.getByText(prefix, { exact: true }).waitFor();
  };
  await addRoute('Read outside content (the web, email, tickets)', '/news');
  await addRoute('Move money', '/invoices/pay');
  check('R1', 'two routes from templates are live on the gateway', send('priya', 'GET', '/news/today').status === 200);

  // ---------------------------------------------------------------- 6. watch-only, then enforce
  await p.click('button:has-text("Turn watch-only on")');
  await p.waitForSelector('text=Watch-only on every gateway');
  const w1 = send('priya', 'GET', '/hr/salaries');
  const w2 = send('priya', 'POST', '/invoices/pay/7', '{"to":"Halden Office Supplies","amount_eur":420}');
  check('W1', 'watch-only: an unlisted destination and a payment after outside content go through', w1.status === 200 && w2.status === 200, `${w1.status} ${w2.status}`);
  await p.goto('http://127.0.0.1:8080/#/live');
  await p.click('[role=group][aria-label=Show] >> text=Watch-only');
  await p.getByText('/hr/salaries').first().waitFor();
  check('W2', 'Live shows them as would be refused / would be held', (await p.isVisible('text=Would be refused')) && (await p.isVisible('text=Would be held')));
  await shot(p, '05-watch-only-live');
  await p.goto('http://127.0.0.1:8080/#/setup');
  await p.click('button:has-text("Start enforcing")');
  await p.waitForSelector('text=Enforcing on every gateway');
  const e1 = send('priya', 'GET', '/hr/salaries');
  const e2 = send('priya', 'POST', '/invoices/pay/8', '{"to":"Halden Office Supplies","amount_eur":980}');
  check('W3', 'enforcing again: the unlisted destination is refused, the payment held', e1.status === 404 && e2.status === 403, `${e1.status} ${e2.status}`);

  // ---------------------------------------------------------------- the enrolled approver approves the held payment
  await p.goto('http://127.0.0.1:8080/#/approvals');
  await p.click('text=Review >> nth=0');
  const cmd = await p.textContent('pre:has-text("aineb-tool approve")');
  const arg = (k) => cmd.match(new RegExp(`--${k} (\\S+)`))[1];
  await p.fill('textarea', tool('approve', '--sk', `${E}/priya-laptop.key`, '--approver', 'priya-laptop', '--session', arg('session'), '--action-hash', arg('action-hash'), '--epoch', arg('epoch'), '--ttl', '300'));
  await p.click('text=Submit the approval');
  await p.click('[role=tab]:has-text("Decided")');
  await p.waitForSelector('text=Approved, waiting for the agent to retry');
  const paid = send('priya', 'POST', '/invoices/pay/8', '{"to":"Halden Office Supplies","amount_eur":980}');
  check('A1', 'the newly enrolled approver approves; the agent retry goes through', paid.status === 200, paid.status);

  // ---------------------------------------------------------------- 7. emergency password
  await p.goto('http://127.0.0.1:8080/#/setup');
  check('E0', 'the wizard shows single sign-on as done', await p.waitForSelector('text=Single sign-on is on', { timeout: 10000 }).then(() => true, () => false));
  await p.click('[aria-label="Your account"]');
  await p.click('[role=menu] >> text=Sign out');
  await p.click('text=Emergency access with the console password');
  await p.fill('input[type=password]', 'e2e-emergency-password');
  await p.click('button[type=submit]');
  await p.waitForSelector('text=signed in with the emergency password');
  check('E1', 'the emergency password works and the console says it is logged', true);
  const log = fs.readFileSync(`${E}/console.log`, 'utf8');
  check('E2', 'the console log records the emergency sign-in and the refused sign-ins', log.includes('"event":"emergency_sign_in"') && log.includes('"code":"no_role"'), '');
  await shot(p, '06-emergency');
  check('X1', 'no page errors in the browser', errors.length === 0, errors.join(' | '));
  fs.writeFileSync(`${E}/e2e-results.json`, JSON.stringify({ passed: results.filter((r) => r.ok).length, total: results.length, results }, null, 2));
  console.log(`${results.filter((r) => r.ok).length} of ${results.length} passed`);
  await b.close();
})().catch((e) => { console.error('ABORT', e.message.split('\n')[0]); fs.writeFileSync(`${E}/e2e-results.json`, JSON.stringify({ aborted: e.message, results }, null, 2)); process.exit(1); });
