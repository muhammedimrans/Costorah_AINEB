// v2 projects (design test 22): the console's project screens in a real browser against a real gateway and
// aineb-projects, signed in as three people. Start the stack with projects.sh first. See README.md in this folder.
const { chromium } = require('playwright');
const L = process.env.E2E_DIR;
if (!L) throw new Error('set E2E_DIR (the same as for projects.sh)');
const errors = [];
const A = 'http://127.0.0.1:18080', B = 'http://127.0.0.1:18081';
const shots = `${L}/shots`;
require('fs').mkdirSync(shots, { recursive: true });
const results = [];
const check = (name, ok, detail = '') => {
  results.push({ name, ok: !!ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ` (${detail})` : ''}`);
};

async function session(browser, base, pw, viewport = { width: 1440, height: 1000 }) {
  const ctx = await browser.newContext({ viewport, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto(base + '/');
  await page.fill('input[type=password]', pw);
  await page.click('button[type=submit]');
  await page.waitForSelector('#main');
  return { ctx, page, base };
}
const shot = async (page, n) => { await new Promise((r) => setTimeout(r, 900)); await page.screenshot({ path: `${shots}/${n}.png`, fullPage: false }); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const browser = await chromium.launch();
  const priya = await session(browser, B, 'priya-password-1');
  const lead = await session(browser, A, 'lead-password-1');
  const sam = await session(browser, B, 'sam-password-12');

  // 1. Priya asks for a project
  let p = priya.page;
  await p.goto(B + '/#/projects');
  await p.getByRole('button', { name: 'Request a project' }).click();
  await p.getByLabel('Project id').fill('finance');
  await p.getByLabel('Name').fill('Finance');
  await p.getByLabel('What it is for').fill('Invoice and payment agents');
  await p.getByLabel('Agent prefix').fill('spiffe://acme/agent/finance/');
  await p.getByLabel('Project admins').fill('priya@acme.test, sam@acme.test');
  await shot(p, '01-request-drawer');
  await p.getByRole('button', { name: 'Send the request' }).click();
  await p.getByText('Your requests').waitFor();
  check('a person can request a project', true);
  await shot(p, '02-request-waiting');

  // 2. The company admin approves it
  let l = lead.page;
  await l.goto(A + '/#/projects');
  await l.getByText('Waiting for your decision').waitFor();
  await shot(l, '03-admin-queue');
  await l.getByRole('button', { name: 'Approve' }).click();
  await l.getByText('Up to date').first().waitFor();
  check('the company admin approves it and it becomes a project card', true);

  // 3. Priya adds a route: loosens; she cannot approve her own
  await p.goto(B + '/#/projects?p=finance&tab=routes');
  await p.getByRole('button', { name: 'Add a route' }).click();
  await p.getByLabel(/^Path/).fill('/invoices');
  await p.getByLabel('Upstream').fill('api.example.com:443');
  await p.getByLabel('Note for the reviewer').fill('read invoices');
  await shot(p, '04-route-drawer');
  await p.getByRole('button', { name: 'Propose the change' }).click();
  await p.getByText('#1 read invoices').waitFor();
  const loosens = await p.getByText('Loosens', { exact: true }).isVisible();
  const myApprove = p.getByRole('button', { name: 'Approve', exact: true });
  check('adding a route is a loosening change', loosens);
  check('the author cannot approve a loosening change', await myApprove.isDisabled());
  await shot(p, '05-change-loosens');

  // 4. Sam (the other project admin) approves; it runs watch-only; he enforces
  let s = sam.page;
  await s.goto(B + '/#/projects?p=finance&tab=changes');
  await s.getByText('#1 read invoices').waitFor();
  await s.getByRole('button', { name: 'Approve', exact: true }).click();
  await s.getByText('Watch-only', { exact: true }).waitFor();
  check('a second project admin approves it into watch-only', true);
  await s.getByRole('button', { name: 'Enforce' }).click();
  await s.getByText('Nothing waiting', { exact: true }).waitFor();
  check('watch-only change is enforced', true);
  await s.goto(B + '/#/projects?p=finance&tab=routes');
  await s.getByRole('cell', { name: '/invoices' }).waitFor();
  check('the route is live', true);
  await shot(s, '06-routes-live');

  // 5. A money route is high risk: a project admin cannot approve it, the company admin can
  await p.goto(B + '/#/projects?p=finance&tab=routes');
  await p.getByRole('button', { name: 'Add a route' }).click();
  await p.getByLabel(/^Path/).fill('/pay');
  await p.getByLabel('What it does').selectOption('money');
  await p.getByLabel('Rule').selectOption('needs_approval');
  await p.getByLabel('Upstream').fill('pay.example.com:443');
  await p.getByLabel('Note for the reviewer').fill('payments, held for a person');
  await p.getByRole('button', { name: 'Propose the change' }).click();
  await p.getByText('#2 payments, held for a person').waitFor();
  check('a money route is high risk', await p.getByText('High risk', { exact: true }).isVisible());
  await s.goto(B + '/#/projects?p=finance&tab=changes');
  await s.getByText('#2 payments').waitFor();
  check('a project admin cannot approve a high-risk change', await s.getByRole('button', { name: 'Approve', exact: true }).isDisabled());
  await l.goto(A + '/#/projects?p=finance&tab=changes');
  await l.getByText('#2 payments').waitFor();
  await shot(l, '07-high-risk-admin');
  await l.getByRole('button', { name: 'Approve', exact: true }).click();
  await l.getByText('Watch-only', { exact: true }).waitFor();
  await l.getByRole('button', { name: 'Enforce' }).click();
  await l.getByText('Nothing waiting', { exact: true }).waitFor();
  check('the company admin approves and enforces it', true);

  // 5b. Going back to release 1 removes /pay: that only tightens, so a project admin applies it at once
  await p.goto(B + '/#/projects?p=finance&tab=routes');
  await p.getByRole('cell', { name: '/pay' }).waitFor();
  await p.locator('li', { hasText: 'Release 1' }).getByRole('button', { name: 'Propose going back' }).click();
  await p.waitForURL(/tab=changes/);
  await p.getByText('Tightens', { exact: true }).waitFor();
  await shot(p, '07b-rollback');
  await p.getByRole('button', { name: 'Apply', exact: true }).click();
  await p.getByText('Nothing waiting', { exact: true }).waitFor();
  await p.goto(B + '/#/projects?p=finance&tab=routes');
  await p.getByRole('cell', { name: '/invoices' }).waitFor();
  check('rolling back to release 1 tightens, applies at once, and /pay is gone', !(await p.getByRole('cell', { name: '/pay' }).count()));

  // 6. People: Priya (owner) adds an approver
  await p.goto(B + '/#/projects?p=finance&tab=people');
  await p.getByLabel('Who').fill('dana@acme.test');
  await p.getByRole('button', { name: 'Approver', exact: true }).click();
  await p.getByRole('button', { name: 'Add', exact: true }).click();
  await p.getByText('dana@acme.test').waitFor();
  check('the owner adds an approver', true);
  await shot(p, '08-people');

  // 6b. Access (M4): give a member access to the project's agents; it lands in the identity service as a project grant
  await p.goto(B + '/#/projects?p=finance&tab=access');
  await p.getByText('Nobody yet', { exact: false }).waitFor();
  await p.getByLabel('Who').selectOption('person:dana@acme.test');
  await p.getByLabel(/^Agents/).fill('spiffe://acme/agent/finance/*');
  await p.getByLabel('Why').fill('dana approves and runs finance agents');
  await p.getByRole('button', { name: 'Give access', exact: true }).click();
  await p.getByText('dana approves and runs finance agents').waitFor();
  const idsTok = require('fs').readFileSync(`${L}/ids/admin_token.txt`, 'utf8').trim();
  const ids = await (await fetch('http://127.0.0.1:17441/v1/grants', { headers: { authorization: `Bearer ${idsTok}` } })).json();
  const inIds = ids.grants.some((g) => g.project === 'finance' && g.email === 'dana@acme.test' && g.agent === 'spiffe://acme/agent/finance/*');
  check('a project admin gives a member access; it is a project grant in the identity service', inIds);
  await p.getByLabel(/^Agents/).fill('spiffe://acme/agent/*');
  await p.getByRole('button', { name: 'Give access', exact: true }).click();
  await p.getByText(/agent: one agent/).waitFor();
  check('access wider than the project is refused, with the reason shown', true);
  const table = await (await fetch('http://127.0.0.1:17441/v1/projects/table', { headers: { authorization: `Bearer ${idsTok}` } })).json();
  check('the identity service holds the signed list of projects and people', table.projects?.some((x) => x.id === 'finance' && x.members === 3), JSON.stringify(table.projects));
  await shot(p, '08b-access');
  await s.goto(B + '/#/projects?p=finance&tab=access');
  await s.getByText('dana approves and runs finance agents').waitFor();
  await s.getByRole('button', { name: 'Remove' }).click();
  await s.getByRole('button', { name: 'Yes', exact: true }).click();
  await s.getByText('Nobody yet', { exact: false }).waitFor();
  check('the other project admin removes it', true);

  // 7. Keys: a read+propose key, shown once
  await p.goto(B + '/#/projects?p=finance&tab=keys');
  await p.getByLabel('Label').fill('ci');
  await p.getByText('Propose changes', { exact: true }).click();
  await p.getByRole('button', { name: 'Create' }).click();
  await p.getByText(/shown once/).first().waitFor();
  const keyText = await p.locator('.mono').filter({ hasText: 'aineb_pk_' }).first().textContent();
  check('a project key is created and shown once', /^aineb_pk_/.test(keyText || ''), (keyText || '').slice(0, 14) + '…');
  await shot(p, '09-keys');
  await p.getByRole('button', { name: 'Done' }).click();

  // 8. Overview: the bundle reached the gateway; the log verifies
  await wait(4000);
  await p.goto(B + '/#/projects?p=finance');
  await p.getByText('On the gateways').waitFor();
  await wait(1500);
  const upToDate = await p.getByText('Up to date').first().isVisible();
  check('the gateway holds the latest signed bundle', upToDate);
  await shot(p, '10-overview');
  await p.goto(B + '/#/projects?p=finance&tab=log');
  await p.getByText(/Verified: \d+ records/).waitFor({ timeout: 10000 }).catch(() => {});
  check('the project log verifies on the gateway', await p.getByText(/Verified: \d+ records/).isVisible());
  await shot(p, '11-log');

  // 9. Switcher and the held tab
  await p.goto(B + '/#/overview');
  await p.getByRole('button', { name: /Switch project/ }).click();
  await p.getByRole('menuitem', { name: /Finance/ }).click();
  await p.waitForURL(/#\/projects\?p=finance/);
  check('the project switcher opens a project from any screen', true);
  await p.goto(B + '/#/projects?p=finance&tab=held');
  await p.getByText('Nothing waiting', { exact: true }).waitFor();
  check('the held tab answers (no held requests yet)', true);

  // 9b. Each person sees only their projects: the company admin makes "ops" for himself; Priya and Sam don't see it
  await l.goto(A + '/#/projects');
  await l.getByRole('button', { name: 'Request a project' }).click();
  await l.getByLabel('Project id').fill('ops');
  await l.getByLabel('Name').fill('Operations');
  await l.getByLabel('Agent prefix').fill('spiffe://acme/agent/ops/');
  await l.getByRole('button', { name: 'Send the request' }).click();
  await l.getByText('Waiting for your decision').waitFor();
  await l.getByRole('button', { name: 'Approve' }).click();
  await l.getByText('Operations', { exact: true }).waitFor();
  for (const [who, pg] of [['priya', p], ['sam', s]]) {
    await pg.goto(B + '/#/overview');
    await pg.goto(B + '/#/projects');
    await pg.getByText('Finance', { exact: true }).first().waitFor();
    await wait(500);
    const seesOps = await pg.getByText('Operations', { exact: true }).count();
    const r = await pg.evaluate(() => fetch('/api/projects/ops', { headers: { 'x-aineb-console': '1' } }).then((x) => x.status));
    check(`${who} sees only their projects (not "ops"; asking for it directly: ${r})`, seesOps === 0 && r === 404);
  }
  await shot(l, '09b-admin-two-projects');

  // 10. Phone width
  const phone = await session(browser, B, 'priya-password-1', { width: 390, height: 844 });
  const ph = phone.page;
  for (const [tab, n] of [['', '12-phone-overview'], ['changes', '13-phone-changes'], ['routes', '14-phone-routes'], ['people', '15-phone-people']]) {
    await ph.goto(B + `/#/projects?p=finance${tab ? `&tab=${tab}` : ''}`);
    await wait(900);
    const w = await ph.evaluate(() => document.documentElement.scrollWidth);
    check(`phone: ${tab || 'overview'} fits 390 px`, w <= 392, `scrollWidth ${w}`);
    await ph.screenshot({ path: `${shots}/${n}.png` });
  }
  await ph.goto(B + '/#/projects');
  await wait(700);
  await ph.screenshot({ path: `${shots}/16-phone-list.png` });

  check('no script errors in any page', errors.length === 0, errors.slice(0, 3).join(' | '));
  require('fs').writeFileSync(`${__dirname}/last-run-projects.json`, JSON.stringify({ at: new Date().toISOString(), passed: results.filter((r) => r.ok).length, total: results.length, results }, null, 2));
  console.log(`${results.filter((r) => r.ok).length}/${results.length}`);
  await browser.close();
})().catch((e) => {
  console.error('E2E ERROR', e.message);
  process.exit(1);
});
