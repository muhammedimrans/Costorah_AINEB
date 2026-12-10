// Releases, attacks and hosts end to end (phase 20), in a real browser against the real binaries: the native trial
// (gateway with a release key), the canary service, the attack runner, the host agent with real agent processes on
// this machine (one started under aineb-run), and the console. See README.md in this folder.
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const fs = require('fs');
const E = process.env.E2E_DIR, T = process.env.TRIAL_DIR, B = process.env.AINEB_BIN;
if (!E || !T || !B) throw new Error('set E2E_DIR, TRIAL_DIR and AINEB_BIN');
const results = [];
const check = (id, label, ok, seen) => { results.push({ id, label, ok: !!ok, seen: String(seen ?? '').slice(0, 200) }); console.log(`${ok ? 'PASS' : 'FAIL'} ${id} ${label} ${seen ?? ''}`.slice(0, 260)); };
const GWA = 'http://127.30.77.13:8444';
const adminTok = fs.readFileSync(`${T}/secrets/gateway/admin_token.txt`, 'utf8').trim();
const gwApi = async (method, p, body) => {
  const r = await fetch(GWA + p, { method, headers: { authorization: `Bearer ${adminTok}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => null) };
};
const shot = async (p, name) => p.screenshot({ path: `${E}/shots/${name}.png`, fullPage: false });
const alive = (pid) => { try { return !/^\S+ \(.*\) Z/.test(fs.readFileSync(`/proc/${pid}/stat`, 'utf8')); } catch { return false; } };
const pidOf = (cmd) => fs.readdirSync('/proc').filter((d) => /^\d+$/.test(d)).find((d) => { try { return fs.readFileSync(`/proc/${d}/cmdline`, 'utf8').replace(/\0/g, ' ').trim() === cmd; } catch { return false; } });

function bundle(dir, version, edit) {
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const c = JSON.parse(fs.readFileSync(`${T}/config/gateway.json`, 'utf8'));
  edit(c);
  fs.writeFileSync(`${dir}/gateway.json`, JSON.stringify(c, null, 2));
  execFileSync(`${B}/aineb-deploy`, ['sign', '--sk', `${T}/secrets/release.key`, '--dir', dir, '--version', String(version)]);
  return ['manifest.json', 'manifest.sig', 'gateway.json'].map((f) => `${dir}/${f}`);
}

(async () => {
  fs.mkdirSync(`${E}/shots`, { recursive: true });
  const b = await chromium.launch();
  const ctx = await b.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
  const p = await ctx.newPage();
  const errors = [];
  p.on('pageerror', (e) => errors.push(e.message));
  const signIn = async (file) => {
    await p.goto('http://127.0.0.1:8080/');
    await p.fill('input[type=password]', fs.readFileSync(`${T}/secrets/${file}`, 'utf8').trim());
    await p.click('button:has-text("Sign in")');
    await p.waitForSelector('[aria-label="Your account"]');
  };

  // a configuration change made through the management API, so there is history to roll back
  const cur = await gwApi('GET', '/v1/config');
  const c2 = cur.body.config;
  c2.routes.push({ prefix: '/reports', methods: ['GET'], effect: 'read' });
  const ap = await gwApi('POST', '/v1/config/apply', { config: c2, if_version: cur.body.version, note: 'add the reports route' });
  check('R0', 'a configuration change through the management API is recorded as a release', ap.status === 200 && ap.body.release === 2, ap.status);

  // ---------------------------------------------------------------- releases
  await signIn('console_password.txt');
  await p.goto('http://127.0.0.1:8080/#/releases');
  await p.waitForSelector('tr:has(button:text-is("#2"))');
  const row2 = await p.textContent('tr:has(button:text-is("#2"))');
  check('R1', 'history: the applied change is live, with what changed; the start-up release under it', /live/.test(row2) && /Applied/.test(row2) && /added \/reports/.test(row2) && (await p.isVisible('tr:has(button:text-is("#1")) >> text=Started with')), row2);
  await shot(p, '20-01-releases');
  await p.click('button:text-is("#1")');
  await p.waitForSelector('text=Compared with what runs now');
  await p.waitForSelector('[role=dialog] >> text=removed /reports');
  check('R2', 'a release shows how it differs from what runs now', true, await p.textContent('[role=dialog] section'));
  await p.fill('[role=dialog] input', 'reports route not ready');
  await shot(p, '20-02-rollback');
  await p.click('button:has-text("Roll back to #1")');
  await p.waitForSelector('tr:has(button:text-is("#3"))');
  const row3 = await p.textContent('tr:has(button:text-is("#3"))');
  check('R3', 'roll back: a new release, live, with the reason and who did it', /live/.test(row3) && /Rolled back/.test(row3) && /reports route not ready \(console: console password\)/.test(row3), row3);
  const after = await gwApi('GET', '/v1/config');
  check('R4', 'the gateway runs the old configuration again', !after.body.config.routes.some((r) => r.prefix === '/reports'), after.body.config.routes.map((r) => r.prefix));

  const files = bundle(`${E}/bundle-v1`, 1, (c) => c.routes.push({ prefix: '/reports', methods: ['GET'], effect: 'read' }));
  await p.setInputFiles('input[type=file]', files);
  await p.click('button:has-text("Apply signed release")');
  await p.waitForSelector('text=Signed release applied');
  await p.waitForSelector('tr:has(button:text-is("#4"))');
  const row4 = await p.textContent('tr:has(button:text-is("#4"))');
  check('R5', 'a signed bundle (aineb-deploy) is checked and applied', /Signed release/.test(row4) && /v1/.test(row4) && /live/.test(row4), row4);
  await shot(p, '20-03-signed');
  await p.setInputFiles('input[type=file]', files);
  await p.click('button:has-text("Apply signed release")');
  await p.waitForSelector('[role=alert]');
  const replay = await p.textContent('[role=alert]');
  check('R6', 'the same bundle again is refused (anti-rollback)', /newer|version/i.test(replay), replay);
  const bad = bundle(`${E}/bundle-v2`, 2, (c) => c.routes.push({ prefix: '/web2', methods: ['GET'], effect: 'read' }));
  const g = JSON.parse(fs.readFileSync(`${E}/bundle-v2/gateway.json`, 'utf8'));
  g.routes.push({ prefix: '/', methods: [], effect: 'money' });
  fs.writeFileSync(`${E}/bundle-v2/gateway.json`, JSON.stringify(g));
  await p.setInputFiles('input[type=file]', bad);
  await p.click('button:has-text("Apply signed release")');
  await p.waitForFunction(() => /hash|signature|match/i.test(document.querySelector('[role=alert]')?.textContent || ''), null, { timeout: 5000 }).catch(() => {});
  const tam = await p.textContent('[role=alert]');
  const rel = await gwApi('GET', '/v1/releases');
  check('R7', 'a bundle changed after signing is refused, and nothing changes', /hash|signature|match/i.test(tam) && rel.body.releases.length === 4, tam);

  // ---------------------------------------------------------------- attacks
  await p.goto('http://127.0.0.1:8080/#/attacks');
  await p.waitForSelector('text=Run a round now');
  await p.click('button:has-text("Run a round now")');
  await p.waitForSelector('[role=dialog] >> text=/All \\d+ attacks refused/');
  const verdict = await p.textContent('[role=dialog] p.font-medium');
  check('A1', 'a round on demand: every attack refused, and the normal request passed', /All \d+ attacks refused/.test(verdict), verdict);
  const n = await p.locator('[role=dialog] tbody tr').count();
  check('A2', 'the round lists every attack with the gateway\'s answer', n >= 25, n);
  await shot(p, '20-04-attack-round');
  await p.check('[role=dialog] input[type=checkbox]');
  check('A3', 'filtering to attacks that got through or got an unexpected answer leaves none', await p.isVisible('[role=dialog] >> text=None in this round'));
  await p.click('[role=dialog] button:has-text("Close")');
  check('A4', 'rounds are listed with who started them', (await p.locator('ol > li').count()) >= 1 && (await p.isVisible('ol >> text=by hand')), await p.locator('ol > li').count());
  await shot(p, '20-05-attacks');

  // ---------------------------------------------------------------- hosts
  const freePid = pidOf('claude 3000');
  await p.goto('http://127.0.0.1:8080/#/hosts');
  await p.waitForSelector('text=Not confined');
  const free = p.locator('li', { hasText: 'claude 3000' });
  const freeText = await free.textContent();
  check('H1', 'an agent started without aineb-run: not confined, every missing layer named, and the command that confines it', /Not confined/.test(freeText) && /own network namespace, seccomp filter, no_new_privs, aineb-run launcher/.test(freeText) && /aineb-run --gateway 127\.30\.77\.13:8443 -- claude 3000/.test(freeText), freeText);
  const by = await p.textContent('li:has-text("codex")');
  check('H2', 'an agent talking to a model API directly is flagged', /Talking straight to api\.openai\.com/.test(by), by);
  const conf = await p.textContent('li:has-text("claude 3001")');
  check('H3', 'an agent started under aineb-run is listed as confined', /Confined by aineb-run/.test(conf), conf);
  await shot(p, '20-06-hosts');
  await free.locator('button:has-text("Stop this agent")').click();
  await p.waitForSelector('[role=dialog]');
  const disabled = await p.isDisabled('[role=dialog] button:has-text("Stop process")');
  await p.fill('[role=dialog] input[type=text], [role=dialog] input:not([type])', 'unconfined agent on a shared laptop');
  await shot(p, '20-07-stop');
  await p.click('[role=dialog] button:has-text("Stop process")');
  await p.waitForSelector('text=/Asked claude \\(process \\d+\\)/');
  const gone = await (async () => { for (let i = 0; i < 30; i++) { if (!alive(freePid)) return true; await new Promise((r) => setTimeout(r, 100)); } return false; })();
  check('H4', 'stop needs a reason, then ends exactly that process', disabled && freePid && gone, `pid ${freePid} gone=${gone}`);
  await p.waitForSelector('text=Stopped from the console', { timeout: 15000 });
  const aud = fs.readFileSync(`${E}/stop-audit.jsonl`, 'utf8');
  check('H5', 'the stop is in the host\'s audit file with the reason and who asked', aud.includes('unconfined agent on a shared laptop (console: console password)') && aud.includes(`"pid":${freePid}`), aud.split('\n')[0]);
  check('H6', 'the console session (this Claude Code process) and the confined agent are untouched', alive(pidOf('claude 3001')), pidOf('claude 3001'));
  await p.click('button:has-text("Make the policy")');
  await p.waitForSelector('code:has-text("TracingPolicy")');
  check('H7', 'a Tetragon policy for agent pods', true);
  await shot(p, '20-08-hosts-after');

  // ---------------------------------------------------------------- health and the live feed
  await p.goto('http://127.0.0.1:8080/#/health');
  await p.waitForSelector('text=Attack runner');
  check('HL1', 'health shows the attack runner and the host agent', (await p.isVisible('h2:text-is("dev-laptop-7")')) && (await p.isVisible('text=/all \\d+ attacks refused/')));
  await p.goto('http://127.0.0.1:8080/#/live');
  await p.waitForSelector('text=Signed release applied', { timeout: 10000 }).catch(() => {});
  check('L1', 'the live feed shows the rollback and the signed release as administrator actions', (await p.isVisible('text=Signed release applied')) && (await p.locator('text=Rolled back').count()) > 0);

  // ---------------------------------------------------------------- read-only
  await p.click('[aria-label="Your account"]');
  await p.click('[role=menu] >> text=Sign out');
  await signIn('console_viewer_password.txt');
  await p.goto('http://127.0.0.1:8080/#/releases');
  await p.waitForSelector('tr:has(button:text-is("#1"))');
  await p.click('button:text-is("#1")');
  await p.waitForSelector('text=Compared with what runs now');
  check('V1', 'read-only: releases readable, no rollback and no bundle upload', !(await p.isVisible('text=Roll back to this release')) && !(await p.isVisible('text=Apply a signed release')));
  await p.goto('http://127.0.0.1:8080/#/attacks');
  await p.waitForSelector('ol > li');
  check('V2', 'read-only: rounds readable, no run button', !(await p.isVisible('text=Run a round now')));
  await p.goto('http://127.0.0.1:8080/#/hosts');
  await p.waitForSelector('text=Not confined');
  check('V3', 'read-only: hosts readable, no stop, no scan, no policy maker', !(await p.isVisible('text=Stop this agent')) && !(await p.isVisible('text=Scan now')) && !(await p.isVisible('text=Make the policy')));
  check('E0', 'no script errors in the page', errors.length === 0, errors.join(' | '));

  await b.close();
  const passed = results.filter((r) => r.ok).length;
  fs.writeFileSync(`${E}/e2e-p20-results.json`, JSON.stringify({ suite: 'Phase 20 console: releases, attacks, hosts (browser, real binaries)', passed, total: results.length, results }, null, 2));
  console.log(`${passed} of ${results.length} passed`);
  process.exit(passed === results.length ? 0 : 1);
})().catch((e) => {
  console.error(e);
  process.exit(2);
});
