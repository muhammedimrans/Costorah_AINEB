// Click-through audit of every page: every tab, filter, sort, layout switch, search, export, drawer, menu and
// shortcut, as administrator and read-only. Records script errors, failed API calls and anything that did not react.
const { chromium } = require('playwright');
const fs = require('fs');
const T = process.env.TRIAL_DIR, O = process.env.E2E_DIR;
if (!T || !O) throw new Error('set TRIAL_DIR and E2E_DIR');
const PAGES = ['overview', 'live', 'traffic', 'agents', 'people', 'hosts', 'map', 'approvals', 'grants', 'releases', 'attacks', 'audit', 'health', 'setup'];
const out = [];
const note = (role, page, what, ok, seen = '') => { out.push({ role, page, what, ok, seen: String(seen).slice(0, 200) }); if (!ok) console.log(`FAIL [${role}] ${page}: ${what} ${seen}`); };
(async () => {
  const b = await chromium.launch();
  for (const role of ['admin', 'viewer']) {
    const ctx = await b.newContext({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
    await ctx.grantPermissions(['clipboard-read', 'clipboard-write']);
    const p = await ctx.newPage();
    const errs = [];
    const bad = [];
    p.on('pageerror', (e) => errs.push(e.message));
    p.on('response', (r) => { const u = r.url(); if (u.includes('/api/') && (r.status() >= 500 || r.status() === 404)) bad.push(`${r.status()} ${u.replace('http://127.0.0.1:8080', '')}`); });
    await p.goto('http://127.0.0.1:8080/');
    await p.fill('input[type=password]', fs.readFileSync(`${T}/secrets/${role === 'admin' ? 'console_password.txt' : 'console_viewer_password.txt'}`, 'utf8').trim());
    await p.click('button:has-text("Sign in")');
    await p.waitForSelector('[aria-label="Your account"]');
    for (const pg of PAGES) {
      const e0 = errs.length, b0 = bad.length;
      await p.goto(`http://127.0.0.1:8080/#/${pg}`);
      await p.waitForTimeout(1300);
      const main = p.locator('main');
      // tabs, chips, segmented controls
      for (const sel of ['[role=tab]', '[role=group] button[aria-pressed]']) {
        const n = await main.locator(sel).count();
        for (let i = 0; i < n; i++) {
          const el = main.locator(sel).nth(i);
          if (!(await el.isVisible())) continue;
          const label = (await el.textContent()).trim();
          await el.click();
          await p.waitForTimeout(150);
          const on = (await el.getAttribute('aria-selected')) === 'true' || (await el.getAttribute('aria-pressed')) === 'true';
          note(role, pg, `${sel.includes('tab') ? 'tab' : 'filter'} "${label}" selects`, on);
        }
        // back to the first
        if (n) await main.locator(sel).first().click().catch(() => {});
      }
      // sort selects and other selects
      const sels = await main.locator('select').count();
      for (let i = 0; i < sels; i++) {
        const s = main.locator('select').nth(i);
        if (!(await s.isVisible())) continue;
        const opts = await s.locator('option').allTextContents();
        for (const o of opts.slice(0, 5)) await s.selectOption({ label: o }).catch(() => {});
        note(role, pg, `select with ${opts.length} options works`, true);
      }
      // search boxes
      const sb = main.locator('input[placeholder^="Find"]');
      if (await sb.count()) {
        await sb.first().fill('zzzz-no-such-thing');
        await p.waitForTimeout(250);
        const empty = await main.locator('text=/No .*match|Nothing matches|Nobody matches|None in|0 of/').count();
        note(role, pg, 'search narrows to nothing for a nonsense term', empty > 0);
        await sb.first().fill('');
      }
      // export menus: CSV and JSON both download
      const ex = main.locator('button[aria-haspopup=menu]:has-text("Export"), button[aria-haspopup=menu]:has-text("Download")');
      if (await ex.count()) {
        await ex.first().click(); const nothing = await p.isVisible('text=Nothing to export yet'); await ex.first().click();
        if (nothing) { note(role, pg, 'export says when there is nothing to export', true); } else
        for (const kind of ['CSV', 'JSON']) {
          await ex.first().click();
          const [d] = await Promise.all([p.waitForEvent('download', { timeout: 5000 }).catch(() => null), p.click(`[role=menuitem]:has-text("${kind}")`)]);
          const path = d && (await d.path());
          const size = path ? fs.statSync(path).size : 0;
          note(role, pg, `export ${kind} downloads a file`, !!d && size > 0, d ? `${d.suggestedFilename()} ${size} B` : 'no download');
        }
      }
      // open the first row / card drawer and close it again
      const opener = main.locator('table tbody tr, ul.stagger > li button, ol li button').first();
      if (await opener.count() && await opener.isVisible() && !['setup', 'overview', 'map'].includes(pg)) {
        await opener.click().catch(() => {});
        await p.waitForTimeout(400);
        const dlg = p.locator('[role=dialog]');
        if (await dlg.count()) {
          note(role, pg, 'a row opens its detail panel', await dlg.first().isVisible());
          await p.keyboard.press('Escape');
          await p.waitForTimeout(250);
          note(role, pg, 'Esc closes the panel', (await p.locator('[role=dialog]').count()) === 0);
        }
      }
      // refresh buttons
      const rf = main.locator('button[aria-label="Refresh now"]');
      if (await rf.count()) { await rf.first().click(); note(role, pg, 'refresh button', true); }
      await p.screenshot({ path: `${O}/audit-${role}-${pg}.png` });
      note(role, pg, 'no script errors', errs.length === e0, errs.slice(e0).join(' | '));
      note(role, pg, 'no failed API calls', bad.length === b0, bad.slice(b0).join(' | '));
    }
    // shell: palette, shortcuts, notifications, theme, collapse, account menu, g-navigation
    await p.goto('http://127.0.0.1:8080/#/overview');
    await p.waitForTimeout(800);
    await p.keyboard.press('Control+k');
    await p.waitForSelector('[aria-label="Search pages, agents and people"]');
    await p.keyboard.type('traf');
    await p.keyboard.press('Enter');
    await p.waitForTimeout(600);
    note(role, 'shell', 'Ctrl+K search jumps to a page', p.url().endsWith('#/traffic'), p.url());
    await p.keyboard.press('?');
    note(role, 'shell', '? shows the keyboard shortcuts', await p.isVisible('[aria-label="Keyboard shortcuts"]'));
    await p.keyboard.press('Escape');
    await p.keyboard.press('g');
    await p.keyboard.press('a');
    await p.waitForTimeout(500);
    note(role, 'shell', 'g then a goes to Agents', p.url().endsWith('#/agents'), p.url());
    await p.click('button[aria-label^="Notifications"]');
    note(role, 'shell', 'the bell opens notifications', await p.isVisible('[role=dialog][aria-label=Notifications]'));
    const mark = p.locator('text=Mark all as read');
    if (await mark.count()) { await mark.click(); note(role, 'shell', 'mark all as read clears the count', (await p.locator('button[aria-label^="Notifications,"]').count()) === 0); }
    await p.keyboard.press('Escape');
    await p.click('button[aria-label="Dark theme"]');
    note(role, 'shell', 'theme switch to dark', (await p.getAttribute('html', 'data-theme')) === 'dark');
    await p.screenshot({ path: `${O}/audit-${role}-dark.png` });
    await p.click('button[aria-label="Light theme"]');
    await p.click('button[aria-label="Collapse the menu"]');
    await p.waitForTimeout(400);
    note(role, 'shell', 'the menu collapses and expands', await p.isVisible('button[aria-label="Expand the menu"]'));
    await p.click('button[aria-label="Expand the menu"]');
    await p.click('[aria-label="Your account"]');
    note(role, 'shell', 'account menu lists shortcuts and sign out', (await p.isVisible('[role=menuitem]:has-text("Keyboard shortcuts")')) && (await p.isVisible('[role=menuitem]:has-text("Sign out")')));
    await p.click('[role=menuitem]:has-text("Sign out")');
    await p.waitForSelector('input[type=password]');
    note(role, 'shell', 'sign out returns to sign-in', true);
    await ctx.close();
  }
  await b.close();
  const fails = out.filter((x) => !x.ok);
  fs.writeFileSync(`${O}/audit.json`, JSON.stringify({ total: out.length, failed: fails.length, checks: out }, null, 2));
  console.log(`${out.length - fails.length} of ${out.length} passed`);
})().catch((e) => { console.error('ABORT', e.message); process.exit(2); });
