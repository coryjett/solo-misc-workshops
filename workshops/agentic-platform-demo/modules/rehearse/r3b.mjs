import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const out = (...a) => console.log(...a);
const p = await (await b.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
if (/keycloak/.test(p.url())) { await p.fill('#username', 'admin'); await p.fill('#password', 'admin'); await p.click('#kc-login'); await p.waitForTimeout(4000); }
await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500);
const row = p.locator('[role=button]', { hasText: 'release-readiness-checker' }).first();
out('row html snippet:', (await row.innerHTML()).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').slice(0, 200));
// any expander / view-diff controls in the requests panel
const panel = p.locator('text=Administrative Requests').locator('xpath=ancestor::div[3]');
out('panel buttons:', [...new Set(await panel.locator('button,[role=button]').evaluateAll(es => es.map(e => (e.getAttribute('aria-label') || e.textContent).trim()).filter(Boolean)))].join(' ; ').slice(0, 300));
await p.getByRole('button', { name: 'Approve', exact: true }).first().click({ force: true }); await p.waitForTimeout(2000);
const dlg = p.locator('[role=dialog]'); out('dialog count:', await dlg.count());
if (await dlg.count()) { out('dialog text:', (await dlg.first().innerText()).replace(/\n+/g, ' | ').slice(0, 900)); await p.screenshot({ path: 'shots/reg/r3-approve-dialog.png' });
  out('dialog buttons:', (await dlg.first().locator('button').allInnerTexts()).join(' ; ')); }
else { out('no dialog; pending now:', ((await p.locator('main').innerText()).match(/Pending Requests\s*\n?\s*\d+/) || [''])[0].replace(/\n/g, ' ')); }
await b.close();
