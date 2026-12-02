import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const out = (...a) => console.log(...a);
const p = await (await b.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
if (/keycloak/.test(p.url())) { await p.fill('#username', 'admin'); await p.fill('#password', 'admin'); await p.click('#kc-login'); await p.waitForTimeout(4000); }
await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500);
// open the request: click its name inside the requests panel
const req = p.locator('[role=button]', { hasText: 'release-readiness-checker' }).first(); out('  request row buttons:', await p.locator('[role=button]', { hasText: 'release-readiness-checker' }).count()); await req.click({ force: true }); await p.waitForTimeout(2500);
const t = (await p.locator('body').innerText()).replace(/\n+/g, ' | ');
out('R3.2 after opening request url:', p.url()); out('  shows diff-ish:', /diff|change|\+|-\s|previous|current|1\.0\.0/i.test(t)); out('  text:', t.slice(0, 700));
await p.screenshot({ path: 'shots/reg/r3-request.png' });
const ap = p.getByRole('button', { name: 'Approve', exact: true }); out('  Approve buttons:', await ap.count());
if (await ap.count()) { await ap.first().click(); await p.waitForTimeout(2500);
  const conf = p.getByRole('button', { name: /^(Approve|Confirm|Yes)$/ }); if (await conf.count() > 0) { const dt = (await p.locator('[role=dialog]').innerText().catch(() => '')).replace(/\n+/g,' | '); out('  dialog:', dt.slice(0,200)); if (dt) { await conf.last().click(); await p.waitForTimeout(2500); } } }
await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500);
out('R3.3 pending after approve:', ((await p.locator('main').innerText()).match(/Pending Requests\s*\n?\s*\d+/) || [''])[0].replace(/\n/g,' '));
await p.getByText('release-readiness-checker').last().click({ force: true }); await p.waitForTimeout(2000);
out('  versions/tabs:', [...new Set(await p.$$eval('a,button,[role=tab],[role=option]', es => es.map(e => e.textContent.trim()).filter(t => t && t.length < 30)))].slice(12).join(' ; '));
await p.screenshot({ path: 'shots/reg/r3-approved.png' });
await b.close();
