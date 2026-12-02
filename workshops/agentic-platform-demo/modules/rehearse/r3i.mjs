import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const p = await (await b.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
if (/keycloak/.test(p.url())) { await p.fill('#username', 'admin'); await p.fill('#password', 'admin'); await p.click('#kc-login'); await p.waitForTimeout(4000); }
await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500);
const card = p.locator('div').filter({ hasText: /^Agent.*release-readiness-checker/s }).last();
const cardText = (await p.locator('[role=button]', { hasText: 'Ranks candidate release windows' }).first().innerText()).replace(/\n+/g, ' | ');
console.log('card:', cardText.slice(0, 120));
await p.locator('[role=button]', { hasText: 'Ranks candidate release windows' }).first().click({ force: true }); await p.waitForTimeout(2500);
console.log('card click url:', p.url());
await p.screenshot({ path: 'shots/reg/r3-card-open.png', clip: { x: 270, y: 0, width: 1230, height: 260 } });
await b.close();
