import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const p = await (await b.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
if (/keycloak/.test(p.url())) { await p.fill('#username', 'admin'); await p.fill('#password', 'admin'); await p.click('#kc-login'); await p.waitForTimeout(4000); }
await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500);
await p.screenshot({ path: 'shots/reg/r3-panel.png' });
const rowText = p.getByText('00000000-0000-0000-0000-000000000103', { exact: false }).first();
console.log('row text found:', await rowText.count());
await rowText.click({ force: true }); await p.waitForTimeout(2000);
console.log('url after row click:', p.url());
await p.screenshot({ path: 'shots/reg/r3-rowclick.png' });
await b.close();
