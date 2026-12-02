import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const p = await (await b.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
if (/keycloak/.test(p.url())) { await p.fill('#username', 'admin'); await p.fill('#password', 'admin'); await p.click('#kc-login'); await p.waitForTimeout(4000); }
await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500);
const open = await p.getByText('No matching requests').count() + await p.getByText('Pending Requests').count();
console.log('panel open initially:', open > 0);
await p.getByText('Administrative Requests', { exact: true }).click(); await p.waitForTimeout(1500);
await p.screenshot({ path: 'shots/reg/r3-open.png', clip: { x: 280, y: 200, width: 1220, height: 520 } });
await b.close();
