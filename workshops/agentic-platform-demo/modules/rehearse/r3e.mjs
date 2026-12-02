import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const out = (...a) => console.log(...a);
const p = await (await b.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
if (/keycloak/.test(p.url())) { await p.fill('#username', 'admin'); await p.fill('#password', 'admin'); await p.click('#kc-login'); await p.waitForTimeout(4000); }
await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500);
await p.getByText('Administrative Requests', { exact: true }).click(); await p.waitForTimeout(1500);
const name = p.locator('text=create').first().locator('xpath=..');
await p.getByText('create', { exact: true }).first().click(); await p.waitForTimeout(2000);
out('after row click url:', p.url());
const dlg = p.locator('[role=dialog]'); out('dialog:', await dlg.count());
const body = (await p.locator('body').innerText()).replace(/\n+/g, ' | ');
out('diff markers:', /diff|changes|before|after|\+\s|data-masking/i.test(body)); 
await p.screenshot({ path: 'shots/reg/r3-detail.png' });
await b.close();
