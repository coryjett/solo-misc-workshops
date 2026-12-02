import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const p = await (await b.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
if (/keycloak/.test(p.url())) { await p.fill('#username', 'admin'); await p.fill('#password', 'admin'); await p.click('#kc-login'); await p.waitForTimeout(4000); }
await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500);
await p.getByText('release-readiness-checker', { exact: true }).last().click({ force: true }); await p.waitForTimeout(2500);
console.log('card click url:', p.url());
const t = (await p.locator('main').innerText()).replace(/\n+/g, ' | '); console.log('tag:', (t.match(/Tag: \| [^|]+/) || [''])[0]);
await b.close();
