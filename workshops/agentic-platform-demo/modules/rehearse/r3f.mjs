import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const out = (...a) => console.log(...a);
const p = await (await b.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
if (/keycloak/.test(p.url())) { await p.fill('#username', 'admin'); await p.fill('#password', 'admin'); await p.click('#kc-login'); await p.waitForTimeout(4000); }
await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500);
await p.getByText('Administrative Requests', { exact: true }).click(); await p.waitForTimeout(1500);
const row = p.locator('div').filter({ has: p.getByRole('button', { name: 'Withdraw' }) }).filter({ hasText: '2.0.0' }).last();
await row.getByText('release-readiness-checker').first().click(); await p.waitForTimeout(2500);
out('name click url:', p.url());
const t = (await p.locator('main').innerText()).replace(/\n+/g, ' | '); out('  page:', t.slice(0, 500));
const ac = p.getByText('Agent Composition', { exact: true }); if (await ac.count()) { await ac.first().click(); await p.waitForTimeout(1500); out('  composition has data-masking-mcp:', /data-masking-mcp/.test(await p.locator('main').innerText())); }
await p.screenshot({ path: 'shots/reg/r3-review.png' });
await b.close();
