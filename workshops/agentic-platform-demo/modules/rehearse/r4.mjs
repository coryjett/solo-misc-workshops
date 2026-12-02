import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const out = (...a) => console.log(...a);
const p = await (await b.newContext({ viewport: { width: 1500, height: 1100 } })).newPage();
await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
if (/keycloak/.test(p.url())) { await p.fill('#username', 'admin'); await p.fill('#password', 'admin'); await p.click('#kc-login'); await p.waitForTimeout(4000); }
await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500);
await p.getByText('customer-records-mcp', { exact: true }).last().click({ force: true }); await p.waitForTimeout(2500);
out('server url:', p.url());
await p.getByRole('button', { name: 'Deploy', exact: true }).first().click(); await p.waitForTimeout(2500);
const scope = (await p.locator('[role=dialog]').count()) ? p.locator('[role=dialog]').first() : p.locator('main');
out('form text:', (await scope.innerText()).replace(/\n+/g, ' | ').slice(0, 900));
out('inputs:', JSON.stringify(await scope.locator('input,textarea,select,[role=combobox]').evaluateAll(es => es.map(e => ({ tag: e.tagName, ph: e.getAttribute('placeholder'), name: e.getAttribute('name'), role: e.getAttribute('role'), val: e.value })))));
out('buttons:', (await scope.locator('button').allInnerTexts()).filter(Boolean).join(' ; '));
await p.screenshot({ path: 'shots/reg/r4-form.png', fullPage: true });
await b.close();
