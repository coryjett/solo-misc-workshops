import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const out = (...a) => console.log(...a);
const p = await (await b.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
if (/keycloak/.test(p.url())) { await p.fill('#username', 'admin'); await p.fill('#password', 'admin'); await p.click('#kc-login'); await p.waitForTimeout(4000); }
await p.goto(UI + 'catalog/agent/release-readiness-checker/2.0.0/', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
out('2.0.0 page tag shown:', /Tag:\s*\|?\s*2\.0\.0/.test((await p.locator('main').innerText()).replace(/\n/g,' | ')));
await p.goto(UI + 'catalog/agent/release-readiness-checker/1.0.0/', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
const ctl = [...new Set(await p.$$eval('a,button,[role=tab],[role=combobox]', es => es.map(e => e.textContent.trim()).filter(t => t && t.length < 25)))]; out('1.0.0 page controls:', ctl.slice(12).join(' ; '));
await p.goto(UI + 'catalog/agent/release-readiness-checker/2.0.0/', { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
await p.getByText('Agent Composition', { exact: true }).first().click(); await p.waitForTimeout(1500);
out('2.0.0 composition has data-masking-mcp:', /data-masking-mcp/.test(await p.locator('main').innerText()));
await p.screenshot({ path: 'shots/reg/r3-200-composition.png' });
await b.close();
