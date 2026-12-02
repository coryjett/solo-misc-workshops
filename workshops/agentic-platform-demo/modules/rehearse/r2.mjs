import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const out = (...a) => console.log(...a);
async function as(user) { const p = await (await b.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
  await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
  if (/keycloak/.test(p.url())) { await p.fill('#username', user); await p.fill('#password', user); await p.click('#kc-login'); await p.waitForTimeout(4000); } return p; }
const txt = async (p, n=600) => (await p.locator('main').innerText()).replace(/\n+/g, ' | ').slice(0, n);
const cat = async (p) => { await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500); };
const adm = await as('admin'); await cat(adm);
await adm.getByText('incident-triage').first().click(); await adm.waitForTimeout(2000);
await adm.getByText('Agent Composition', { exact: true }).first().click(); await adm.waitForTimeout(1500);
const comp = await txt(adm, 900); out('R1.2 composition has prompt:', /prompt/i.test(comp), '| skill:', /skill/i.test(comp), '| commit/sha:', /commit|sha|@/i.test(comp), '| mcp:', /mcp/i.test(comp)); await adm.screenshot({ path: 'shots/reg/r1-composition.png' });
await cat(adm); await adm.getByText('data-masking-mcp').first().click(); await adm.waitForTimeout(2000);
const tabs = [...new Set(await adm.$$eval('a,button,[role=tab]', es => es.map(e => e.textContent.trim()).filter(t => t && t.length < 30)))]; out('R1.3 data-masking-mcp tabs:', tabs.slice(12).join(' ; '));
const ub = adm.getByText('Used by Agents', { exact: true }); out('  Used by Agents present:', await ub.count());
if (await ub.count()) { await ub.first().click(); await adm.waitForTimeout(1500); out('  used-by text:', await txt(adm, 400)); await adm.screenshot({ path: 'shots/reg/r1-usedby.png' }); }
const eng = await as('eng-dev'); await cat(eng); const et = await txt(eng, 4000);
out('R2 eng-dev sees sales items:', /team:sales/.test(et), '| engineering items:', /team:engineering/.test(et), '| platform/shared:', /team:platform|shared/.test(et)); await eng.screenshot({ path: 'shots/reg/r2-eng.png' });
out('R3.1 eng-dev pending text:', (et.match(/Administrative Requests.{0,300}/) || [''])[0]);
const btns = await eng.$$eval('button', es => es.map(e => e.textContent.trim()).filter(Boolean)); out('  eng-dev buttons near request: Approve?', btns.includes('Approve'), 'Withdraw?', btns.includes('Withdraw'));
await b.close();
