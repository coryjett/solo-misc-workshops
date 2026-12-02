import { chromium } from 'playwright-core';
const UI = 'http://localhost:12121/are/';
const b = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' });
const out = (...a) => console.log(...a);
async function as(user) {
  const p = await (await b.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
  await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
  if (/keycloak/.test(p.url())) { await p.fill('#username', user); await p.fill('#password', user); await p.click('#kc-login'); await p.waitForTimeout(4000); }
  return p;
}
const vis = async (p) => (await p.locator('main').innerText().catch(() => p.locator('body').innerText())).replace(/\n+/g, ' | ').slice(0, 700);
const clickables = async (p) => [...new Set(await p.$$eval('a,button,[role=tab]', es => es.map(e => e.textContent.trim()).filter(t => t && t.length < 40)))].join(' ; ');
const adm = await as('admin');
await adm.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await adm.waitForTimeout(2500);
out('R1 catalog url', adm.url()); out('  clickables:', (await clickables(adm)).slice(0, 600));
out('  text:', await vis(adm));
await adm.screenshot({ path: 'shots/reg/r1-catalog.png' });
const search = adm.getByPlaceholder(/search/i).first();
out('  search box found:', await search.count());
if (await search.count()) { await search.fill('team:engineering'); await adm.waitForTimeout(1500); out('  after team:engineering:', (await vis(adm)).slice(0, 400)); await adm.screenshot({ path: 'shots/reg/r1-team.png' });
  await search.fill('data:restricted'); await adm.waitForTimeout(1500); out('  after data:restricted:', (await vis(adm)).slice(0, 400)); await search.fill(''); await adm.waitForTimeout(800); }
const it = adm.getByText('incident-triage', { exact: false }).first(); out('  incident-triage present:', await it.count());
if (await it.count()) { await it.click(); await adm.waitForTimeout(2500); out('  agent page clickables:', (await clickables(adm)).slice(0, 500)); await adm.screenshot({ path: 'shots/reg/r1-agent.png' }); }
await b.close();
