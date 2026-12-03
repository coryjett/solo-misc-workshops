// Browser rehearsal of the registry modules R1-R4 against the lab registry UI (http://localhost:12121/are/),
// signing in through Keycloak. Run after ./reset.sh (R3 needs its staged request):
//   cd modules/rehearse && npm i && node registry.mjs        screenshots in shots/
// R3 approves and R4 deploys; both are undone with their card's Cleanup at the end.
import { chromium } from 'playwright-core';
import { execSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
mkdirSync('shots', { recursive: true });
const UI = 'http://localhost:12121/are/';
const LAB = new URL('../..', import.meta.url).pathname;
const sh = (c) => execSync(c, { cwd: LAB, shell: '/bin/bash', stdio: ['ignore', 'pipe', 'pipe'] }).toString();
const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {});
const results = [];
const check = (name, ok, detail = '') => results.push(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  (' + detail + ')' : ''}`);
// One section's failure (a changed UI) is reported with the page text and a screenshot, and the rest still runs.
async function section(name, page, fn) {
  try { await fn(); } catch (e) {
    check(`${name} ran to the end`, false, String(e.message || e).split('\n')[0]);
    console.log(`----- ${name} page at failure: ${page.url()}\n` + (await page.locator('body').innerText().catch(() => '')).slice(0, 3000));
    await page.screenshot({ path: `shots/${name.toLowerCase()}-failure.png` }).catch(() => {});
  }
}

async function as(user) {
  const p = await (await browser.newContext({ viewport: { width: 1500, height: 1000 } })).newPage();
  await p.goto(UI, { waitUntil: 'domcontentloaded' }); await p.waitForTimeout(3000);
  if (/keycloak/.test(p.url())) { await p.fill('#username', user); await p.fill('#password', user); await p.click('#kc-login'); await p.waitForTimeout(4000); }
  p.catalog = async () => { await p.getByRole('link', { name: 'Catalog', exact: true }).first().click(); await p.waitForTimeout(2500); };
  p.main = async () => p.locator('main').innerText();
  p.requests = async () => { await p.getByText('Administrative Requests', { exact: true }).click(); await p.waitForTimeout(1500); };
  return p;
}

// R1: search, what an agent is made of, who depends on a tool server (admin)
const adm = await as('admin');
await section('R1', adm, async () => {
  await adm.catalog();
  await adm.getByPlaceholder(/search/i).first().fill('team:engineering'); await adm.waitForTimeout(1200);
  check('R1 search team:engineering', /anomaly-detector/.test(await adm.main()));
  await adm.getByPlaceholder(/search/i).first().fill(''); await adm.waitForTimeout(800);
  await adm.getByText('incident-triage', { exact: true }).last().click({ force: true }); await adm.waitForTimeout(2500);
  await adm.getByText('Agent Composition', { exact: true }).first().click(); await adm.waitForTimeout(1500);
  const comp = await adm.main();
  check('R1 agent composition (prompt, skill, MCP servers)', /prompt/i.test(comp) && /skill/i.test(comp) && /mcp/i.test(comp));
  await adm.screenshot({ path: 'shots/r1-composition.png' });
  await adm.goto(UI + 'catalog/mcp-server/data-masking-mcp/1.0.0/', { waitUntil: 'domcontentloaded' }); await adm.waitForTimeout(2500);
  await adm.getByText('Used by Agents', { exact: true }).first().click(); await adm.waitForTimeout(1200);
  check('R1 used by agents', /incident-triage/.test(await adm.main()));
});

// R2: eng-dev sees engineering and shared items, no sales items
const eng = await as('eng-dev');
await section('R2', eng, async () => {
  await eng.catalog();
  const ec = await eng.main();
  check('R2 eng-dev sees engineering items', /team:engineering/.test(ec));
  check('R2 eng-dev sees no sales items', !/team:sales/.test(ec));
});

// R3: eng-dev can only withdraw; admin approves through the confirm dialog; 2.0.0 gains data-masking-mcp.
// From v2026.11.0 a request opens a diff that carries its Approve and Withdraw buttons; openRequest is a no-op
// where the buttons sit on the row.
const openRequest = async (p) => {
  if (await p.getByRole('button', { name: 'Withdraw', exact: true }).count() > 0) return;
  const details = p.getByText('Details', { exact: true });
  await (await details.count() > 0 ? details.first() : p.getByText('release-readiness-checker', { exact: false }).first()).click({ force: true });
  await p.waitForTimeout(2000);
};
await section('R3', adm, async () => {
  await eng.requests();
  const engReq = (await eng.main()).replace(/\n+/g, ' ');
  check('R3 request pending for eng-dev', /release-readiness-checker/.test(engReq) && /2\.0\.0/.test(engReq));
  await openRequest(eng);
  await eng.screenshot({ path: 'shots/r3-eng-dev-request.png' });
  check('R3 eng-dev has Withdraw, no Approve', await eng.getByRole('button', { name: 'Withdraw', exact: true }).count() > 0 && await eng.getByRole('button', { name: 'Approve', exact: true }).count() === 0);
  await adm.catalog(); await adm.requests(); await openRequest(adm);
  await adm.screenshot({ path: 'shots/r3-admin-request.png' });
  await adm.getByRole('button', { name: 'Approve', exact: true }).first().click({ timeout: 10000 }); await adm.waitForTimeout(1500);
  const dlg = adm.locator('[role=dialog],[role=alertdialog]').filter({ hasText: 'will be approved' }).last();
  check('R3 confirm dialog', /will be approved/.test(await dlg.innerText().catch(() => '')));
  await dlg.getByRole('button', { name: 'Approve', exact: true }).click({ timeout: 10000 }); await adm.waitForTimeout(3000);
  check('R3 approved: 2.0.0 live', /release-readiness-checker\s+2\.0\.0/.test(sh('. ./env.sh >/dev/null 2>&1; as_user admin >/dev/null; arctl get agents')));
  await adm.catalog();
  await adm.getByText('release-readiness-checker', { exact: true }).last().click({ force: true }); await adm.waitForTimeout(2500);
  await adm.getByText('Agent Composition', { exact: true }).first().click(); await adm.waitForTimeout(1500);
  check('R3 2.0.0 depends on data-masking-mcp', /\/2\.0\.0\//.test(adm.url()) && /data-masking-mcp/.test(await adm.main()), adm.url());
  await adm.screenshot({ path: 'shots/r3-approved.png' });
});
try { sh('./modules/run-module.sh R3 --cleanup'); } catch (e) { check('R3 cleanup', false, 'see module R3 Cleanup'); }

// R4: deploy customer-records-mcp to the gateway from the UI; eng-dev gets its tools, sales-dev none
await section('R4', adm, async () => {
  await adm.goto(UI + 'catalog/mcp-server/customer-records-mcp/1.0.0/', { waitUntil: 'domcontentloaded' }); await adm.waitForTimeout(3000);
  await adm.getByRole('button', { name: 'Deploy', exact: true }).first().click({ timeout: 10000 }); await adm.waitForTimeout(2000);
  const d = adm.locator('[role=dialog]').first();
  await d.locator('input').nth(0).fill('customer-records-mcp'); await d.locator('input').nth(1).fill('/records');
  await d.getByRole('button', { name: '+ Add Policy' }).click({ timeout: 10000 }); await adm.waitForTimeout(1200);
  await d.locator('input[placeholder^="mcp.tool.name"]').fill(sh('cat catalog/gateway/access-rule.txt').trim(), { timeout: 10000 });
  await adm.screenshot({ path: 'shots/r4-deploy-dialog.png' });
  await d.getByRole('button', { name: 'Deploy MCP Server' }).click({ timeout: 10000 }); await adm.waitForTimeout(5000);
  check('R4 deploy lands on Instances', /instances/.test(adm.url()) && /customer-records-mcp/.test(await adm.main()), adm.url());
  await adm.screenshot({ path: 'shots/r4-instances.png' });
  let tools = '';
  const t0 = Date.now();
  const poll = async (n) => { for (let i = 0; i < n && !/eng-dev: 3 tools/.test(tools); i++) { await adm.waitForTimeout(3000); tools = sh('. ./env.sh >/dev/null 2>&1; MCP_URL=$GW_URL/registry/records ./scripts/mcp.py eng-dev list 2>&1 || true'); } };
  await poll(20);
  if (!/eng-dev: 3 tools/.test(tools)) {   // see verify-gateway.sh: 2026.11.0 can leave the Deployment InvalidTarget
    console.log('----- R4 diagnostics\n' + sh('. ./env.sh >/dev/null 2>&1; as_user admin >/dev/null; arctl get deployment default/customer-records-mcp -o yaml 2>&1 | sed -n "/^status/,\\$p" | head -12; kubectl --context $KCTX -n agentregistry-system get httproute,enterpriseagentgatewaybackends 2>&1; arctl apply -f catalog/gateway/10-customer-records-mcp.yaml 2>&1'));
    await poll(20);
    console.log(`R4: ${/eng-dev: 3 tools/.test(tools) ? 'recovered' : 'not recovered'} after the admin re-applied the MCPServer`);
  }
  check('R4 eng-dev gets 3 tools', /eng-dev: 3 tools/.test(tools), `${tools.split('\n')[0]} after ${Math.round((Date.now() - t0) / 1000)}s`);
  check('R4 sales-dev gets 0 tools', /sales-dev: 0 tools/.test(sh('. ./env.sh >/dev/null 2>&1; MCP_URL=$GW_URL/registry/records ./scripts/mcp.py sales-dev list 2>&1 || true')));
});
try { sh('./modules/run-module.sh R4 --cleanup'); } catch (e) { check('R4 cleanup', false, 'see module R4 Cleanup'); }

await browser.close();
console.log(results.join('\n'));
const failed = results.filter(r => r.startsWith('FAIL')).length;
console.log(failed ? `RESULT: ${failed} FAILED` : 'RESULT: ALL PASS');
process.exit(failed ? 1 : 0);
