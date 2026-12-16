// Render check for the deck, the runbook and the diagram. No cluster needed.
// Serves this folder over HTTP, then for every suggested chain (modules/README.md) and for one chain
// with every module: the deck shows a slide per module, the runbook has a page per module and follows
// the deck, the diagram tour opens, and no page throws a script error.
//   node ci/render-check.mjs        (CHROME_PATH=... to use a specific browser)
import { chromium } from 'playwright-core';
import { createServer } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { join, extname, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.webp': 'image/webp', '.md': 'text/markdown' };
const server = createServer((req, res) => {
  const p = join(ROOT, decodeURIComponent(req.url.split('?')[0]));
  if (!p.startsWith(ROOT) || !existsSync(p)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { 'content-type': TYPES[extname(p)] || 'application/octet-stream' }); res.end(readFileSync(p));
}).listen(0);
const base = `http://localhost:${server.address().port}`;

const readme = readFileSync(join(ROOT, 'modules/README.md'), 'utf8');
const all = [...readme.matchAll(/^\| \[([A-Z]\d+)\]\(/gm)].map(m => m[1]).filter(id => id !== 'S0');
const chains = [...readme.matchAll(/^\| \[([^\]]+)\]\(tracks\/[^)]+\) \| (.+?) \| \d+ \|$/gm)]
  .map(m => ({ name: m[1], ids: [...m[2].matchAll(/\[([A-Z]\d+)\]/g)].map(x => x[1]).filter(id => id !== 'S0') }));
chains.push({ name: 'every module', ids: all });

const launch = process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {};
const browser = await chromium.launch(launch);
const problems = [];
for (const c of chains) {
  const hash = '#' + c.ids.join('-');
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const errs = [];
  const deck = await ctx.newPage(); deck.on('pageerror', e => errs.push('deck: ' + e.message));
  await deck.goto(`${base}/decks/index.html${hash}`); await deck.waitForTimeout(800);
  const slides = await deck.evaluate(() => shown.map(s => s.id));
  for (const id of c.ids) if (!slides.includes('m-' + id)) problems.push(`${c.name}: deck has no slide for ${id}`);
  const rb = await ctx.newPage(); rb.on('pageerror', e => errs.push('runbook: ' + e.message));
  await rb.goto(`${base}/decks/runbook.html${hash}`); await rb.waitForTimeout(800);
  const pages = await rb.evaluate(() => items.filter(x => x.kind === 'mod').map(x => x.id));
  for (const id of c.ids) if (!pages.includes(id)) problems.push(`${c.name}: runbook has no page for ${id}`);
  for (const id of slides) {  // the runbook follows every deck slide
    await deck.evaluate(i => show(shown.findIndex(s => s.id === i)), id); await rb.waitForTimeout(120);
    const got = await rb.evaluate(() => items[cur].kind === 'mod' ? 'm-' + items[cur].id : items[cur].id);
    if (got !== id) problems.push(`${c.name}: runbook did not follow deck slide ${id} (showed ${got})`);
  }
  const dia = await ctx.newPage(); dia.on('pageerror', e => errs.push('diagram: ' + e.message));
  await dia.goto(`${base}/environment-diagram.html#tour-${c.ids.join('-')}`); await dia.waitForTimeout(600);
  errs.forEach(e => problems.push(`${c.name}: ${e}`));
  console.log(`${c.name}: ${c.ids.length} modules, ${slides.length} slides`);
  await ctx.close();
}
// Optional topics: vision (Solo's standard pitch) only when named, overview when named or derived from a chain.
for (const [hash, want, not] of [['#vision+overview/', ['vision', 'overview'], []], ['#K1-K4', ['overview'], ['vision']], ['#agentgateway/G1', [], ['vision', 'overview']], ['', ['overview'], ['vision']]]) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } }); const errs = [];
  const deck = await ctx.newPage(); deck.on('pageerror', e => errs.push('deck: ' + e.message));
  await deck.goto(`${base}/decks/index.html${hash}`); await deck.waitForTimeout(800);
  const got = await deck.evaluate(() => [...new Set(shown.map(s => s.dataset.topics))]);
  for (const t of want) if (!got.includes(t)) problems.push(`deck ${hash || '(no hash)'}: no ${t} slides`);
  for (const t of not) if (got.includes(t)) problems.push(`deck ${hash || '(no hash)'}: ${t} slides shown`);
  if (want.includes('vision')) {
    const bad = await deck.evaluate(async () => { const imgs = shown.flatMap(s => [...s.querySelectorAll('img')]);
      await Promise.all(imgs.map(im => im.decode().catch(() => {}))); return imgs.filter(im => !im.naturalWidth).map(im => im.getAttribute('src')); });
    bad.forEach(b => problems.push(`deck ${hash}: image did not load: ${b}`));
    const rb = await ctx.newPage(); rb.on('pageerror', e => errs.push('runbook: ' + e.message));
    await rb.goto(`${base}/decks/runbook.html${hash}`); await rb.waitForTimeout(500);
    const n = await rb.evaluate(() => items.filter(x => x.kind === 'slide' && x.sl.topics === 'vision').length);
    if (!n) problems.push(`runbook ${hash}: no vision slides`);
  }
  errs.forEach(e => problems.push(`topics ${hash}: ${e}`));
  console.log(`topics ${hash || '(no hash)'}: ${got.join(', ')}`);
  await ctx.close();
}
await browser.close(); server.close();
if (problems.length) { console.log(`\n${problems.length} problem(s):\n  ` + problems.join('\n  ')); process.exit(1); }
console.log(`render checks: OK (${chains.length} chains)`);
