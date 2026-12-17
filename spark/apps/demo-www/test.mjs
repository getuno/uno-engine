// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Host tests of the generated `www` app (apps/demo-www/app.js): what an abuse review asked of its answers
// and the limits the page checks before sending.
//
//   node apps/demo-www/test.mjs [path/to/app.js]      exit 0 = all passed
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

const file = process.argv[2] ? pathToFileURL(process.argv[2]).href : new URL('./app.js', import.meta.url).href;
const app = (await import(file)).default;
const get = async (path) => {
  const r = await app.fetch(new Request('https://run.uno.place' + path));
  return { status: r.status, headers: r.headers, text: await r.text() };
};

let fails = 0;
async function test(name, f) {
  try {
    await f();
    console.log(`ok   ${name}`);
  } catch (e) {
    fails++;
    console.log(`FAIL ${name}: ${e.message.split('\n')[0]}`);
  }
}

await test('the page cannot be framed by another site', async () => {
  const r = await get('/');
  const csp = r.headers.get('content-security-policy') || '';
  assert.match(csp, /frame-ancestors 'none'/, `CSP: ${csp}`);
  assert.match(csp, /base-uri 'none'/, `CSP: ${csp}`);
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
});

await test('nothing is sniffed (page, proof and source texts, 404)', async () => {
  for (const p of ['/', '/lean/sort/proof', '/verus/search/source', '/nothing']) {
    assert.equal((await get(p)).headers.get('x-content-type-options'), 'nosniff', p);
  }
});

await test('the page checks the entry\'s limits: code 65 536, input 4 096, request 98 304 bytes', async () => {
  const { text } = await get('/');
  const m = text.match(/var SIZES = (\{[^}]*\});/);
  assert.ok(m, 'no SIZES in the page');
  assert.deepEqual(JSON.parse(m[1]), { code_max: 65536, input_max: 4096, body_max: 98304 });
  assert.match(text, /SIZES\.input_max/, 'the input is not checked');
  assert.match(text, /SIZES\.body_max/, 'the JSON body is not checked');
});

await test('links that open a new tab do not hand over the page (noopener)', async () => {
  const { text } = await get('/');
  // the run-page (4.12) opens no new tabs; any that come later must not hand over the page
  const blank = (text.match(/_blank/g) || []).length;
  const safe = (text.match(/noopener/g) || []).length;
  assert.ok(safe >= blank, `${blank} _blank, ${safe} noopener`);
});

await test('the page claims no more than the build is (REVIEW-DEMO-ABUSE-3 §4.4.2)', async () => {
  const t = (await get('/')).text.replace(/\s+/g, ' '); // as the browser shows it
  assert.match(t, /<title>Uno Engine — run code with no OS on bare metal<\/title>/, 'the title of the one-page');
  // The one-page keeps its headline, footnoted to "What we don't claim yet", and the
  // roadmap heading about seL4; any other "verified" claim about this build fails.
  const u = t.replace('No OS. Formally verified isolation.</span><sup><a href="#fine">1</a></sup>', '').replace('<h2>From a verified kernel to verified apps</h2>', '');
  assert.ok(!/formally (proven|verified)|verified (kernel|build|engine)/i.test(u), 'a "verified" claim about the build');
  assert.ok(t.includes('<b>The proof doesn\'t cover this server yet</b>'), 'the fine print the footnote points to');
  assert.ok(!/verified microkernel/i.test(t), '"verified microkernel" on the page');
  assert.ok(!/no Linux anywhere/i.test(t), '"no Linux anywhere" on the page');
  assert.ok(/no Linux on the request path/i.test(t), 'the description says "no Linux on the request path"');
  assert.ok(t.includes("seL4's proofs don't cover x86 with virtualization, several cores or an IOMMU, which is how this server runs."), 'the caveat');
});

await test('the fallback limit messages are the node\'s (memory 64 MB, §4.4.1)', async () => {
  const t = (await get('/')).text;
  assert.ok(t.includes('used more than its memory (64 MB)'), 'memory_limit fallback');
  assert.ok(!t.includes('128 MB'), '128 MB left on the page');
});

await test('the page runs live on the node: no recorded answers, no placeholders', async () => {
  const t = (await get('/')).text;
  assert.ok(/var MOCK = null;/.test(t), 'MOCK is not null');
  for (const k of ['__DATA__', '__LIMITS__', '__MOCK__']) assert.ok(!t.includes(k), k);
});

await test('the page\'s fonts come from this app (font-src falls back to default-src \'self\')', async () => {
  const { readFileSync } = await import('node:fs');
  const t = (await get('/')).text;
  const csp = (await get('/')).headers.get('content-security-policy') || '';
  assert.match(csp, /default-src 'self'/, `CSP: ${csp}`);
  assert.ok(!/font-src/.test(csp), 'a font-src that would override default-src');
  for (const f of ['inter.woff2', 'mono.woff2']) {
    assert.ok(t.includes(`url(/fonts/${f})`), `@font-face ${f}`);
    const r = await app.fetch(new Request('https://run.uno.place/fonts/' + f));
    assert.equal(r.status, 200, f);
    assert.equal(r.headers.get('content-type'), 'font/woff2', f);
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff', f);
    const got = Buffer.from(await r.arrayBuffer());
    assert.ok(got.equals(readFileSync(new URL('./fonts/' + f, import.meta.url))), `${f}: the bytes differ`);
  }
  assert.equal((await get('/fonts/other.woff2')).status, 404);
});

await test('/draw/ ships in this release (DRAW_LIVE): the page probes HEAD /draw/ and says "opens soon" only on a 404', async () => {
  const t = (await get('/')).text;
  assert.ok(t.includes("fetch('/draw/',{method:'HEAD'"), 'the page does not ask HEAD /draw/');
  assert.ok(/r\.status===404\)drawSoon\(\)/.test(t), '"opens soon" is not tied to a 404');
  assert.ok(!/\ndrawSoon\(\);/.test(t) && !/;drawSoon\(\);/.test(t), 'drawSoon() is called unconditionally');
});

await test('the page says what the node does (REVIEW-RUN-PAGE P0-6): fresh instance, 64 MB, proof links, no "0 B kept"', async () => {
  const t = (await get('/')).text;
  for (const bad of ['fresh cell', 'kept after the answer', 'is kept by the node', '<div class="layer x">language runtime'])
    assert.ok(!t.includes(bad), `still says "${bad}"`);
  // the run cells are warm and reused; only the instance inside is fresh (P0-6; W3 slipped in "fresh seL4 cell")
  assert.ok(!/fresh(?:\s+\w+){0,3}\s+cells?\b/i.test(t), 'says a run gets a fresh cell');
  // "until restart" was the /draw/ door's line; the board now opens inside the page (Live app) and says it itself
  // the facts row (1 fresh instance per run, 64 MB RAM) gave way to the request path under the editor;
  // the limits are now said in step 1 of "Run it yourself"
  for (const good of ['Each run gets a fresh instance: 50 ms of CPU, 64 MB, no network.', 'WebAssembly runtime', "'Proof log'", "'/source'"])
    assert.ok(t.includes(good), `does not say "${good}"`);
});

await test('one run per address at a time: every run goes through one turn queue, a stale answer is dropped (P0-2)', async () => {
  const t = (await get('/')).text;
  assert.ok(/if\(\$\('run'\)\.disabled\)return;/.test(t), 'run() does not refuse a second press');
  // W3: the showcase is gone; the first example runs once through run() itself, so one turn() call covers every run
  assert.ok(!/id="again"|Running right now/.test(t), 'the removed showcase is still on the page');
  assert.ok((t.match(/turn\(function\(\)\{/g) || []).length === 1 && /function run\(\)\{[\s\S]*?turn\(function\(\)\{/.test(t), 'run() does not go through the turn queue');
  assert.ok(/if\(io\)io\.observe\(\$\('try'\)\);else run\(\);/.test(t), 'the first example does not run through run()');
  assert.ok(t.includes('AbortController') && t.includes('if(seq!==runSeq)return;'), 'no abort / stale check');
});

await test('the source is open: the repository is a live link, no "opens around" date left', async () => {
  const t = (await get('/')).text;
  assert.ok(t.includes('<a class="u" href="https://github.com/getuno/uno-engine" rel="noopener">'), 'no link to the repository');
  assert.ok(!/opens around/i.test(t), 'an "opens around" date is still on the page');
});

console.log(fails ? `${fails} FAILED` : 'PASS');
process.exit(fails ? 1 : 0);
