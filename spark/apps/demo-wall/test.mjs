// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Host tests of the wall (apps/demo-wall/app.js) with a KV in memory that counts operations: the abuse
// review's points on the wall.
//
//   node apps/demo-wall/test.mjs [path/to/app.js]      exit 0 = all passed
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

const file = process.argv[2] ? pathToFileURL(process.argv[2]).href : new URL('./app.js', import.meta.url).href;
const app = (await import(file)).default;

class KV {
  constructor() {
    this.m = new Map();
    this.ops = [];
  }
  async get(k, type) {
    this.ops.push(['get', k]);
    const v = this.m.get(k);
    if (v === undefined) return null;
    const bytes = typeof v === 'string' ? new TextEncoder().encode(v) : v;
    if (type === 'arrayBuffer') return bytes.slice().buffer;
    const s = new TextDecoder().decode(bytes);
    return type === 'json' ? JSON.parse(s) : s;
  }
  async put(k, v, opts) {
    this.ops.push(['put', k, opts]);
    this.m.set(k, typeof v === 'string' ? v : new Uint8Array(v));
  }
  async incr(k) {
    this.ops.push(['incr', k]);
    const n = Number(this.m.get(k) || 0) + 1;
    this.m.set(k, String(n));
    return n;
  }
}

const HOST = 'https://wall.run.uno.place';
const A = 'aaaaaaaa' + '1'.repeat(56); // two visitors whose ids share the first 8 hex digits
const B = 'aaaaaaaa' + '2'.repeat(56);
const page = { 'content-type': 'application/json', origin: 'https://run.uno.place', 'sec-fetch-site': 'same-origin' };

async function call(kv, method, path, { client = A, headers = page, body } = {}) {
  const h = { ...(client ? { 'x-demo-client': client } : {}), ...headers };
  const r = await app.fetch(new Request(HOST + path, { method, headers: h, body }), { KV: kv });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // the page
  }
  return { status: r.status, headers: r.headers, json };
}
const px = (kv, x, y, c, opts = {}) => call(kv, 'POST', '/wall/api/px', { body: JSON.stringify({ x, y, c }), ...opts });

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

await test('m:<who> expires (no KV left behind per visitor)', async () => {
  const kv = new KV();
  assert.equal((await px(kv, 1, 1, 4)).status, 200);
  const puts = kv.ops.filter(([op, k]) => op === 'put' && k.startsWith('m:'));
  assert.equal(puts.length, 1);
  assert.ok(puts[0][2] && puts[0][2].expirationTtl >= 60, `m: put without expirationTtl (${JSON.stringify(puts[0][2])})`);
});

await test('visitors whose ids share 8 hex digits are two visitors', async () => {
  const kv = new KV();
  await px(kv, 1, 1, 4, { client: A });
  await px(kv, 2, 2, 5, { client: B });
  const mine = (await call(kv, 'GET', '/wall/api/mine', { client: B })).json;
  assert.deepEqual(mine.dots, [[2, 2]], `B sees ${JSON.stringify(mine.dots)}`);
  const j = (await call(kv, 'GET', '/wall/api/journal')).json;
  assert.ok(j.every((e) => e.who.length === 8), 'the journal shows 8 hex digits');
});

await test('30 pixels a minute (the entry\'s wall_per_minute); the refused one writes nothing', async () => {
  const kv = new KV();
  for (let i = 0; i < 30; i++) assert.equal((await px(kv, i, 0, 1)).status, 200, `pixel ${i + 1}`);
  kv.ops = [];
  const r = await px(kv, 31, 0, 1);
  assert.equal(r.status, 429);
  assert.deepEqual(kv.ops.filter(([op]) => op !== 'get'), [], `refused write did ${JSON.stringify(kv.ops.filter(([op]) => op !== 'get'))}`);
});

await test('a poll behind by N reads at most 18 KV keys (was up to 49)', async () => {
  const kv = new KV();
  for (let i = 0; i < 40; i++) await px(kv, i, 1, 2, { client: i.toString(16).padStart(2, '0').repeat(32) });
  const seq = (await call(kv, 'GET', '/wall/api/state?since=0')).json.seq;
  for (const behind of [1, 16, 17, 39]) {
    kv.ops = [];
    const s = (await call(kv, 'GET', `/wall/api/state?since=${seq - behind}`)).json;
    assert.ok(kv.ops.length <= 18, `behind ${behind}: ${kv.ops.length} KV reads`);
    assert.ok(s.changes || s.full, `behind ${behind}: neither changes nor the canvas`);
  }
});

await test('cross-site writes are refused (CSRF)', async () => {
  const kv = new KV();
  const body = JSON.stringify({ x: 3, y: 3, c: 3 });
  const tries = {
    'text/plain form': { 'content-type': 'text/plain', origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' },
    'text/plain, no browser headers': { 'content-type': 'text/plain' },
    'json from another site (Sec-Fetch-Site)': { ...page, 'sec-fetch-site': 'cross-site' },
    'json from another site (Origin only)': { 'content-type': 'application/json', origin: 'https://evil.example' },
    'json from a sandboxed frame': { 'content-type': 'application/json', origin: 'null' },
    'json from a sibling app': { ...page, origin: 'https://shop.run.uno.place', 'sec-fetch-site': 'same-site' },
    'json from the page over plain http (Origin only)': { 'content-type': 'application/json', origin: 'http://run.uno.place' },
    'json from wall.D over plain http': { 'content-type': 'application/json', origin: 'http://wall.run.uno.place' },
  };
  for (const [name, headers] of Object.entries(tries)) {
    const r = await call(kv, 'POST', '/wall/api/px', { headers, body });
    assert.ok(r.status === 403 || r.status === 415, `${name}: ${r.status}`);
  }
  assert.equal((await call(kv, 'POST', '/wall/api/px', { body })).status, 200, 'the page itself');
  assert.equal((await call(kv, 'POST', '/wall/api/px', { headers: { 'content-type': 'application/json' }, body })).status, 200, 'curl with JSON');
});

await test('the page cannot be framed; nothing is sniffed', async () => {
  const r = await call(new KV(), 'GET', '/wall/');
  const csp = r.headers.get('content-security-policy') || '';
  assert.match(csp, /frame-ancestors 'none'/, `CSP: ${csp || '(none)'}`);
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  const a = await call(new KV(), 'GET', '/wall/api/state');
  assert.equal(a.headers.get('x-content-type-options'), 'nosniff', 'API answers too');
});

await test('the admin clears the canvas (only with x-demo-admin: clear from the entry)', async () => {
  const kv = new KV();
  await px(kv, 7, 7, 9, { client: A });
  const before = (await call(kv, 'GET', '/wall/api/state')).json;
  // a visitor cannot (no header, a wrong one, a GET)
  assert.equal((await call(kv, 'POST', '/wall/api/admin/clear')).status, 404);
  assert.equal((await call(kv, 'POST', '/wall/api/admin/clear', { headers: { ...page, 'x-demo-admin': 'yes' } })).status, 404);
  assert.equal((await call(kv, 'GET', '/wall/api/admin/clear', { headers: { 'x-demo-admin': 'clear' } })).status, 404);
  assert.equal((await call(kv, 'GET', '/wall/api/state')).json.full, before.full, 'the canvas changed without the admin');
  const r = await call(kv, 'POST', '/wall/api/admin/clear', { client: null, headers: { 'x-demo-admin': 'clear' } });
  assert.equal(r.status, 200);
  const s = (await call(kv, 'GET', `/wall/api/state?since=${before.seq}`)).json;
  assert.ok(s.full, 'a poller is not sent to the whole canvas');
  assert.ok(Buffer.from(s.full, 'base64').every((b) => b === 0), 'pixels left');
  assert.deepEqual((await call(kv, 'GET', '/wall/api/mine', { client: A })).json.dots, [], 'my dots survive the clearing');
  assert.deepEqual((await call(kv, 'GET', '/wall/api/journal')).json, [], 'the journal shows cleared pixels');
  await px(kv, 1, 2, 3, { client: A });
  assert.deepEqual((await call(kv, 'GET', '/wall/api/mine', { client: A })).json.dots, [[1, 2]]);
  assert.equal((await call(kv, 'GET', '/wall/api/journal')).json.length, 1);
});

console.log(fails ? `${fails} FAILED` : 'PASS');
process.exit(fails ? 1 : 0);
