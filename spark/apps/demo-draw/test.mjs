// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Host tests of "Draw together" (apps/demo-draw/app.js) with a KV in memory that counts operations and keeps TTLs
// on a clock of its own: the four blockers of the abuse review (see app.js
// §1.1–1.4), each red on the naive board (apps/demo-draw/naive.mjs: one key a board, rewritten whole, made on GET,
// a 6-character id, the whole board on every poll, nothing checked).
//
//   node apps/demo-draw/test.mjs [path/to/app.js]      exit 0 = all passed
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

const file = process.argv[2] ? pathToFileURL(process.argv[2]).href : new URL('./app.js', import.meta.url).href;
const mod = await import(file);
const app = mod.default;
// the limits the blockers set (the review's table §3); the app's own, if it says them, must not be looser
const L = {
  W: 1600, H: 1000, ROOM_BYTES: 128 << 10, ROOM_BATCHES: 1500, ROOMS_MAX: 150, PAGE_BYTES: 32 << 10,
  KEY_MAX: 16 << 10, PEOPLE_MAX: 20, WRITES_PER_MINUTE: 120, DEEP_PER_MINUTE: 20, NOT_FOUND_PER_MINUTE: 20,
  ROOMS_PER_HOUR: 5, IDLE_S: 600, ERASER: 16,
};

let clock = Date.UTC(2026, 11, 5, 12, 0, 0);
Date.now = () => clock;
const tick = (s) => { clock += s * 1000; };

// The demo node gives an app 64 KV operations a request (crates/spark-bench/src/bin/spark-demo-pack.rs, EdgeKv
// ops_per_call); the 65th throws `limit` (measured on the emulator: a board past ~60 batches broke on it).
const OPS_PER_CALL = 64;
// the app keeps to 48 of them (a margin of 16), on every request of every test below
const BUDGET = 48;
let worst = { n: 0, what: '' };
class KV {
  constructor() {
    this.m = new Map(); // key -> {v: Uint8Array|string, exp: ms|null}
    this.ops = [];
    this.puts = new Map(); // key -> times written
    this.req = 0; // operations of the request under way (call() starts each at 0; the test's own are not counted)
    this.inCall = false;
    this.reqMax = 0; // the most one request took
  }
  op(...o) {
    this.ops.push(o);
    this.req++;
    this.reqMax = Math.max(this.reqMax, this.req);
    if (this.inCall && this.req > worst.n) worst = { n: this.req, what: this.what };
    if (this.failOn && this.inCall && this.failOn.test(`${o[0]} ${o[1]}`)) throw Object.assign(new Error(`${o[0]} ${o[1]}: refused`), { code: 'io' });
    if (this.inCall && this.req > OPS_PER_CALL) throw Object.assign(new Error(`${o[0]}: limit`), { code: 'limit' });
  }
  live(k) {
    const e = this.m.get(k);
    if (e && e.exp !== null && e.exp <= clock) this.m.delete(k);
    return this.m.get(k);
  }
  async get(k, type) {
    this.op('get', k);
    const e = this.live(k);
    if (!e) return null;
    const bytes = typeof e.v === 'string' ? new TextEncoder().encode(e.v) : e.v;
    if (type === 'arrayBuffer') return bytes.slice().buffer;
    const s = new TextDecoder().decode(bytes);
    return type === 'json' ? JSON.parse(s) : s;
  }
  async put(k, v, opts = {}) {
    this.op('put', k, opts, typeof v === 'string' ? v.length : v.byteLength);
    this.puts.set(k, (this.puts.get(k) || 0) + 1);
    if (opts.expirationTtl !== undefined && opts.expirationTtl < 60) throw Object.assign(new Error('ttl < 60'), { code: 'bad-arg' });
    this.m.set(k, { v: typeof v === 'string' ? v : new Uint8Array(v), exp: opts.expirationTtl ? clock + opts.expirationTtl * 1000 : null });
  }
  async delete(k) {
    this.op('delete', k);
    this.m.delete(k);
  }
  async list({ prefix = '', limit = 1000, cursor } = {}) {
    this.op('list', prefix);
    const keys = [...this.m.keys()].filter((k) => k.startsWith(prefix) && this.live(k)).sort();
    const from = cursor ? Number(cursor) : 0;
    const page = keys.slice(from, from + limit).map((name) => ({ name }));
    return from + limit < keys.length ? { keys: page, list_complete: false, cursor: String(from + limit) } : { keys: page, list_complete: true };
  }
  async incr(k, d = 1) {
    this.op('incr', k);
    const e = this.live(k);
    const n = Number(e ? e.v : 0) + d;
    this.m.set(k, { v: String(n), exp: e ? e.exp : null });
    return n;
  }
  bytes(prefix = '') {
    let n = 0;
    for (const [k] of this.m) {
      const e = this.live(k);
      if (e && k.startsWith(prefix)) n += k.length + (typeof e.v === 'string' ? e.v.length : e.v.byteLength);
    }
    return n;
  }
  writes() {
    return this.ops.filter(([op]) => op === 'put' || op === 'incr' || op === 'delete');
  }
}

const HOST = 'https://draw.run.uno.place';
const page = { 'content-type': 'application/json', origin: 'https://run.uno.place', 'sec-fetch-site': 'same-origin' };
const visitor = (i) => (i.toString(16).padStart(8, '0') + 'c'.repeat(56)).slice(0, 64);
const A = visitor(1);

async function call(kv, method, path, { client = A, headers = page, body } = {}) {
  const h = { ...(client ? { 'x-demo-client': client } : {}), ...headers };
  kv.req = 0;
  kv.inCall = true;
  kv.what = `${method} ${path.replace(/[A-Za-z0-9_-]{16}/, 'R')}`;
  let r;
  try {
    r = await app.fetch(new Request(HOST + path, { method, headers: h, body }), { KV: kv });
  } finally {
    kv.inCall = false;
  }
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // the page
  }
  return { status: r.status, headers: r.headers, json, size: text.length };
}
const newRoom = (kv, opts = {}) => call(kv, 'POST', '/draw/api/room', { body: '{}', ...opts });
const send = (kv, room, s, opts = {}) => call(kv, 'POST', `/draw/api/strokes?room=${room}`, { body: JSON.stringify(opts.id ? { s, id: opts.id } : { s }), ...opts });
const poll = (kv, room, since, opts = {}) => call(kv, 'GET', `/draw/api/state?room=${room}&since=${since}`, opts);
const admin = (kv, word, query = '') => call(kv, 'POST', `/draw/api/admin/${word}${query}`, { client: null, headers: { 'x-demo-admin': word } });
/** A stroke of n points along a diagonal (valid). */
const stroke = (n = 8, c = 3, w = 4, off = 0) => ({ c, w, p: Array.from({ length: 2 * n }, (_, i) => (i % 2 ? 100 + ((i * 7 + off) % 800) : 100 + ((i * 13 + off) % 1400))) });

/** A board, made by visitor 1 (or `who`). */
async function board(kv, who = A) {
  const r = await newRoom(kv, { client: who });
  assert.equal(r.status, 201, `new board: ${r.status} ${JSON.stringify(r.json)}`);
  return r.json.room;
}

/** Fills a board with batches from several visitors (writers rotate past the per-visitor minute). */
async function fill(kv, room, batches, strokeOf = (i) => [stroke(16, i % 16, 3, i)]) {
  let ok = 0;
  for (let i = 0; i < batches; i++) {
    if (i % 100 === 99) tick(61);
    const r = await send(kv, room, strokeOf(i), { client: visitor(1000 + (i % 10)) });
    if (r.status !== 200) return { ok, last: r };
    ok++;
  }
  return { ok };
}

let fails = 0;
async function test(name, f) {
  try {
    await f();
    console.log(`ok   ${name}`);
  } catch (e) {
    fails++;
    console.log(`FAIL ${name}: ${String(e.message).split('\n').slice(0, 4).join(' ')} @ ${(e.stack || '').split('\n').filter((l) => l.includes('test.mjs') && !l.includes('KV.op')).slice(0, 2).join(' <') || ''}`);
  }
}

// ---- §1.1 the Guardian's memory ----------------------------------------------------------------------------

await test('P0-1 memory: a batch is written once, never the board whole; no value over 16 KB', async () => {
  const kv = new KV();
  const room = await board(kv);
  assert.equal((await fill(kv, room, 200)).ok, 200);
  const big = kv.ops.filter(([op, , , n]) => op === 'put' && n > L.KEY_MAX);
  assert.deepEqual(big.map(([, k, , n]) => `${k}=${n}`), [], 'values over 16 KB');
  const again = [...kv.puts].filter(([k, n]) => n > 1 && !/^(q:|w:|v:|m:|a:|rc:)/.test(k));
  assert.deepEqual(again, [], `keys with strokes rewritten: ${again.slice(0, 3).map(([k, n]) => `${k}×${n}`)}`);
});

await test('P0-1 memory: a board stops at 128 KB of strokes (409), and holds no more than ~1.25× that', async () => {
  const kv = new KV();
  const room = await board(kv);
  const r = await fill(kv, room, 2000, (i) => [stroke(128, i % 16, 3, i), stroke(128, 1, 2, i + 1)]);
  assert.ok(r.last, 'a board took 2000 batches of 2 strokes × 128 points');
  assert.equal(r.last.status, 409, `the full board answered ${r.last.status}`);
  assert.ok(kv.bytes() <= 1.25 * L.ROOM_BYTES, `the board keeps ${kv.bytes()} bytes in KV`);
});

await test('P0-1 memory: a board stops at 1500 batches', async () => {
  const kv = new KV();
  const room = await board(kv);
  const r = await fill(kv, room, 1600, () => [{ c: 1, w: 1, p: [1, 1] }]);
  assert.ok(r.ok <= L.ROOM_BATCHES && r.last && r.last.status === 409, `took ${r.ok}, then ${r.last && r.last.status}`);
});

await test('P0-1 memory: the node keeps at most 150 boards', async () => {
  const kv = new KV();
  const made = [];
  for (let i = 0; i < 200; i++) {
    const r = await newRoom(kv, { client: visitor(5000 + i) });
    assert.ok(r.status === 201 || r.status === 503, `board ${i}: ${r.status}`);
    if (r.status === 201) made.push(r.json.room);
  }
  let kept = 0;
  for (const [i, room] of made.entries()) if ((await poll(kv, room, 0, { client: visitor(50000 + i) })).status === 200) kept++;
  assert.ok(kept <= L.ROOMS_MAX, `${kept} boards kept`);
});

// ---- §1.2 since=0 ------------------------------------------------------------------------------------------------

await test('P0-2 since=0: an answer is at most 32 KB; the pages give every batch once, in order', async () => {
  const kv = new KV();
  const room = await board(kv);
  const n = (await fill(kv, room, 400, (i) => [stroke(64, i % 16, 3, i)])).ok;
  let since = 0, got = [], pages = 0;
  for (;;) {
    const r = await poll(kv, room, since, { client: visitor(77) });
    assert.equal(r.status, 200, `page ${pages}: ${r.status}`);
    assert.ok(r.size <= L.PAGE_BYTES + 1024, `page ${pages}: ${r.size} bytes`);
    got = got.concat((r.json.batches || []).map((b) => b[0]));
    since = r.json.seq;
    pages++;
    if (!r.json.more) break;
    if (pages % 15 === 0) tick(61);
    assert.ok(pages < 100, 'more than 100 pages');
  }
  assert.ok(pages > 1, 'one answer carried the whole board');
  assert.deepEqual(got, Array.from({ length: n }, (_, i) => i + 1), 'batches lost, doubled or out of order');
});

await test('P0-2 since=0: loading boards from the start is limited per visitor (429 past 20 a minute)', async () => {
  const kv = new KV();
  const room = await board(kv);
  await fill(kv, room, 300, (i) => [stroke(32, i % 16, 3, i)]);
  const codes = [];
  for (let i = 0; i < 25; i++) codes.push((await poll(kv, room, 0, { client: visitor(78) })).status);
  assert.ok(codes.slice(0, L.DEEP_PER_MINUTE).every((c) => c === 200), `first ${L.DEEP_PER_MINUTE}: ${codes}`);
  assert.ok(codes.slice(L.DEEP_PER_MINUTE).every((c) => c === 429), `after: ${codes}`);
  assert.equal((await poll(kv, room, 0, { client: visitor(79) })).status, 200, 'another visitor is not limited');
  assert.equal((await poll(kv, room, 300, { client: visitor(78) })).status, 200, 'an up-to-date poll is not limited');
  // readers the entry gives no id (its reads, before node/draw-reads-id) share no counter: one cannot stop the rest
  const anon = [];
  for (let i = 0; i < 25; i++) anon.push((await poll(kv, room, 0, { client: null })).status);
  assert.ok(anon.every((c) => c === 200), `readers without an id: ${anon}`);
});

// ---- §1.3 the storm of polls -----------------------------------------------------------------------------------

await test('P0-3 storm: GETs make no board (the page, an unknown room, a preview bot)', async () => {
  const kv = new KV();
  assert.equal((await call(kv, 'GET', '/draw/')).status, 200);
  assert.equal((await call(kv, 'GET', '/draw/api/state?room=AAAAAAAAAAAAAAAA&since=0')).status, 404);
  assert.equal((await call(kv, 'GET', '/draw/api/state')).status, 404);
  assert.equal((await call(kv, 'GET', '/draw/api/room')).status, 404);
  assert.deepEqual(kv.writes().filter(([, k]) => !/^q:/.test(k)), [], `GETs wrote ${JSON.stringify(kv.writes())}`);
});

await test('P0-3 storm: a board is made only by a same-site JSON POST', async () => {
  const kv = new KV();
  const tries = {
    'text/plain form': { 'content-type': 'text/plain', origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' },
    'json from another site': { ...page, 'sec-fetch-site': 'cross-site' },
    'json, Origin of another site': { 'content-type': 'application/json', origin: 'https://evil.example' },
    'json from a sibling app': { ...page, origin: 'https://wall.run.uno.place', 'sec-fetch-site': 'same-site' },
  };
  for (const [name, headers] of Object.entries(tries)) {
    const r = await newRoom(kv, { headers });
    assert.ok(r.status === 403 || r.status === 415, `${name}: ${r.status}`);
  }
  assert.equal((await newRoom(kv, { client: null })).status, 403, 'not through the entry');
  assert.equal((await kv.list({ prefix: 'm:' })).keys.length, 0);
  assert.equal((await newRoom(kv)).status, 201, 'the page itself');
});

await test('P0-3 storm: 5 new boards an hour per visitor', async () => {
  const kv = new KV();
  const codes = [];
  for (let i = 0; i < 7; i++) codes.push((await newRoom(kv, { client: visitor(90) })).status);
  assert.deepEqual(codes, [201, 201, 201, 201, 201, 429, 429]);
  tick(3601);
  assert.equal((await newRoom(kv, { client: visitor(90) })).status, 201, 'after the hour');
});

await test('P0-3 storm: at 150 boards a new one replaces an empty, then an idle one — never a live or pinned one', async () => {
  const kv = new KV();
  const live = await board(kv, visitor(3000));
  const pinned = await board(kv, visitor(3001));
  assert.equal((await admin(kv, 'pin', `?room=${pinned}`)).status, 200);
  const drawn = [];
  for (let i = 0; i < 20; i++) {
    const r = await board(kv, visitor(3100 + i));
    await send(kv, r, [stroke()], { client: visitor(3100 + i) });
    drawn.push(r);
  }
  for (let i = 0; i < L.ROOMS_MAX - 22; i++) await board(kv, visitor(4000 + i));
  await send(kv, live, [stroke()], { client: visitor(3000) });
  tick(L.IDLE_S + 60);
  await send(kv, live, [stroke()], { client: visitor(3000) }); // live: drawn on just now
  // the 128 empty boards go first (the new ones are drawn on at once: live)
  for (let i = 0; i < L.ROOMS_MAX - 22; i++) {
    const r = await newRoom(kv, { client: visitor(6000 + i) });
    assert.equal(r.status, 201, JSON.stringify(r.json) + ' ' + i);
    await send(kv, r.json.room, [stroke()], { client: visitor(6000 + i) });
  }
  for (const r of [live, pinned, ...drawn]) assert.ok(await kv.get(`m:${r}`), 'a drawn-on board went before the empty ones');
  // then the idle drawn-on ones
  for (let i = 0; i < 20; i++) {
    const r = await newRoom(kv, { client: visitor(7000 + i) });
    assert.equal(r.status, 201);
    await send(kv, r.json.room, [stroke()], { client: visitor(7000 + i) });
  }
  for (const r of drawn) assert.ok(!(await kv.get(`m:${r}`)), 'an idle board was kept while a live one went');
  assert.ok(await kv.get(`m:${live}`), 'the live board was replaced');
  assert.ok(await kv.get(`m:${pinned}`), 'the pinned board was replaced');
  assert.equal(await kv.list({ prefix: `b:${drawn[0]}:` }).then((r) => r.keys.length), 0, 'a replaced board left its strokes');
  // with every board live or pinned a new one is refused, not squeezed in
  const full = new KV();
  const keep = [];
  for (let i = 0; i < L.ROOMS_MAX; i++) {
    const r = await board(full, visitor(8000 + i));
    await send(full, r, [stroke()], { client: visitor(8000 + i) });
    keep.push(r);
  }
  const r = await newRoom(full, { client: visitor(9999) });
  assert.equal(r.status, 503, `a 151st board among 150 live ones: ${r.status}`);
  for (const k of keep) assert.ok(await full.get(`m:${k}`), 'a live board was dropped');
});

await test('P0-3 storm: an unchanged board costs a poll a few KV reads and no write (presence once per 30 s)', async () => {
  const kv = new KV();
  const room = await board(kv);
  await fill(kv, room, 40);
  const seq = (await poll(kv, room, 0, { client: visitor(55) })).json.seq;
  kv.ops = [];
  for (let i = 0; i < 15; i++) {
    tick(2);
    const r = await poll(kv, room, seq, { client: visitor(55) });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.batches || [], []);
  }
  const reads = kv.ops.filter(([op]) => op === 'get' || op === 'list').length / 15;
  const writes = kv.writes().length;
  assert.ok(reads <= 5, `${reads} KV reads a poll`);
  assert.ok(writes <= 1, `${writes} KV writes in 15 polls over 30 s`);
  const r = await poll(kv, room, seq, { client: visitor(55) });
  assert.ok(r.size < 200, `an empty answer is ${r.size} bytes`);
});

// ---- §1.4 guessable rooms, garbage, crowds -----------------------------------------------------------------------

await test('P0-4 ids: the node makes 16-character base64url ids (96 bits); the client cannot choose one', async () => {
  const kv = new KV();
  const ids = new Set();
  for (let i = 0; i < 100; i++) {
    const r = await call(kv, 'POST', '/draw/api/room', { client: visitor(10000 + i), body: JSON.stringify({ room: 'abc123' }) });
    assert.equal(r.status, 201);
    assert.match(r.json.room, /^[A-Za-z0-9_-]{16}$/);
    ids.add(r.json.room);
  }
  assert.equal(ids.size, 100);
  assert.ok(![...ids].includes('abc123'));
});

await test('P0-4 ids: guessing boards is cut off (429 past 20 unknown a minute)', async () => {
  const kv = new KV();
  const room = await board(kv);
  const codes = [];
  for (let i = 0; i < 25; i++) codes.push((await poll(kv, `${'A'.repeat(15)}${'ABCDEFGHIJKLMNOPQRSTUVWXY'[i]}`, 0, { client: visitor(66) })).status);
  assert.ok(codes.slice(0, L.NOT_FOUND_PER_MINUTE).every((c) => c === 404), `first: ${codes}`);
  assert.ok(codes.slice(L.NOT_FOUND_PER_MINUTE).every((c) => c === 429), `after: ${codes}`);
  for (const bad of ['abc', 'abc123', '../../m:x', 'A'.repeat(64)]) assert.ok([404, 429].includes((await poll(kv, bad, 0, { client: visitor(67) })).status), bad);
  assert.equal((await poll(kv, room, 0, { client: visitor(68) })).status, 200);
});

await test('P0-4 strokes: only palette indices, widths 1–20, integer points inside the board; ≤8 strokes of ≤128 points', async () => {
  const kv = new KV();
  const room = await board(kv);
  const bad = {
    'a CSS colour': [{ c: 'red', w: 4, p: [1, 1, 2, 2] }],
    'colour 17 (16 is the eraser)': [{ c: 17, w: 4, p: [1, 1] }],
    'width 9999': [{ c: 1, w: 9999, p: [1, 1, 2, 2] }],
    'width 0': [{ c: 1, w: 0, p: [1, 1] }],
    'width 2.5': [{ c: 1, w: 2.5, p: [1, 1] }],
    'a negative point': [{ c: 1, w: 2, p: [-1, 5] }],
    'a point off the board': [{ c: 1, w: 2, p: [L.W + 1, 5] }],
    'NaN as a string': [{ c: 1, w: 2, p: ['NaN', 5] }],
    'a fraction': [{ c: 1, w: 2, p: [1.5, 5] }],
    'an odd number of coordinates': [{ c: 1, w: 2, p: [1, 2, 3] }],
    'no points': [{ c: 1, w: 2, p: [] }],
    '129 points': [stroke(129)],
    '9 strokes': Array.from({ length: 9 }, () => stroke(2)),
    'no strokes': [],
  };
  for (const [name, s] of Object.entries(bad)) {
    const r = await send(kv, room, s);
    assert.equal(r.status, 400, `${name}: ${r.status}`);
  }
  for (const body of ['{"s": "x"}', '[]', 'null', '{"s": [null]}']) {
    assert.equal((await call(kv, 'POST', `/draw/api/strokes?room=${room}`, { body })).status, 400, body);
  }
  assert.equal((await send(kv, room, [{ ...stroke(128), extra: '<img src=x onerror=alert(1)>' }, ...Array.from({ length: 7 }, () => stroke(4))])).status, 200, '8 strokes of up to 128 points');
  const got = (await poll(kv, room, 0)).json.batches[0][2];
  assert.deepEqual(Object.keys(got[0]).sort(), ['c', 'p', 'w'], 'a field other than c, w, p was kept');
});

await test('P0-4 crowd: 20 people draw on a board at once, the 21st watches until a minute passes', async () => {
  const kv = new KV();
  const room = await board(kv);
  for (let i = 0; i < L.PEOPLE_MAX; i++) assert.equal((await send(kv, room, [stroke()], { client: visitor(20000 + i) })).status, 200);
  const r = await send(kv, room, [stroke()], { client: visitor(20999) });
  assert.equal(r.status, 403, `the 21st: ${r.status}`);
  assert.equal((await poll(kv, room, 0, { client: visitor(20999) })).status, 200, 'the 21st can watch');
  assert.equal((await send(kv, room, [stroke()], { client: visitor(20000) })).status, 200, 'one of the 20 draws on');
  tick(61);
  assert.equal((await send(kv, room, [stroke()], { client: visitor(20999) })).status, 200, 'after a quiet minute the slot is free');
});

await test('P0-4 writes: 120 updates a minute per visitor; the refused one writes no strokes', async () => {
  const kv = new KV();
  const room = await board(kv);
  for (let i = 0; i < L.WRITES_PER_MINUTE; i++) assert.equal((await send(kv, room, [stroke(2)], { client: visitor(30) })).status, 200, `update ${i + 1}`);
  kv.ops = [];
  assert.equal((await send(kv, room, [stroke(2)], { client: visitor(30) })).status, 429);
  assert.deepEqual(kv.writes().filter(([, k]) => /^(b:|c:|s:|n:)/.test(k)), []);
});

// ---- the operator ------------------------------------------------------------------------------------------------

await test('admin: freeze stops writes (reads go on), clear blanks the board for every poller; only via the entry', async () => {
  const kv = new KV();
  const room = await board(kv);
  await fill(kv, room, 40);
  const seq = (await poll(kv, room, 0)).json.seq;
  for (const [h, m] of [[{}, 'POST'], [{ 'x-demo-admin': 'yes' }, 'POST'], [{ 'x-demo-admin': 'freeze' }, 'GET']]) {
    const r = await call(kv, m, `/draw/api/admin/freeze?room=${room}`, { headers: { ...page, ...h } });
    assert.equal(r.status, 404, `a visitor froze the board: ${JSON.stringify(h)} ${m}`);
  }
  assert.equal((await admin(kv, 'freeze', `?room=${room}`)).status, 200);
  assert.equal((await send(kv, room, [stroke()])).status, 423);
  const f = await poll(kv, room, seq);
  assert.equal(f.status, 200);
  assert.equal(f.json.frozen, true);
  assert.equal((await admin(kv, 'unfreeze', `?room=${room}`)).status, 200);
  assert.equal((await send(kv, room, [stroke()])).status, 200);
  assert.equal((await admin(kv, 'clear', `?room=${room}`)).status, 200);
  const c = await poll(kv, room, seq + 1);
  assert.equal(c.json.reset, true, 'a poller is not told the board was cleared');
  assert.deepEqual(c.json.batches || [], []);
  assert.equal(await kv.list({ prefix: `b:${room}:` }).then((r) => r.keys.length) + await kv.list({ prefix: `c:${room}:` }).then((r) => r.keys.length), 0, 'strokes left in KV');
  assert.equal((await send(kv, room, [stroke()])).status, 200);
  const after = await poll(kv, room, c.json.seq);
  assert.equal(after.json.batches.length, 1);
  const s = await admin(kv, 'stats');
  assert.equal(s.status, 200);
  assert.equal(s.json.rooms, 1);
  assert.ok(!JSON.stringify(s.json).match(/\d+\.\d+\.\d+\.\d+/), 'an address in the stats');
});

await test('48 KV operations a request (the node gives 64): a long board folds, loads, clears; stats at 150 boards', async () => {
  const kv = new KV();
  const room = await board(kv);
  const f = await fill(kv, room, 300, (i) => [stroke(2, i % 16, 3, i)]);
  assert.equal(f.ok, 300, `a write refused: ${f.last && f.last.status} ${f.last && JSON.stringify(f.last.json)}`);
  assert.ok(kv.reqMax <= BUDGET, `a request took ${kv.reqMax} operations`);
  assert.ok((await kv.list({ prefix: `c:${room}:` })).keys.length >= 300 / 16 - 1, 'the batches were not folded');
  tick(61);
  let since = 0, got = 0, pages = 0;
  for (;;) {
    const p = await poll(kv, room, since, { client: visitor(77) });
    assert.equal(p.status, 200, `page ${pages}: ${p.status} ${JSON.stringify(p.json)}`);
    got += p.json.batches.length;
    since = p.json.seq;
    pages++;
    if (!p.json.more) break;
  }
  assert.equal(got, 300, `loaded ${got} of 300 batches in ${pages} pages`);
  // a newcomer by the link the entry gives no id (a read): the whole board too
  since = 0; got = 0; pages = 0;
  for (;;) {
    const p = await poll(kv, room, since, { client: null });
    assert.equal(p.status, 200, `no id, page ${pages}: ${p.status} ${JSON.stringify(p.json)}`);
    got += p.json.batches.length;
    since = p.json.seq;
    if (++pages > 60 || !p.json.more) break;
  }
  assert.equal(got, 300, `no id: loaded ${got} of 300 batches in ${pages} pages`);
  let c, calls = 0;
  do {
    c = await admin(kv, 'clear', `?room=${room}`);
    assert.equal(c.status, 200, `clear: ${c.status} ${JSON.stringify(c.json)}`);
    calls++;
  } while (c.json.left && calls < 20);
  assert.equal(c.json.left, false, 'clear never finished');
  assert.equal((await kv.list({ prefix: `b:${room}:` })).keys.length + (await kv.list({ prefix: `c:${room}:` })).keys.length, 0, 'strokes left after clear');
  for (let i = 0; i < L.ROOMS_MAX - 1; i++) await board(kv, visitor(20000 + i));
  const st = await admin(kv, 'stats');
  assert.equal(st.status, 200, `stats: ${st.status}`);
  assert.equal(st.json.rooms, L.ROOMS_MAX);
  assert.ok(kv.reqMax <= BUDGET, `a request took ${kv.reqMax} operations`);
});

await test('page: one file, nothing from other sites, framed only by its own site; answers carry the app\'s time; a poller learns its own code', async () => {
  const kv = new KV();
  const r = await call(kv, 'GET', '/draw/?embed=1', { headers: {} });
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-security-policy') || '', /frame-ancestors 'self'/);
  assert.equal(r.headers.get('x-frame-options'), 'SAMEORIGIN');
  assert.equal(kv.ops.length, 0, 'the page touched the KV');
  const api = await call(kv, 'GET', '/draw/api/state?room=AAAAAAAAAAAAAAAA&since=0');
  assert.equal(api.headers.get('x-frame-options'), 'DENY', 'the API may be framed');
  assert.match(api.headers.get('content-security-policy') || '', /frame-ancestors 'none'/, 'the API\'s CSP');
  // 20 visits of the page, plain and embedded: no board (a board only by the first stroke)
  for (let i = 0; i < 20; i++) await call(kv, 'GET', i % 2 ? '/draw/?embed=1' : '/draw/', { client: visitor(900 + i), headers: {} });
  assert.equal((await admin(kv, 'stats')).json.rooms, 0, 'a visit made a board');
  const html = await (await app.fetch(new Request(HOST + '/draw/'), { KV: kv })).text();
  assert.ok(!/(src|href)=["']?https?:\/\/(?!uno\.place)/.test(html) && !/url\(https?:/.test(html), 'the page loads something from another site');
  assert.ok(!html.includes('__PALETTE__') && !html.includes('__REPLAY__'), 'a placeholder left in the page');
  assert.ok(html.includes('Draw together. <span>Realtime</span></h1>') && html.includes('>No Linux, this app runs on serverless like functions</p>'), 'the heading is not the agreed one');
  assert.ok(!/fetch\(|api\(/.test(html.slice(html.indexOf('function start('), html.indexOf('function makeRoom('))), 'the start screen asks the server');
  const pal = JSON.parse(html.match(/PAL=(\[[^\]]+\])/)[1]);
  assert.equal(pal.length, 16, 'the page\'s palette is not the 16 colours the app takes');
  const rp = JSON.parse(html.match(/var REPLAY=(\[.*?\]\]\]),START=/)[1]);
  assert.ok(rp.length > 5 && rp.every((x) => x[2].length <= 2 * 128), 'the showcase is not strokes of up to 128 points');
  const head = await call(kv, 'HEAD', '/draw/', { headers: {} });
  assert.equal(head.size, 0);
  const room = await board(kv);
  const p = await call(kv, 'GET', `/draw/api/state?room=${room}&since=0&here=1`);
  assert.match(p.headers.get('server-timing') || '', /^app;dur=\d+$/);
  assert.equal(p.json.you, A.slice(0, 4));
  assert.equal(p.json.here, 1);
  assert.equal((await poll(kv, room, 0)).json.you, undefined, 'the code on every poll');
});

// ---- big boards, many of them; retries; a write half done -------------------------------------------------------

await test('a node of 150 boards, 60 of them big (240 small batches, or full of large unfolded ones): replaced, stats, clear', async () => {
  const kv = new KV();
  const big = [];
  for (let i = 0; i < 60; i++) {
    const room = await board(kv, visitor(40000 + i));
    // odd boards: large batches, no chunk fits KEY_MAX, every batch a key of its own until the board is full (409);
    // even ones: 240 small batches, folded
    const r = await fill(kv, room, 240, (j) => (i % 2 ? [stroke(128, j % 16, 3, j), stroke(128, 1, 2, j + 1)] : [stroke(12, j % 16, 3, j)]));
    assert.ok(i % 2 ? r.last && r.last.status === 409 && r.ok > 30 : r.ok === 240, `board ${i}: ${r.ok} then ${r.last && r.last.status}`);
    big.push(room);
  }
  for (let i = big.length; i < L.ROOMS_MAX; i++) await board(kv, visitor(41000 + i));
  const st = await admin(kv, 'stats');
  assert.equal(st.status, 200, `stats: ${st.status}`);
  tick(L.IDLE_S + 60);
  for (let i = 0; i < 120; i++) {
    const r = await newRoom(kv, { client: visitor(42000 + i) });
    assert.equal(r.status, 201, `board ${i} at a full node: ${r.status} ${JSON.stringify(r.json)}`);
    await send(kv, r.json.room, [stroke()], { client: visitor(42000 + i) });
  }
  // the replaced boards' strokes go a budget at a time: what is left of them is bounded, not growing
  const live = new Set((await kv.list({ prefix: 'm:' })).keys.map((k) => k.name.slice(2)));
  const orphans = (await kv.list({ prefix: 'b:' })).keys.concat((await kv.list({ prefix: 'c:' })).keys).filter((k) => !live.has(k.name.split(':')[1])).length;
  assert.ok(orphans < 400, `${orphans} stroke keys of dropped boards left`);
  // and drawing goes on finishing them (every 4th batch lends its budget)
  const on = await board(kv, visitor(43001));
  assert.equal((await fill(kv, on, 200, (j) => [stroke(2, j % 16, 3, j)])).ok, 200);
  const live2 = new Set((await kv.list({ prefix: 'm:' })).keys.map((k) => k.name.slice(2)));
  const after = (await kv.list({ prefix: 'b:' })).keys.concat((await kv.list({ prefix: 'c:' })).keys).filter((k) => !live2.has(k.name.split(':')[1])).length;
  assert.equal(after, 0, `${after} stroke keys of dropped boards left after 200 batches drawn`);
  assert.equal((await kv.list({ prefix: 'd:' })).keys.length, 0, 'boards still marked as being dropped');
  console.log(`     120 new boards on a full node: ${orphans} stroke keys of dropped boards left, 0 after 200 batches drawn`);
  // clear the largest board kept (made anew and filled with large batches)
  const room = await board(kv, visitor(43000));
  const r = await fill(kv, room, 240, (j) => [stroke(128, j % 16, 3, j), stroke(128, 1, 2, j + 1)]);
  assert.ok(r.ok > 30, `filled ${r.ok}`);
  let c, calls = 0;
  do c = await admin(kv, 'clear', `?room=${room}`); while (c.status === 200 && c.json.left && ++calls < 60);
  assert.equal(c.status, 200, `clear: ${c.status}`);
  assert.equal(c.json.left, false, 'clear never finished');
  assert.equal((await kv.list({ prefix: `b:${room}:` })).keys.length, 0, 'strokes left after clear');
  assert.ok(kv.reqMax <= BUDGET, `a request took ${kv.reqMax} operations`);
});

await test('a batch sent again with its id is written once (the page retries after a lost answer); ids are per visitor', async () => {
  const kv = new KV();
  const room = await board(kv);
  const a = await send(kv, room, [stroke()], { id: 'abcdefgh123' });
  const b = await send(kv, room, [stroke()], { id: 'abcdefgh123' });
  assert.equal(a.status, 200);
  assert.equal(b.status, 200);
  assert.equal(b.json.seq, a.json.seq, 'the retry made a batch of its own');
  const c = await send(kv, room, [stroke()], { id: 'abcdefgh123', client: visitor(2) });
  assert.equal(c.status, 200);
  assert.notEqual(c.json.seq, a.json.seq, 'another visitor\'s batch with the same id was taken for a retry');
  const all = (await poll(kv, room, 0, { client: visitor(3) })).json.batches.map((x) => x[0]);
  assert.deepEqual(all, [a.json.seq, c.json.seq]);
  assert.equal((await send(kv, room, [stroke()], { id: 'bad id!' })).status, 200, 'a bad id is ignored, not refused');
});

await test('no 503 for a written batch: a failure after its write still answers 200 (no copy on the retry)', async () => {
  const kv = new KV();
  const room = await board(kv);
  await fill(kv, room, 15);
  for (const at of [/^put i:/, /^put m:/, /^put t:/, /^get b:/, /^put c:/]) {
    kv.failOn = at;
    const r = await send(kv, room, [stroke()], { id: `id${String(at).replace(/\W/g, '')}xx` });
    kv.failOn = null;
    assert.equal(r.status, 200, `${at}: ${r.status} ${JSON.stringify(r.json)}`);
  }
  const seqs = [];
  let since = 0;
  for (let i = 0; i < 5; i++) {
    const p = await poll(kv, room, since, { client: visitor(9) });
    seqs.push(...p.json.batches.map((x) => x[0]));
    since = p.json.seq;
    if (!p.json.more) break;
  }
  assert.equal(seqs.length, 20, `the board has ${seqs.length} batches, not 20`);
});

await test(`every request above kept within ${BUDGET} KV operations`, async () => {
  assert.ok(worst.n <= BUDGET, `${worst.what} took ${worst.n}`);
  console.log(`     the most: ${worst.n} (${worst.what})`);
});

await test('a board made from the page starts with its picture (a flag, no strokes stored); an eraser stroke is taken', async () => {
  const kv = new KV();
  const r = await newRoom(kv, { body: JSON.stringify({ seed: 'r1' }) });
  assert.equal(r.status, 201);
  const room = r.json.room;
  assert.equal((await poll(kv, room, 0)).json.seed, 'r1');
  assert.equal((await kv.list({ prefix: `b:${room}:` })).keys.length, 0, 'the picture was stored as strokes');
  const plain = await board(kv, visitor(2));
  assert.equal((await poll(kv, plain, 0)).json.seed, undefined, 'a board without the seed starts with the picture');
  const odd = await newRoom(kv, { client: visitor(3), body: JSON.stringify({ seed: '<x>' }) });
  assert.equal(odd.status, 201);
  assert.equal((await poll(kv, odd.json.room, 0)).json.seed, undefined, 'another seed was kept');
  const er = await send(kv, room, [{ c: L.ERASER, w: 16, p: [10, 10, 200, 200] }]);
  assert.equal(er.status, 200, `an eraser stroke: ${JSON.stringify(er.json)}`);
  assert.equal((await send(kv, room, [{ c: 17, w: 16, p: [10, 10] }])).status, 400, 'colour 17');
  await admin(kv, 'clear', `?room=${room}`);
  assert.equal((await poll(kv, room, 0)).json.seed, 'r1', 'clear took the picture away');
});

console.log(fails ? `${fails} FAILED` : 'PASS');
process.exit(fails ? 1 : 0);
