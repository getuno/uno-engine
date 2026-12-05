// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Spark on seL4 — "Draw together" `draw`: a board per link, everyone with the link draws on it.
//
// Boards live in the node's Guardian (KV in the node's memory): a board is kept 24 h after its last stroke, two
// days at most, and every board is lost when the node restarts. The page says so.
//
// The abuse review, its four blockers, and how this app meets them:
//  1. The Guardian's memory. A board is append-only: each batch of strokes is a key of its own, written once
//     (`b:<room>:<seq>`); 16 of them are folded into one chunk (`c:<room>:<k>`) by the writer of the 16th if
//     they fit KEY_MAX. Nothing is ever rewritten whole, no value is over 16 KB. A board holds at most
//     ROOM_BYTES of strokes and ROOM_BATCHES batches, the node at most ROOMS_MAX boards: ~19 MB of strokes in
//     all. A batch is at most 8 strokes of 128 points.
//  2. `since=0`. An answer carries at most PAGE_BYTES / PAGE_BATCHES, with `more` and the `seq` to ask from next;
//     a reader far behind (a board loaded from its start) is limited to DEEP_PER_MINUTE such pages a minute (a
//     reader with the entry's id; every page is bounded anyway, and the entry caps the node's reads).
//  3. The storm of polls. The page polls only an open board (a visitor who has not drawn has none: the start picture
//     is drawn in the browser, a board is made by the first stroke), slower when nothing changes and not at all in
//     a hidden tab; a board is made only by POST /api/room; when the node holds ROOMS_MAX boards the new one replaces an empty or idle one (never a pinned
//     one, never one drawn on in the last 10 minutes).
//  4. Guessable rooms. The node makes the id: 16 characters of base64url from 12 random bytes (96 bits); an
//     unknown board counts against NOT_FOUND_PER_MINUTE. Strokes are checked here: a colour index 0..15, a width
//     1..20, integer points inside the board; at most 20 people draw on a board at once (those who drew in the
//     last 60 s), the others watch.
//
// The node gives a request 64 KV operations (spark-demo-pack.rs: EdgeKv ops_per_call 64; the 65th throws `limit`);
// this app keeps to OPS = 48 whatever the board's size or the number of boards. Every request counts its own
// (`metered`) and stops in time: a page of a poll ends early with `more`, a
// fold, a clear, a cleanup of an old board go as far as the budget lets and the rest is done by a later request
// (measured on the emulator: past ~60 batches a board could not be loaded, cleared or folded).
//
// Who is who: the node's entry sends `x-demo-client` = HMAC(visitor IP) with the node's secret, on writes to
// this app (edge/core/src/demo.rs; on its reads too with node/draw-reads-id). A read without it is no one's: not
// counted as a viewer, not limited per visitor. The app never sees the address; a stroke carries the first 4 hex digits.
// Writes come only from the page: POST needs `content-type: application/json` and, when a browser sends them,
// a same-origin `Sec-Fetch-Site` / `Origin` (as the wall).
//
//   GET  /draw/[?embed=1]             the page (a board is /draw/#<room>; embed: the board alone, for the main page's
//                                     iframe: the page may be framed by its own site, the API not)
//   POST /draw/api/room               {seed?: 'r1'} → {room} (a new board; seed: it starts with the page's picture)
//   GET  /draw/api/state?room=R&since=S[&here=1]
//                                     {seq, head, batches: [[seq, who, strokes], …], more?, reset?, frozen?, here?, seed?}
//                                     ask again with since = seq; `reset`: the board was cleared, start blank
//   POST /draw/api/strokes?room=R     {s: [{c, w, p: [x0, y0, x1, y1, …]}, …], id?} → {seq}
//                                     id: the batch's own (8..24 of [A-Za-z0-9_-]); sent again → the same seq, no copy
//   POST /draw/api/admin/<word>[?room=R]   only with `x-demo-admin: <word>` (only the entry sets it):
//                                     freeze / unfreeze / clear / pin / unpin a board, stats of all
// The `/draw` prefix is optional (the app also works on its own address).
//
// KV: `m:<r>` the board {created, last, t, seed?} (TTL: 24 h after the last stroke, created + 2 days at most); `a:<r>`
// the admin's flags {frozen, pin, base} (base: the seq the board was cleared at); `s:<r>` the batch counter,
// `n:<r>` the bytes counter (both incr, removed with the board); `d:<r>` a board being dropped; `b:<r>:<seq>`, `c:<r>:<k>` the strokes (TTL:
// past the board's last day); `w:<r>:<who>` / `v:<r>:<who>` a drawer / a viewer seen in the last minute (TTL
// 60 s); `i:<r>:<who 8><id>` a batch's id → its seq (TTL RETRY_S); `q:<who>` the visitor's counters this minute (TTL 120 s); `rc:<who>` boards the visitor made this hour.

export const LIMITS = {
  W: 1600, H: 1000, // the board's coordinates
  COLOURS: 16, ERASER: 16, WIDTH_MIN: 1, WIDTH_MAX: 20, // c = ERASER: an eraser stroke (16 colours, 0..15)
  STROKES_PER_BATCH: 8, POINTS_PER_STROKE: 128,
  ROOM_BYTES: 128 << 10, ROOM_BATCHES: 1500, ROOMS_MAX: 150, PEOPLE_MAX: 20,
  PAGE_BYTES: 32 << 10, PAGE_BATCHES: 96, CHUNK: 16, KEY_MAX: 16 << 10, OPS: 48, RETRY_S: 600,
  WRITES_PER_MINUTE: 120, // the entry's draw per_minute (edge/core/src/demo.rs)
  DEEP_PER_MINUTE: 20, NOT_FOUND_PER_MINUTE: 20, ROOMS_PER_HOUR: 5,
  IDLE_S: 600, DAY_S: 86400, LIFE_S: 2 * 86400,
};
const L = LIMITS;
const ID = /^[A-Za-z0-9_-]{16}$/;
const SEED = 'r1'; // the start picture: REPLAY below, version 1
const PALETTE = [
  '#1d2230', '#f8f8f2', '#7a8291', '#c9cdd4', '#e03131', '#f76707', '#f59f00', '#8d5524',
  '#2f9e44', '#8ce99a', '#1098ad', '#66d9e8', '#1c7ed6', '#5b5be8', '#ae3ec9', '#f783ac',
];

const SAFE = { 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer' };
// the page may be framed by its own site (the main page's "Live app" tab: an iframe of /draw/?embed=1); the API not
const API_CSP = "default-src 'none'; frame-ancestors 'none'"; // the API's answers: never framed (X-Frame-Options DENY)
const CSP = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; " +
  "frame-ancestors 'self'; base-uri 'none'; form-action 'none'";
const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'content-security-policy': API_CSP, ...SAFE, ...headers },
  });
const fail = (status, error, message, headers) => json({ error, message }, status, headers);
const now = () => Math.floor(Date.now() / 1000);

/** The KV with this request's count of operations: `left` is what remains of L.OPS (the node's 64, less 16). */
function metered(kv) {
  let used = 0;
  const m = { get left() { return L.OPS - used; } };
  for (const f of ['get', 'put', 'delete', 'list', 'incr']) {
    m[f] = (...a) => {
      used++;
      return kv[f](...a);
    };
  }
  return m;
}

/** The visitor: the entry's HMAC of the IP, its first 32 hex digits; null without it (not via the entry). */
function who(request) {
  const h = (request.headers.get('x-demo-client') || '').toLowerCase();
  return /^[0-9a-f]{32,128}$/.test(h) ? h.slice(0, 32) : null;
}

/** null if a write may come from here, else the refusal (as the wall's). */
function crossSite(request) {
  const ct = (request.headers.get('content-type') || '').toLowerCase();
  if (!/^application\/json\s*(;|$)/.test(ct)) return fail(415, 'json_only', 'Send JSON with content-type: application/json.');
  const site = request.headers.get('sec-fetch-site');
  if (site !== null && site !== 'same-origin' && site !== 'none') return fail(403, 'cross_site', 'Boards can be drawn on only from their page.');
  const origin = request.headers.get('origin');
  if (origin !== null) {
    let oh = null;
    try {
      const o = new URL(origin);
      if (o.protocol === 'https:') oh = o.host.toLowerCase();
    } catch {
      // "null" or garbage
    }
    const host = new URL(request.url).host.toLowerCase();
    if (oh === null || (oh !== host && `draw.${oh}` !== host)) return fail(403, 'cross_site', 'Boards can be drawn on only from their page.');
  }
  return null;
}

function newId() {
  const b = new Uint8Array(12);
  crypto.getRandomValues(b);
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_');
}

/** The visitor's counter `kind` this minute (or hour): +1, and whether it is still within `max`. */
async function count(kv, key, kind, max, period = 60) {
  const slot = Math.floor(now() / period);
  const r = (await kv.get(key, 'json')) || {};
  const c = r.slot === slot ? r : { slot };
  c[kind] = (c[kind] || 0) + 1;
  if (c[kind] > max) return { ok: false, retry: period - (now() % period) };
  await kv.put(key, JSON.stringify(c), { expirationTtl: period * 2 });
  return { ok: true };
}
const tooMany = (c, what) => fail(429, 'rate', `${what} Try again in ${c.retry} s.`, { 'retry-after': String(c.retry) });

/** A stroke batch as sent, checked and rebuilt from integers only; or null. */
function strokes(body) {
  const s = body && body.s;
  if (!Array.isArray(s) || s.length < 1 || s.length > L.STROKES_PER_BATCH) return null;
  const out = [];
  for (const k of s) {
    if (!k || typeof k !== 'object') return null;
    const { c, w, p } = k;
    if (!Number.isInteger(c) || c < 0 || (c >= L.COLOURS && c !== L.ERASER)) return null;
    if (!Number.isInteger(w) || w < L.WIDTH_MIN || w > L.WIDTH_MAX) return null;
    if (!Array.isArray(p) || p.length < 2 || p.length % 2 || p.length > 2 * L.POINTS_PER_STROKE) return null;
    for (let i = 0; i < p.length; i++) {
      const v = p[i], max = i % 2 ? L.H : L.W;
      if (!Number.isInteger(v) || v < 0 || v > max) return null;
    }
    out.push({ c, w, p: p.slice() });
  }
  return out;
}

const ttlLeft = (m) => Math.max(60, m.created + L.LIFE_S - now());
const metaTtl = (m) => Math.max(60, Math.min(L.DAY_S, m.created + L.LIFE_S - now()));
async function flags(kv, room) {
  return (await kv.get(`a:${room}`, 'json')) || {};
}

/** The boards: one list (there are at most ROOMS_MAX, and a few more while two are made at once). */
async function rooms(kv) {
  const r = await kv.list({ prefix: 'm:', limit: 1000 });
  return r.keys.map((k) => k.name.slice(2));
}

/** Deletes the keys under `prefix` while `keep` operations are left; true if none are left there. */
async function wipe(kv, prefix, keep) {
  const limit = Math.min(1000, kv.left - keep - 1);
  if (limit < 1) return false;
  const r = await kv.list({ prefix, limit });
  for (const k of r.keys) {
    if (kv.left <= keep) return false;
    await kv.delete(k.name);
  }
  return r.keys.length < limit; // a page not full: nothing more under the prefix
}

/** The board's place in the order of replacement: `t:<last stroke, s, 10 digits>:<room>`, 0 while nothing is
 *  drawn: one list gives the empty boards first, then the longest idle. */
const tkey = (room, t) => `t:${String(t).padStart(10, '0')}:${room}`;

/** A board away: marked `d:` (to be finished), its `m:` first (gone for visitors at once), its strokes as far as
 *  the budget lets, the mark last. A board half dropped is finished by later requests (`sweepDropped`): what the
 *  replaced boards leave behind does not pile up. */
async function dropRoom(kv, room, keep = 2, t = null, marked = false) {
  if (!marked) await kv.put(`d:${room}`, '1', { expirationTtl: L.LIFE_S + 600 });
  for (const k of [`m:${room}`, `a:${room}`, ...(t === null ? [] : [tkey(room, t)])]) if (kv.left > keep) await kv.delete(k);
  for (const prefix of [`b:${room}:`, `c:${room}:`, `i:${room}:`, `w:${room}:`, `v:${room}:`]) if (!(await wipe(kv, prefix, keep + 2))) return false;
  for (const k of [`n:${room}`, `s:${room}`, `d:${room}`]) if (kv.left > keep) await kv.delete(k);
  return kv.left > keep;
}

/** The boards dropped part way (`d:`): finished, as far as the budget above `keep` goes. */
async function sweepDropped(kv, keep) {
  if (kv.left <= keep + 6) return;
  const r = await kv.list({ prefix: 'd:', limit: 4 });
  for (const k of r.keys) {
    if (kv.left <= keep + 4) return;
    if (!(await dropRoom(kv, k.name.slice(2), keep, null, true))) return;
  }
}

/** Room for one more board: when ROOMS_MAX are kept, the one to replace — empty ones first, then the longest
 *  idle (> IDLE_S); never a pinned one. null: all are in use. */
async function makeRoom(kv) {
  const ids = await rooms(kv);
  if (ids.length < L.ROOMS_MAX) return true;
  // the order of replacement in one list (tkey): empty ones, then the longest idle; a few reads, not ROOMS_MAX
  const t = now();
  const r = await kv.list({ prefix: 't:', limit: 20 });
  for (const k of r.keys) {
    if (kv.left < 8) break;
    const [, ts, id] = k.name.split(':');
    const last = Number(ts);
    if (last !== 0 && t - last <= L.IDLE_S) break; // the rest are newer still
    const m = await kv.get(`m:${id}`, 'json');
    if (!m || (m.t || 0) !== last) {
      await kv.delete(k.name); // a stale place (its board gone, or drawn on since)
      continue;
    }
    if ((await flags(kv, id)).pin) continue;
    await dropRoom(kv, id, 3, last); // its m: goes at once; strokes past the budget, by later requests (d:)
    return true;
  }
  return false;
}

/** Boards that expired by TTL (their `m:` is gone, their counters and strokes not yet): removed, a few at a time. */
async function sweep(kv, keep) {
  // one list of every board's counter, then a few looked at from a random place: the live boards first in the
  // order of keys do not hide the expired ones behind them
  const keys = (await kv.list({ prefix: 's:', limit: 1000 })).keys;
  const from = Math.floor(Math.random() * keys.length);
  for (let i = 0; i < keys.length; i++) {
    if (kv.left <= keep + 4) return;
    const id = keys[(from + i) % keys.length].name.slice(2);
    if (!(await kv.get(`m:${id}`))) await dropRoom(kv, id, keep);
  }
}

async function createRoom(request, kv) {
  const me = who(request);
  if (!me) return fail(403, 'no_client', 'Boards are made only through the demo page.');
  const refused = crossSite(request);
  if (refused) return refused;
  const c = await count(kv, `rc:${me}`, 'rooms', L.ROOMS_PER_HOUR, 3600);
  if (!c.ok) return tooMany(c, `Up to ${L.ROOMS_PER_HOUR} new boards an hour.`);
  // the sweep leaves makeRoom what a full node needs: two lists, a few boards looked at, a drop, the new board's keys
  if ((await kv.incr('created')) % 10 === 0) await sweep(kv, 30);
  else await sweepDropped(kv, 30);
  if (!(await makeRoom(kv))) return fail(503, 'boards_full', 'All boards are in use right now. Try again in a few minutes.', { 'retry-after': '120' });
  let body = null;
  try {
    body = await request.json();
  } catch {
    // no body: a blank board
  }
  const room = newId();
  const t = now();
  const m = { created: t, last: t, t: 0 };
  // the start picture (the page's own drawing, drawn by the page under the strokes): a flag, no strokes in KV
  if (body && body.seed === SEED) m.seed = SEED;
  await kv.put(`m:${room}`, JSON.stringify(m), { expirationTtl: metaTtl(m) });
  await kv.put(tkey(room, 0), '', { expirationTtl: metaTtl(m) });
  return json({ room }, 201);
}

async function unknown(kv, me) {
  const c = await count(kv, `q:${me || 'anon'}`, 'nf', L.NOT_FOUND_PER_MINUTE);
  if (!c.ok) return tooMany(c, 'Too many unknown boards.');
  return fail(404, 'no_board', 'No such board: it may have expired, or the server restarted.');
}

/** One batch by its seq: out of its chunk when the chunk is complete (one read for CHUNK batches, cached for this
 *  request), else its own key (a chunk not folded: its batches are keys of their own). */
async function batch(kv, room, seq, chunks, head) {
  const k = Math.floor((seq - 1) / L.CHUNK);
  if ((k + 1) * L.CHUNK <= head) {
    if (!chunks.has(k)) chunks.set(k, await kv.get(`c:${room}:${k}`, 'json'));
    const ch = chunks.get(k);
    if (ch) return ch[(seq - 1) % L.CHUNK] || null;
  }
  return kv.get(`b:${room}:${seq}`, 'json');
}

async function state(request, kv, url) {
  const room = url.searchParams.get('room') || '';
  const me = who(request);
  if (!ID.test(room)) return unknown(kv, me);
  const m = await kv.get(`m:${room}`, 'json');
  if (!m) return unknown(kv, me);
  const s = url.searchParams.get('since');
  const since = s !== null && /^\d{1,9}$/.test(s) ? Number(s) : 0;
  const a = await flags(kv, room);
  const head = Number((await kv.get(`s:${room}`)) || 0);
  const base = a.base || 0;
  const out = { seq: since, head };
  if (since < base || since > head) {
    out.reset = true;
    out.seq = base;
  }
  if (a.frozen) out.frozen = true;
  if (m.seed) out.seed = m.seed;
  if (me) {
    // a viewer seen in the last minute: one write per viewer per 30 s at most
    const v = Number((await kv.get(`v:${room}:${me}`)) || 0);
    if (now() - v >= 30) await kv.put(`v:${room}:${me}`, String(now()), { expirationTtl: 60 });
  }
  if (url.searchParams.get('here') === '1') {
    // people here: viewers and drawers of the last minute (a reader without the entry's id is not a viewer), at least
    // the one asking
    const ids = new Set();
    for (const p of [`v:${room}:`, `w:${room}:`]) for (const k of (await kv.list({ prefix: p, limit: 100 })).keys) ids.add(k.name.slice(p.length));
    out.here = Math.max(1, ids.size);
  }
  if (url.searchParams.get('here') === '1' && me) out.you = me.slice(0, 4);
  if (out.seq >= head) return json(out);
  // far behind: the visitor's DEEP_PER_MINUTE. A reader without the entry's id is not counted (one counter for all of
  // them would let one stop every newcomer); each page is bounded (OPS, PAGE_BYTES) and the entry caps the node's reads
  if (head - out.seq > L.PAGE_BATCHES && me) {
    const c = await count(kv, `q:${me}`, 'deep', L.DEEP_PER_MINUTE);
    if (!c.ok) return tooMany(c, 'Loading boards from the start too often.');
  }
  const batches = [], chunks = new Map();
  let bytes = 0, at = out.seq;
  for (let q = out.seq + 1; q <= head; q++) {
    if (kv.left < 4 && batches.length) {
      out.more = true; // the request's KV operations: the rest from here, next time
      break;
    }
    if (kv.left < 3) break;
    const b = await batch(kv, room, q, chunks, head);
    if (!b) {
      if (q > head - 16) break; // a writer may still be putting it: ask again from here
      at = q; // one that never came (its writer failed): skipped
      continue;
    }
    const size = JSON.stringify(b).length;
    if (batches.length && (bytes + size > L.PAGE_BYTES || batches.length >= L.PAGE_BATCHES)) {
      out.more = true;
      break;
    }
    batches.push(b);
    bytes += size;
    at = q;
  }
  out.seq = at;
  out.batches = batches;
  return json(out);
}

async function draw(request, kv, url) {
  const me = who(request);
  if (!me) return fail(403, 'no_client', 'Boards can be drawn on only through the demo page.');
  const refused = crossSite(request);
  if (refused) return refused;
  const room = url.searchParams.get('room') || '';
  if (!ID.test(room)) return unknown(kv, me);
  const m = await kv.get(`m:${room}`, 'json');
  if (!m) return unknown(kv, me);
  let body;
  try {
    body = await request.json();
  } catch {
    body = null;
  }
  const s = strokes(body);
  if (!s) return fail(400, 'bad_strokes', `Send {"s": [{"c": 0-${L.COLOURS - 1}, "w": ${L.WIDTH_MIN}-${L.WIDTH_MAX}, "p": [x, y, …]}]}: up to ${L.STROKES_PER_BATCH} strokes of ${L.POINTS_PER_STROKE} points inside ${L.W}×${L.H}.`);
  // the batch's id (the page's, the same on every retry): a batch written already answers its seq again, no copy
  const bid = typeof body.id === 'string' && /^[A-Za-z0-9_-]{8,24}$/.test(body.id) ? body.id : null;
  if (bid) {
    const was = await kv.get(`i:${room}:${me.slice(0, 8)}${bid}`);
    if (was) return json({ seq: Number(was), again: true });
  }
  const a = await flags(kv, room);
  if (a.frozen) return fail(423, 'frozen', 'This board is frozen by the operator: you can still watch it.');
  const c = await count(kv, `q:${me}`, 'writes', L.WRITES_PER_MINUTE);
  if (!c.ok) return tooMany(c, `Up to ${L.WRITES_PER_MINUTE} updates a minute.`);
  // up to PEOPLE_MAX drawers: those who drew in the last minute (the mark renewed every 30 s)
  const drew = Number((await kv.get(`w:${room}:${me}`)) || 0);
  if (!drew) {
    const drawing = (await kv.list({ prefix: `w:${room}:`, limit: L.PEOPLE_MAX + 1 })).keys.length;
    if (drawing >= L.PEOPLE_MAX) return fail(403, 'board_crowded', `${L.PEOPLE_MAX} people are drawing here already; you can watch. Try again in a minute.`);
  }
  if (now() - drew >= 30) await kv.put(`w:${room}:${me}`, String(now()), { expirationTtl: 60 });
  const base = a.base || 0;
  const rec = JSON.stringify(s);
  if (Number((await kv.get(`s:${room}`)) || 0) - base >= L.ROOM_BATCHES) return full();
  const bytes = await kv.incr(`n:${room}`, rec.length);
  if (bytes > L.ROOM_BYTES) {
    await kv.incr(`n:${room}`, -rec.length);
    return full();
  }
  const seq = await kv.incr(`s:${room}`);
  const ttl = ttlLeft(m) + 120;
  await kv.put(`b:${room}:${seq}`, JSON.stringify([seq, me.slice(0, 4), s]), { expirationTtl: ttl });
  // the batch is written: from here on its writer gets 200 whatever the rest does (each step best-effort)
  try {
    if (bid) await kv.put(`i:${room}:${me.slice(0, 8)}${bid}`, String(seq), { expirationTtl: L.RETRY_S });
    const t = now();
    // the board's last stroke, once a minute (and at its first): its m: and its place in the order of replacement
    if ((seq - base === 1 || t - m.last >= 60) && kv.left >= 3) {
      const old = tkey(room, m.t || 0);
      m.last = t;
      m.t = t;
      await kv.put(`m:${room}`, JSON.stringify(m), { expirationTtl: metaTtl(m) });
      await kv.put(tkey(room, t), '', { expirationTtl: metaTtl(m) });
      if (old !== tkey(room, t)) await kv.delete(old);
    }
    // the fold (2 × CHUNK + 1 operations) when the budget has it; else the chunk's batches stay keys of their own
    if (seq % L.CHUNK === 0 && kv.left >= 2 * L.CHUNK + 1) await fold(kv, room, seq, ttl);
    // every 4th batch lends what is left of its budget to the boards dropped part way
    else if (seq % 4 === 2) await sweepDropped(kv, 2);
  } catch {
    // not done: the batch stands; a missing id lets a retry write it again, a missing fold reads it key by key
  }
  return json({ seq });
}
const full = () => fail(409, 'board_full', 'This board is full. Start a new one.');

/** The writer of every CHUNK-th batch folds the last CHUNK into one key, if all of them are there. */
async function fold(kv, room, seq, ttl) {
  const got = [];
  for (let q = seq - L.CHUNK + 1; q <= seq; q++) {
    const b = await kv.get(`b:${room}:${q}`, 'json');
    if (!b) return;
    got.push(b);
  }
  const chunk = JSON.stringify(got);
  if (chunk.length > L.KEY_MAX) return; // large batches stay keys of their own: no value over KEY_MAX
  await kv.put(`c:${room}:${seq / L.CHUNK - 1}`, chunk, { expirationTtl: ttl });
  for (let q = seq - L.CHUNK + 1; q <= seq; q++) await kv.delete(`b:${room}:${q}`);
}

async function admin(kv, word, url) {
  if (word === 'stats') {
    const list = [];
    let bytes = 0;
    const ids = await rooms(kv);
    for (const id of ids) {
      if (kv.left < 5) break; // the request's KV operations: the first boards only (`partial`)
      const [m, a] = [await kv.get(`m:${id}`, 'json'), await flags(kv, id)];
      const n = Number((await kv.get(`n:${id}`)) || 0), s = Number((await kv.get(`s:${id}`)) || 0);
      bytes += n;
      if (m) list.push({ room: id, batches: s - (a.base || 0), bytes: n, last: m.last, frozen: !!a.frozen, pin: !!a.pin });
    }
    list.sort((x, y) => y.bytes - x.bytes);
    return json({ rooms: ids.length, rooms_max: L.ROOMS_MAX, bytes, top: list.slice(0, 10), partial: list.length < ids.length });
  }
  const room = url.searchParams.get('room') || '';
  if (!ID.test(room)) return fail(400, 'no_room', 'Name a board: ?room=<id>.');
  const m = await kv.get(`m:${room}`, 'json');
  if (!m) return fail(404, 'no_board', 'No such board.');
  const a = await flags(kv, room);
  if (word === 'freeze' || word === 'unfreeze') a.frozen = word === 'freeze';
  else if (word === 'pin' || word === 'unpin') a.pin = word === 'pin';
  else if (word === 'clear') {
    a.base = await kv.incr(`s:${room}`); // a seq of its own: every poller so far is behind it, and told to start blank
    await kv.put(`a:${room}`, JSON.stringify(a), { expirationTtl: ttlLeft(m) + 120 });
    await kv.delete(`n:${room}`);
    // the old strokes (below base: never read again) as far as this request's budget goes; `left`: clear again
    const done = (await wipe(kv, `b:${room}:`, 1)) && (await wipe(kv, `c:${room}:`, 1));
    return json({ room, frozen: !!a.frozen, pin: !!a.pin, base: a.base, left: !done });
  } else return fail(404, 'not_found', 'Nothing here.');
  await kv.put(`a:${room}`, JSON.stringify(a), { expirationTtl: ttlLeft(m) + 120 });
  return json({ room, frozen: !!a.frozen, pin: !!a.pin, base: a.base || 0 });
}

export default {
  async fetch(request, env) {
    const t0 = Date.now();
    const r = await handle(request, env);
    try {
      r.headers.set('server-timing', `app;dur=${Date.now() - t0}`);
    } catch {
      // immutable headers: the answer goes without its timing
    }
    return r;
  },
};

async function handle(request, env) {
  const kv = metered(env.KV);
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/draw(?=\/|$)/, '') || '/';
  try {
    if ((request.method === 'GET' || request.method === 'HEAD') && (path === '/' || path === '/index.html')) {
      return new Response(request.method === 'HEAD' ? null : PAGE, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache', 'content-security-policy': CSP, ...SAFE, 'x-frame-options': 'SAMEORIGIN' } });
    }
    if (request.method === 'GET' && path === '/api/state') return await state(request, kv, url);
    if (request.method === 'POST' && path === '/api/strokes') return await draw(request, kv, url);
    if (request.method === 'POST' && path === '/api/room') return await createRoom(request, kv);
    const adm = path.match(/^\/api\/admin\/([a-z]+)$/);
    if (request.method === 'POST' && adm && request.headers.get('x-demo-admin') === adm[1]) return await admin(kv, adm[1], url);
    return fail(404, 'not_found', 'Nothing here.');
  } catch (e) {
    return fail(503, 'guardian', `The board is unavailable right now (${e && e.code ? e.code : 'error'}).`, { 'retry-after': '5' });
  }
}

// The page. Its script polls 2 s while people draw, 5 s after 15 s of quiet, 15 s after
// a minute, never in a hidden tab, and backs off on 429/503 by Retry-After (the poll measurement on the emulator).
// Before the first stroke there is no board: the start picture (REPLAY, the board's seed) is drawn in the browser, no
// requests; the first stroke makes the board (seed 'r1') and its link.
const REPLAY = '[[8,18,[-20,760,4,750,28,740,52,731,76,721,100,711,124,701,148,693,172,683,196,675,220,667,244,658,268,651,292,643,316,636,340,629,364,623,388,618,412,612,436,608,460,604,484,600,508,597,532,594,556,592,580,591,604,591,628,590,652,590,676,591,700,593,724,595,748,597,772,601,796,604,820,609,844,613,868,618,892,624,916,630,940,638,964,645,988,652,1012,659,1036,667,1060,676,1084,685,1108,694,1132,704,1156,713,1180,722,1204,732,1228,741,1252,751,1276,762,1300,771,1324,781,1348,791,1372,801,1396,811,1420,820,1444,829,1468,838,1492,847,1516,855,1540,863,1564,871,1588,878,1612,884,1636,892]],[9,14,[600,860,618,853,636,848,654,842,672,835,690,829,708,823,726,817,744,811,762,806,780,800,798,795,816,789,834,785,852,780,870,775,888,770,906,767,924,763,942,759,960,756,978,753,996,750,1014,748,1032,745,1050,744,1068,743,1086,741,1104,741,1122,740,1140,740,1158,740,1176,740,1194,742,1212,743,1230,744,1248,745,1266,747,1284,751,1302,753,1320,756,1338,759,1356,763,1374,767,1392,771,1410,775,1428,780,1446,785,1464,789,1482,795,1500,800,1518,806,1536,811,1554,817,1572,823,1590,828,1608,835,1626,842,1644,848,1662,854]],[6,18,[1373,211,1372,219,1370,228,1368,236,1364,245,1361,253,1356,261,1350,268,1343,273,1337,279,1328,282,1320,287,1312,290,1304,292,1293,291,1286,291,1277,291,1268,289,1259,286,1252,282,1244,277,1237,272,1230,265,1224,258,1220,252,1215,244,1213,234,1209,227,1207,217,1208,208,1209,201,1210,190,1214,183,1216,173,1221,165,1226,159,1232,152,1238,147,1246,141,1253,137,1262,134,1270,130,1278,129,1287,128,1296,128,1306,130,1315,131,1323,134,1331,138,1339,144,1346,148,1352,155,1357,162,1362,171,1366,179,1369,186,1371,194,1371,205,1373,212,1370,221,1370,231]],[5,8,[1409,210,1416,209,1425,210,1433,210,1443,209,1450,209,1459,210]],[5,8,[1380,287,1388,291,1394,297,1401,304,1408,309,1414,314,1421,319]],[5,8,[1310,327,1312,335,1314,343,1315,351,1316,359,1318,369,1319,378]],[5,8,[1230,311,1226,320,1223,326,1219,334,1213,343,1210,349,1206,357]],[5,8,[1179,250,1170,253,1163,257,1154,260,1147,262,1138,265,1130,269]],[5,8,[1180,170,1171,167,1164,164,1155,162,1147,157,1139,154,1131,151]],[5,8,[1232,108,1227,100,1223,94,1217,85,1213,77,1210,71,1205,64]],[5,8,[1311,94,1311,85,1313,76,1315,69,1317,59,1318,51,1320,43]],[5,8,[1380,134,1387,129,1395,123,1400,118,1407,112,1414,106,1420,100]],[3,8,[284,225,283,216,282,206,283,197,286,188,292,181,297,175,305,169,313,166,322,162,331,161,341,163,350,166,358,171,365,177,371,183,375,193,378,201,379,210,342,170,342,161,347,154,352,145,357,138,365,131,373,127,382,124,390,120,401,120,410,121,419,122,428,128,436,132,443,137,449,145,453,152,458,162,460,170,461,181,459,190,442,177,451,173,460,170,472,170,480,170,490,173,498,178,505,186,511,194,515,203,516,213,516,224,512,233,509,242,501,249,492,254,483,259,499,249,480,249,459,249,441,250,420,251,399,251,381,251,361,249,339,249,321,250,300,250]],[0,8,[521,640,521,622,519,606,521,588,520,572,521,555,520,537,521,522,520,504,519,488,519,470,520,470,540,471,560,470,580,469,599,469,621,470,641,470,659,470,680,469,700,471,720,469,739,470,760,469,761,469,761,487,761,504,760,522,760,538,760,554,759,571,759,589,759,605,760,623,759,639]],[4,8,[495,486,507,475,518,464,531,454,544,443,556,434,568,422,579,413,592,403,603,392,617,381,628,371,641,359,640,360,653,371,665,381,675,391,689,402,699,412,713,421,726,433,737,444,750,455,760,465,773,475,784,485]],[7,8,[609,640,610,626,610,612,610,600,611,587,609,573,610,560,609,559,624,559,637,560,651,561,666,560,664,560,665,573,665,586,665,599,664,613,665,627,664,641]],[12,8,[689,509,702,510,713,510,725,509,734,509,735,510,734,521,734,533,736,544,735,545,723,546,713,545,702,545,689,545,690,545,689,533,691,522,690,511]],[7,18,[1060,700,1060,682,1060,665,1060,648,1060,630,1060,613,1060,595,1060,578,1060,560]],[10,18,[1129,500,1128,512,1125,523,1121,535,1115,545,1106,554,1096,560,1086,565,1073,568,1060,569,1048,569,1038,566,1025,560,1017,556,1008,547,1001,537,995,526,991,514,990,502,991,490,994,478,999,467,1005,456,1012,449,1024,440,1032,435,1044,432,1057,430,1069,431,1080,434,1093,438,1102,443,1111,451,1118,462,1123,472,1129,483,1131,495,1130,507,1128,520,1122,531,1116,541]],[13,8,[180,421,181,435,181,447,179,462,180,475,180,489,180,504,181,518,179,531,179,545,181,561,180,561,179,546,181,532,180,518,181,505,181,519,180,514,184,506,186,500,192,496,198,491,204,488,212,489,219,490,227,492,232,495,237,501,241,506,244,513,244,519,245,521,243,530,243,541,243,550,245,560]],[13,8,[291,499,290,511,289,521,290,529,289,539,290,551,290,560]],[13,12,[289,470,290,472]],[14,8,[339,419,340,433,340,447,338,462,338,476,337,488,338,502,336,517,336,530]],[14,12,[334,562,336,564]],[15,8,[1399,544,1399,543,1401,540,1403,535,1407,532,1412,526,1417,523,1425,523,1432,523,1440,526,1446,532,1450,539,1450,545,1450,554,1447,561,1442,568,1436,574,1429,581,1421,588,1413,594,1408,601,1405,605,1401,609,1399,613,1401,614,1401,615,1400,612,1399,610,1397,605,1392,599,1387,594,1379,587,1371,582,1365,576,1357,568,1353,561,1351,553,1349,545,1350,537,1354,531,1361,526,1369,523,1376,521,1382,524,1389,527,1394,531,1397,535,1398,540,1400,543,1399,545]]]';
const PAGE = String.raw`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Draw together · run.uno.place</title>
<meta name="description" content="A shared drawing board served by one app in an seL4 cell on a bare-metal server. Make a board, send the link, draw at the same time.">
<style>
@font-face{font-family:Inter;src:url(/fonts/inter.woff2) format('woff2');font-weight:100 900;font-display:swap}
@font-face{font-family:'JetBrains Mono';src:url(/fonts/mono.woff2) format('woff2');font-weight:400;font-display:swap}
:root{
  --ink:#18181b;--ink-2:#55555e;--ink-3:#6b6b74;--line:#e7e7ec;--line-2:#d8d8e0;
  --paper:#fff;--paper-2:#fafafb;--tint:#f0f0fc;--vline:#dcdcf8;
  --violet:#5b5be8;--violet-deep:#4343c9;--violet-ink:#3a3ab8;--ok:#1f9d55;--bad:#c2410c;
  --sans:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;
  --mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,monospace;
  --ease:cubic-bezier(.16,1,.3,1);
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--sans);font-size:16px;line-height:1.55;-webkit-font-smoothing:antialiased}
a{color:inherit}
.wrap{max-width:1120px;margin:0 auto;padding:0 32px}
@media(max-width:700px){.wrap{padding:0 20px}}
.mono{font-family:var(--mono)}
.top{display:flex;align-items:center;justify-content:space-between;height:72px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;text-decoration:none;font-size:17px}
.brand i{display:grid;place-items:center;width:28px;height:28px;border-radius:8px;background:var(--violet);color:#fff;font-style:normal;font-size:14px;font-weight:700}
.top nav{display:flex;gap:22px;font-size:15px;color:var(--ink-2)}
.top nav a{text-decoration:none}.top nav a:hover{color:var(--ink)}
@media(max-width:520px){.top nav a:last-child{display:none}.top nav{gap:16px}}

.hero{text-align:center;padding:20px 0 8px}
h1{font-size:clamp(38px,5.4vw,64px);line-height:1.02;letter-spacing:-.045em;font-weight:800;margin:0 auto;max-width:22ch}
h1 span{color:var(--violet)}
.lede{font-size:clamp(16px,1.9vw,19px);color:var(--ink-2);max-width:56ch;margin:14px auto 0;letter-spacing:-.01em}

.show{margin:28px auto 0;max-width:1040px;border:1px solid var(--line);border-radius:18px;background:#fff;box-shadow:0 1px 2px rgba(24,24,27,.04),0 24px 60px -32px rgba(24,24,27,.18);overflow:hidden;text-align:left}
.show-h{display:flex;align-items:center;gap:10px;padding:12px 16px;border-bottom:1px solid var(--line);font-size:14px;color:var(--ink-2);flex-wrap:wrap}
.show-h b{color:var(--ink);font-weight:600}
.show-h .sp{flex:1}
.dot{width:7px;height:7px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 3px rgba(31,157,85,.14);flex:none}
.dot.off{background:#a1a1ab;box-shadow:none}
.b3{display:inline-flex;align-items:center;justify-content:center;gap:8px;height:38px;padding:0 16px;border-radius:10px;font:inherit;font-size:14.5px;font-weight:600;cursor:pointer;border:1px solid transparent;text-decoration:none;transition:transform .15s,background .15s;white-space:nowrap}
.b3-main{background:var(--violet);color:#fff;border-color:var(--violet-deep);box-shadow:0 1px 2px rgba(24,24,27,.12),0 6px 20px -8px rgba(91,91,232,.55)}
.b3-main:hover{background:var(--violet-deep);transform:translateY(-1px)}
.b3-line{background:#fff;color:var(--ink);border-color:var(--line-2)}
.b3-line:hover{border-color:var(--ink-3)}
.b3:disabled{opacity:.55;cursor:default;transform:none}

.stage{display:grid;grid-template-columns:minmax(0,1fr) 260px}
@media(max-width:900px){.stage{grid-template-columns:1fr}}
.paper{position:relative;background:var(--paper-2);border-right:1px solid var(--line)}
@media(max-width:900px){.paper{border-right:0;border-bottom:1px solid var(--line)}}
.paper canvas{display:block;width:100%;aspect-ratio:16/10;background:#fff;touch-action:none;cursor:crosshair}
.paper.watch canvas{cursor:default}
.tag{position:absolute;left:12px;top:12px;font-size:12px;font-family:var(--mono);color:var(--violet-ink);background:var(--tint);border:1px solid var(--vline);border-radius:999px;padding:3px 10px}
.side{padding:16px;display:flex;flex-direction:column;gap:18px;min-width:0}
.lbl{font-size:12px;font-weight:600;color:var(--ink-3);text-transform:uppercase;letter-spacing:.06em;margin-bottom:8px}
.pal{display:grid;grid-template-columns:repeat(8,1fr);gap:6px}
.sw{aspect-ratio:1;border-radius:7px;border:1px solid rgba(0,0,0,.14);padding:0;cursor:pointer}
.sw[aria-pressed=true]{outline:2px solid var(--ink);outline-offset:2px}
.widths{display:flex;gap:6px}
.wd{flex:1;height:34px;border:1px solid var(--line-2);border-radius:9px;background:#fff;cursor:pointer;display:grid;place-items:center}
.wd i{display:block;border-radius:50%;background:var(--ink)}
.wd[aria-pressed=true]{border-color:var(--violet);box-shadow:0 0 0 3px rgba(91,91,232,.12)}
.people{display:flex;flex-wrap:wrap;gap:6px}
.who{font:inherit;font-family:var(--mono);font-size:12px;border:1px solid var(--line-2);border-radius:999px;padding:3px 9px;background:#fff;cursor:pointer;color:var(--ink-2)}
.who[aria-pressed=false]{text-decoration:line-through;color:#a1a1ab}
.who.me{border-color:var(--vline);background:var(--tint);color:var(--violet-ink)}
.msg{font-size:13.5px;min-height:1.5em;color:var(--ink-2)}
.msg.bad{color:var(--bad)}
.note{font-size:12.5px;color:var(--ink-3);line-height:1.5}

.how{border-top:1px solid var(--line);padding:14px 16px;display:flex;align-items:center;gap:14px;flex-wrap:wrap;font-size:13px;color:var(--ink-2)}
.mini{display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:12.5px}
.mini .n{border:1px solid var(--line-2);border-radius:999px;padding:3px 10px;background:#fff}
.mini .n.k{background:var(--tint);border-color:var(--vline);color:var(--violet-ink)}
.mini .a{color:var(--ink-3);font-family:var(--mono);font-size:11.5px}
.count{font-family:var(--mono);font-size:12.5px;color:var(--ink-3);margin-left:auto}

section{padding:72px 0 0}
h2{font-size:clamp(28px,3.6vw,40px);letter-spacing:-.035em;line-height:1.05;font-weight:800;margin:0}
.facts{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:24px}
@media(max-width:860px){.facts{grid-template-columns:repeat(2,1fr)}}
.fact{border:1px solid var(--line);border-radius:14px;padding:16px}
.fact b{display:block;font-size:22px;letter-spacing:-.03em;font-weight:700}
.fact span{font-size:13.5px;color:var(--ink-2)}
footer{margin:80px 0 0;border-top:1px solid var(--line);padding:28px 0 40px;color:var(--ink-3);font-size:13.5px}
footer p{margin:0 0 6px;max-width:80ch}
[hidden]{display:none!important}
.wd.er{font-size:12px;font-weight:600;color:var(--ink-2);width:auto;padding:0 8px;flex:1.4}
body.embed .top,body.embed h1,body.embed .lede,body.embed section,body.embed footer{display:none}
body.embed .wrap{max-width:none;padding:0}
body.embed .hero{padding:0}
body.embed .show{margin:0;max-width:none;border:0;border-radius:0;box-shadow:none;min-height:100vh}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
</style>
</head>
<body>
<script>if(/[?&]embed=1(&|$)/.test(location.search))document.body.className='embed'</script>
<div class="wrap">
  <header class="top">
    <a class="brand" href="https://uno.place"><i>U</i>Uno</a>
    <nav><a href="/">Run code</a><a href="/draw/" aria-current="page">Draw together</a><a href="https://uno.place">uno.place</a></nav>
  </header>
</div>

<div class="hero">
  <div class="wrap">
    <h1>Draw together. <span>Realtime</span></h1>
    <p class="lede">No Linux, this app runs on serverless like functions</p>

    <div class="show">
      <div class="show-h">
        <span class="dot off" id="dot"></span><b id="title">Draw here</b><span id="sub">your first stroke makes a board</span>
        <span class="sp"></span>
        <button class="b3 b3-line" id="new" type="button" style="visibility:hidden">New board</button>
        <button class="b3 b3-main" id="share" type="button" style="visibility:hidden">Copy link</button>
      </div>
      <div class="stage">
        <div class="paper" id="paper">
          <canvas id="cv" width="1600" height="1000" aria-label="Drawing board"></canvas>
          <span class="tag" id="tag">no board yet · 0 requests</span>
        </div>
        <div class="side">
          <div id="tools">
            <div class="lbl">Colour</div>
            <div class="pal" id="pal"></div>
            <div class="lbl" style="margin-top:14px">Brush</div>
            <div class="widths" id="widths"></div>
          </div>
          <div id="peopleBox" hidden>
            <div class="lbl"><span id="here">1 person here</span></div>
            <div class="people" id="people"></div>
            <div class="note" style="margin-top:6px">Tap someone to hide their strokes on your screen.</div>
          </div>
          <div class="msg" id="msg" role="status" aria-live="polite">Draw with the mouse or a finger. Your first stroke makes a board; then copy its link to draw with a friend.</div>
          <p class="note" id="keep">Boards live in the server's memory: a board is kept 24 hours after its last stroke (two days at most) and is lost if the server restarts.</p>
        </div>
      </div>
      <div class="how">
        <div class="mini" aria-label="The path of each request">
          <span class="n">Your browser</span><span class="a">→</span><span class="n k">TLS entry</span><span class="a">→</span><span class="n k">draw cell</span><span class="a">→</span><span class="n k">Guardian (memory)</span>
        </div>
        <span class="count" id="count">no requests yet</span>
      </div>
    </div>
  </div>
</div>

<div class="wrap">
  <section>
    <h2>How it works.</h2>
    <div class="facts">
      <div class="fact"><b>1 app</b><span>in an seL4 cell serves the page and every stroke</span></div>
      <div class="fact"><b>2 s</b><span>between checks for new strokes while people draw; slower when the board is quiet; none in a hidden tab</span></div>
      <div class="fact"><b>0</b><span>databases, containers or Linux: strokes are kept by the node's own Guardian</span></div>
      <div class="fact"><b>20</b><span>people can draw on one board at once; anyone else with the link watches</span></div>
    </div>
  </section>
</div>

<footer>
  <div class="wrap">
    <p>Your strokes are shown to everyone with the board's link, marked with a short code the server derives from your address; the app never sees the address itself.</p>
    <p>seL4's formal proofs cover specific platforms and configurations; this x86-64 build is not one of them.</p>
    <p>Built by <a href="https://uno.place">Uno</a>. <a href="/">← Run your own code on this server</a></p>
  </div>
</footer>

<script>
(function(){
'use strict';
var W=1600,H=1000,PAL=${JSON.stringify(PALETTE)},WIDTHS=[3,8,18];
var POLL_ACTIVE=2000,POLL_QUIET=5000,POLL_IDLE=15000,QUIET_AFTER=15000,IDLE_AFTER=60000,FLUSH=500,GAP=700,MAX_PTS=128,MAX_STROKES=8;
var base=location.pathname.indexOf('/draw')===0?'/draw':'';
var $=function(id){return document.getElementById(id)};
var cv=$('cv'),ctx=cv.getContext('2d');
var onScreen=true,lastPost=0,later=null,room=null,seq=0,batches=[],hidden={},people={},me=null,SEED='r1',seeded=true,creating=false,noRoomUntil=0,erasing=false,ERASER=16;
var colour=0,width=1,mine=[],cur=null,queue=[],sending=false,lastChange=Date.now(),timer=null,backoff=0,reqs=0,watchOnly=false,frozen=false,hereAt=0,HERE_EVERY=10000;

function msg(t,bad){var m=$('msg');m.textContent=t||'';m.className='msg'+(bad?' bad':'')}
function line(s){
  var p=s.p;if(p.length<2)return;
  // an eraser stroke takes away what is under it, the start picture too
  ctx.globalCompositeOperation=s.c===ERASER?'destination-out':'source-over';
  ctx.strokeStyle=PAL[s.c]||'#000';ctx.lineWidth=s.w;ctx.lineCap='round';ctx.lineJoin='round';
  ctx.beginPath();ctx.moveTo(p[0],p[1]);
  if(p.length===2)ctx.lineTo(p[0]+.01,p[1]);
  for(var i=2;i<p.length;i+=2)ctx.lineTo(p[i],p[i+1]);
  ctx.stroke();
  ctx.globalCompositeOperation='source-over';
}
function redraw(){
  ctx.clearRect(0,0,W,H);
  if(seeded)START.forEach(line);
  batches.forEach(function(b){if(!hidden[b[1]])b[2].forEach(line)});
  mine.forEach(line);
  if(cur)line(cur);
}

/* ---- the start picture: drawn in the browser under every board made here (its seed), no strokes stored ---- */
var REPLAY=${REPLAY},START=REPLAY.map(function(s){return{c:s[0],w:s[1],p:s[2]}});

/* ---- talking to the board ---- */
function api(method,path,body){
  var t0=performance.now();reqs++;
  return fetch(base+path,{method:method,cache:'no-store',headers:body?{'content-type':'application/json'}:{},body:body?JSON.stringify(body):undefined})
    .then(function(r){
      var ms=Math.round(performance.now()-t0),st=r.headers.get('server-timing'),app=st&&/app;dur=([\d.]+)/.exec(st);
      // a round trip shorter than the cell's own time is not a measurement (a cached or replayed answer): not shown
      var c=app?Number(app[1]):null,parts=[];
      if(c!==null)parts.push((c<1?'<1':c)+' ms in the cell');
      if(ms>0&&(c===null||ms>=c))parts.push(ms+' ms round trip');
      $('count').textContent=reqs+' request'+(reqs===1?'':'s')+' from this tab · last: '+parts.join(', ');
      return r.text().then(function(t){var j;try{j=JSON.parse(t)}catch(e){j={}}return{s:r.status,j:j,ra:Number(r.headers.get('retry-after'))||0}});
    });
}
function interval(){
  if(backoff)return backoff;
  var q=Date.now()-lastChange;
  return q>IDLE_AFTER?POLL_IDLE:q>QUIET_AFTER?POLL_QUIET:POLL_ACTIVE;
}
function schedule(ms){clearTimeout(timer);if(!room||document.hidden||!onScreen)return;timer=setTimeout(poll,ms===undefined?interval():ms)}
function poll(){
  if(!room||document.hidden||!onScreen)return;
  var here=Date.now()-hereAt>=HERE_EVERY;if(here)hereAt=Date.now();
  api('GET','/api/state?room='+room+'&since='+seq+(here?'&here=1':'')).then(function(r){
    if(r.s===404){msg('This board is gone: it expired, or the server restarted. Start a new one.',true);dotOff();return}
    if(r.s===429||r.s===503){backoff=Math.min(60000,Math.max(r.ra*1000,(backoff||5000)*2));schedule();return}
    if(r.s!==200){backoff=Math.min(60000,(backoff||5000)*2);schedule();return}
    backoff=0;
    var j=r.j;
    var fresh=!!j.reset;
    if(j.reset){batches=[];mine=[]}
    if(!!j.seed!==seeded){seeded=!!j.seed;fresh=true}
    if(j.batches&&j.batches.length){
      j.batches.forEach(function(b){batches.push(b);people[b[1]]=1});
      lastChange=Date.now();fresh=true;
    }
    seq=j.seq;
    // my strokes stay drawn locally until the board's answer carries them
    var n=mine.length;mine=mine.filter(function(s){return!(s.ack&&s.ack<=seq)});
    if(fresh||n!==mine.length){redraw();renderPeople()}
    if(j.you&&j.you!==me){me=j.you;renderPeople()}
    if(typeof j.here==='number')$('here').textContent=j.here+(j.here===1?' person here':' people here');
    if(!!j.frozen!==frozen){frozen=!!j.frozen;watch(frozen,frozen?'This board is paused by the operator: you can watch it.':'Drawing is open again.')}
    schedule(j.more?50:undefined);
  }).catch(function(){backoff=Math.min(60000,(backoff||5000)*2);$('count').textContent='reconnecting…';schedule()});
}
function watch(on,why){watchOnly=on;$('paper').className=on?'paper watch':'paper';$('tools').hidden=on;msg(why||'',on)}
function dotOff(){$('dot').className='dot off';clearTimeout(timer);room=null}

/* ---- drawing ---- */
function at(ev){
  var r=cv.getBoundingClientRect();
  return[Math.max(0,Math.min(W,Math.round((ev.clientX-r.left)/r.width*W))),Math.max(0,Math.min(H,Math.round((ev.clientY-r.top)/r.height*H)))];
}
function piece(){ // the stroke so far goes to the queue; a long one continues from its last point
  if(!cur||cur.p.length<2)return;
  var s={c:cur.c,w:cur.w,p:cur.p.slice()};queue.push(s);mine.push(s);
  var n=cur.p.length;cur.p=cur.p.slice(n-2);
}
cv.addEventListener('pointerdown',function(ev){
  if(watchOnly)return;
  cv.setPointerCapture(ev.pointerId);
  cur={c:erasing?ERASER:colour,w:erasing?Math.min(20,WIDTHS[width]*2):WIDTHS[width],p:at(ev)};line(cur);ev.preventDefault();
});
cv.addEventListener('pointermove',function(ev){
  if(!cur)return;
  var p=at(ev),n=cur.p.length;
  if(Math.abs(p[0]-cur.p[n-2])+Math.abs(p[1]-cur.p[n-1])<3)return;
  line({c:cur.c,w:cur.w,p:[cur.p[n-2],cur.p[n-1],p[0],p[1]]});
  cur.p.push(p[0],p[1]);
  if(cur.p.length>=MAX_PTS*2)piece();
});
function end(){if(cur){piece();cur=null;flush()}}
cv.addEventListener('pointerup',end);cv.addEventListener('pointercancel',end);
setInterval(function(){if(cur)piece();flush()},FLUSH);
// a batch is sent again as it was, with its id, until the board answers: written once, never twice
var out=null;
function bid(){var a=new Uint8Array(9);crypto.getRandomValues(a);return btoa(String.fromCharCode.apply(null,a)).replace(/\+/g,'-').replace(/\//g,'_')}
function flush(){
  if(sending||(!out&&!queue.length))return;
  // one update each GAP ms at most (about 86 a minute: drawing on and on stays under the board's 120)
  var w=lastPost+GAP-Date.now();
  if(w>0){if(!later)later=setTimeout(function(){later=null;flush()},w);return}
  if(!room){makeRoom();return}
  if(!out)out={room:room,s:queue.splice(0,MAX_STROKES),id:bid()};
  var b=out,s=b.s;sending=true;lastChange=Date.now();lastPost=Date.now();
  if(b.room!==room){out=null;sending=false;return flush()}
  api('POST','/api/strokes?room='+room,{s:s,id:b.id}).then(function(r){
    sending=false;
    if(r.s===429){msg('Slow down a little: '+(r.j.message||'too many updates.'),true);setTimeout(flush,Math.max(1000,r.ra*1000));return}
    if(r.s===503){setTimeout(flush,1000+Math.random()*1000);return}
    if(out===b)out=null;
    if(r.s===200){s.forEach(function(x){x.ack=r.j.seq});if(backoff===0)schedule(300);return}
    mine=mine.filter(function(x){return s.indexOf(x)<0});redraw();
    if(r.s===423)frozen=true;
    if(r.s===403||r.s===423||r.s===409)watch(true,r.j.message);else msg(r.j.message||'Not drawn.',true);
  }).catch(function(){sending=false;setTimeout(flush,3000)});
}

/* ---- the board's chrome ---- */
function renderTools(){
  var pal=$('pal');pal.innerHTML='';
  PAL.forEach(function(c,i){var b=document.createElement('button');b.className='sw';b.type='button';b.style.background=c;b.setAttribute('aria-label','Colour '+(i+1));b.setAttribute('aria-pressed',i===colour);
    b.onclick=function(){colour=i;Array.prototype.forEach.call(pal.children,function(x,k){x.setAttribute('aria-pressed',k===i)})};pal.appendChild(b)});
  var wd=$('widths');wd.innerHTML='';
  WIDTHS.forEach(function(w,i){var b=document.createElement('button');b.className='wd';b.type='button';b.setAttribute('aria-label','Brush '+w);b.setAttribute('aria-pressed',i===width);
    var d=document.createElement('i');d.style.width=d.style.height=Math.max(4,w)+'px';b.appendChild(d);
    b.onclick=function(){width=i;erasing=false;press()};wd.appendChild(b)});
  var e=document.createElement('button');e.className='wd er';e.type='button';e.textContent='Eraser';
  e.onclick=function(){erasing=!erasing;press()};wd.appendChild(e);
  function press(){Array.prototype.forEach.call(wd.children,function(x,k){x.setAttribute('aria-pressed',k<WIDTHS.length?!erasing&&k===width:erasing)})}
  press();
  Array.prototype.forEach.call(pal.children,function(x){x.addEventListener('click',function(){erasing=false;press()})});
}
function renderPeople(){
  var box=$('people');box.innerHTML='';
  Object.keys(people).sort().forEach(function(w){var b=document.createElement('button');b.type='button';b.className='who';b.textContent=w;b.setAttribute('aria-pressed',!hidden[w]);
    if(w===me){b.className='who me';b.title='you'}
    b.onclick=function(){hidden[w]=!hidden[w];b.setAttribute('aria-pressed',!hidden[w]);redraw()};box.appendChild(b)});
}
// the buttons keep their place while hidden: the canvas does not move under a stroke when the first one makes the board
function btns(v){$('share').style.visibility=v;$('new').style.visibility=v}
function chrome(){ // a board is open: its link, its people, its polls
  $('title').textContent='Your board';$('sub').textContent='anyone with the link draws here';$('tag').hidden=true;
  $('peopleBox').hidden=false;btns('visible');$('paper').className='paper';$('dot').className='dot';
}
function open(id){ // a board by its link
  room=id;seq=0;batches=[];mine=[];queue=[];out=null;people={};hidden={};watchOnly=false;frozen=false;backoff=0;hereAt=0;lastChange=Date.now();
  seeded=false;chrome();$('tools').hidden=false;
  msg('Draw with the mouse or a finger. Copy the link to draw with a friend.');
  redraw();renderPeople();poll();
}
function start(){ // no board yet: the start picture, drawing open at once; the first stroke makes the board
  clearTimeout(timer);room=null;seq=0;batches=[];mine=[];queue=[];out=null;people={};hidden={};watchOnly=false;frozen=false;backoff=0;
  seeded=true;$('title').textContent='Draw here';$('sub').textContent='your first stroke makes a board';$('tag').hidden=false;
  $('peopleBox').hidden=true;btns('hidden');$('paper').className='paper';$('dot').className='dot off';$('tools').hidden=false;
  msg('Draw with the mouse or a finger. Your first stroke makes a board; then copy its link to draw with a friend.');
  redraw();
}
function makeRoom(){
  if(creating)return;
  if(Date.now()<noRoomUntil){queue=[];return} // refused a moment ago: the strokes stay on this screen only
  creating=true;
  api('POST','/api/room',{seed:SEED}).then(function(r){
    creating=false;
    if(r.s===201&&r.j.room){
      room=r.j.room;seq=0;people={};hereAt=0;lastChange=Date.now();
      history.replaceState(null,'',location.pathname+location.search+'#'+room); // no hashchange: the strokes so far go on
      chrome();msg('Your board is made. Copy the link to draw with a friend.');renderPeople();flush();poll();return;
    }
    queue=[];noRoomUntil=Date.now()+Math.max(10000,r.ra*1000);
    msg(r.j.message||'No new board right now. Try again in a minute.',true);
  }).catch(function(){creating=false;queue=[];noRoomUntil=Date.now()+10000;msg('The server did not answer. Try again.',true)});
}
$('new').onclick=function(){history.pushState(null,'',location.pathname+location.search);start()};
$('share').onclick=function(){
  // the board's own link, never the embedded view: a friend opens the whole page
  var u=location.origin+location.pathname+'#'+room;
  (navigator.clipboard?navigator.clipboard.writeText(u):Promise.reject()).then(function(){msg('Link copied. Anyone with it can draw here.')},function(){msg('Copy this link: '+u)});
};
function route(){var id=location.hash.slice(1);if(/^[A-Za-z0-9_-]{16}$/.test(id)){if(id!==room)open(id)}else start()}
renderTools();
window.addEventListener('hashchange',route);window.addEventListener('popstate',route);
document.addEventListener('visibilitychange',function(){if(!document.hidden&&room){lastChange=Date.now();schedule(0)}});
// in the main page's iframe the tab stays visible when the panel is hidden or scrolled away: the board polls only
// while it is on the screen, and at once when it comes back
if('IntersectionObserver' in window)new IntersectionObserver(function(es){
  var v=es[es.length-1].isIntersecting;if(v===onScreen)return;onScreen=v;
  if(v&&room){lastChange=Date.now();schedule(0)}else clearTimeout(timer);
},{threshold:0}).observe(cv);
route();
})();
</script>
</body>
</html>
`;
export { PALETTE };
