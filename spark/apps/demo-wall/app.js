// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Spark on seL4 — the pixel wall `wall` (docs/DEMO_APPS.md §3, routing docs/DEMO_NODE.md §1.1).
//
// A shared 128×128 canvas, 16 colours. Everyone sees everyone's pixels; the page polls for changes.
// The canvas is in the node's Keeper (KV in the node's memory): it lives until the node restarts, and
// the page says so.
//
// Who placed a pixel: the node's entry sends `x-demo-client` = HMAC(visitor IP) with the node's secret,
// only to this app, and limits /wall/* writes per IP itself. The wall never sees the IP; it keys the
// visitor's own pixels ("my dots") and its minute counter by the first 32 hex digits of the HMAC (128 bits:
// no two visitors share them) and shows the first 8 with each pixel in the journal.
//
// Writes come only from the page itself: POST needs `content-type: application/json` (a cross-site form
// or no-cors fetch cannot send that without a CORS preflight, which the wall never answers), and a browser's
// `Sec-Fetch-Site` / `Origin`, when sent, must say this site. The page may not be framed by another site.
//
//   GET  /wall/                    the page
//   GET  /wall/api/state[?since=S] {seq, w, h, palette, full: base64 of w*h colour indices} or, if
//                                  the visitor's copy is at S and few pixels changed since,
//                                  {seq, changes: [[x, y, c], …]}; {seq} if nothing changed
//   POST /wall/api/px              JSON {x, y, c} → {seq} | 4xx {error, message}
//   GET  /wall/api/mine            {me, dots: [[x, y], …]} — the visitor's last pixels
//   GET  /wall/api/journal         the last pixels placed: [{seq, x, y, c, who, at}]
//   POST /wall/api/admin/clear     clears the canvas — only with `x-demo-admin: clear`, which only the node's
//                                  entry sets (POST /admin/wall/clear with the admin token; it strips a
//                                  visitor's x-demo-*); anything else gets 404
// The `/wall` prefix is optional (the app also works on its own address).
//
// KV layout: `seq` — counter of placed pixels; `t:<i>` — 16 tiles of 32×32, one byte per pixel; `j:<n>`
// — ring of the last 512 placements; `m:<who>` — the visitor's last 100 pixels, kept 6 h after their last
// pixel ([x, y, seq]); `r:<who>` — writes per visitor in the current minute, 2 min (a second fence behind the
// entry's); `cleared` — the seq of the last clearing (pixels and "my dots" up to it are gone; its ring entry
// `{seq, clear: true}` sends pollers to the whole canvas).

const W = 128, H = 128, T = 32; // canvas and tile size
const TILES_X = W / T, NTILES = (W / T) * (H / T);
const RING = 512; // journal entries kept
const DIFF_MAX = 16; // a poll this far behind gets the changes (1 + 16 KV reads); further — the whole canvas (18)
const MINE_MAX = 100;
const PER_MINUTE = 30; // pixels a minute per visitor: the entry's wall_per_minute (edge/core/src/demo.rs)
const MINE_TTL = 6 * 3600; // s: a visitor's "my dots" outlive their last pixel by this much
const PALETTE = [
  '#f8f8f2', '#c9cdd4', '#7a8291', '#1d2230', '#ff6b6b', '#c92a2a', '#ffa94d', '#8d5524',
  '#ffe066', '#8ce99a', '#2f9e44', '#66d9e8', '#339af0', '#1c3faa', '#b197fc', '#862e9c',
];
const BLANK = 0;

const SAFE = { 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer' };
const CSP = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; " +
  "frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...SAFE, ...headers },
  });
const fail = (status, error, message) => json({ error, message }, status);

function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

/** The visitor's id: the entry's HMAC of the IP (hex), its first 32 digits. null without it (not via the entry). */
function who(request) {
  const h = (request.headers.get('x-demo-client') || '').toLowerCase();
  return /^[0-9a-f]{32,128}$/.test(h) ? h.slice(0, 32) : null;
}
const label = (me) => me.slice(0, 8); // what the journal shows

/** null if a write may come from here; else the refusal. Browsers send Sec-Fetch-Site (all current ones)
 *  and Origin on POST; the entry routes D/wall/… here as host wall.D, the app's own address is wall.D too. */
function crossSite(request) {
  const ct = (request.headers.get('content-type') || '').toLowerCase();
  if (!/^application\/json\s*(;|$)/.test(ct)) return fail(415, 'json_only', 'Send JSON {"x", "y", "c"} with content-type: application/json.');
  const site = request.headers.get('sec-fetch-site');
  if (site !== null && site !== 'same-origin' && site !== 'none') return fail(403, 'cross_site', 'Pixels can be placed only from the wall page.');
  const origin = request.headers.get('origin');
  if (origin !== null) {
    let oh = null;
    try {
      const o = new URL(origin);
      if (o.protocol === 'https:') oh = o.host.toLowerCase(); // only the https page (as the entry, cells.rs same_site)
    } catch {
      // "null" (a sandboxed frame, a file) or garbage
    }
    const host = new URL(request.url).host.toLowerCase();
    if (oh === null || (oh !== host && `wall.${oh}` !== host)) return fail(403, 'cross_site', 'Pixels can be placed only from the wall page.');
  }
  return null;
}

async function tile(kv, i) {
  const v = await kv.get(`t:${i}`, 'arrayBuffer');
  return v ? new Uint8Array(v) : new Uint8Array(T * T).fill(BLANK);
}

async function seqOf(kv) {
  return Number((await kv.get('seq')) || 0);
}

async function state(kv, since) {
  const seq = await seqOf(kv);
  if (since === seq) return { seq };
  if (since !== null && since < seq && seq - since <= DIFF_MAX) {
    const entries = await Promise.all(
      Array.from({ length: seq - since }, (_, k) => kv.get(`j:${(since + 1 + k) % RING}`, 'json')),
    );
    // A ring slot already reused by a newer pixel, or missing: fall back to the whole canvas.
    if (entries.every((e, k) => e && e.seq === since + 1 + k && !e.clear)) {
      return { seq, changes: entries.map((e) => [e.x, e.y, e.c]) };
    }
  }
  const full = new Uint8Array(W * H);
  const tiles = await Promise.all(Array.from({ length: NTILES }, (_, i) => tile(kv, i)));
  tiles.forEach((t, i) => {
    const ox = (i % TILES_X) * T, oy = Math.floor(i / TILES_X) * T;
    for (let y = 0; y < T; y++) full.set(t.subarray(y * T, y * T + T), (oy + y) * W + ox);
  });
  return { seq: await seqOf(kv), w: W, h: H, palette: PALETTE, full: b64(full) };
}

/** Sets one pixel in its tile. KV has no read-with-version here, so: write, read back, and write again
 *  if a concurrent placement in the same tile overwrote ours (last writer wins per pixel, none is lost
 *  from the tile for long). */
async function setPixel(kv, x, y, c) {
  const i = Math.floor(y / T) * TILES_X + Math.floor(x / T);
  const off = (y % T) * T + (x % T);
  for (let attempt = 0; attempt < 4; attempt++) {
    const t = await tile(kv, i);
    t[off] = c;
    await kv.put(`t:${i}`, t);
    const back = await tile(kv, i);
    if (back[off] === c) return;
  }
}

async function place(request, kv) {
  const me = who(request);
  if (!me) return fail(403, 'no_client', 'Pixels can be placed only through the demo page.');
  const refused = crossSite(request);
  if (refused) return refused;
  let body;
  try {
    body = await request.json();
  } catch {
    return fail(400, 'bad_request', 'Send JSON {"x": 0-127, "y": 0-127, "c": 0-15}.');
  }
  const { x, y, c } = body || {};
  const ok = (v, max) => Number.isInteger(v) && v >= 0 && v < max;
  if (!ok(x, W) || !ok(y, H) || !ok(c, PALETTE.length)) {
    return fail(400, 'bad_request', 'Send JSON {"x": 0-127, "y": 0-127, "c": 0-15}.');
  }
  const minute = Math.floor(Date.now() / 60000);
  const r = (await kv.get(`r:${me}`, 'json')) || {};
  const n = r.minute === minute ? r.n + 1 : 1;
  if (n > PER_MINUTE) {
    return fail(429, 'rate_minute', `Up to ${PER_MINUTE} pixels a minute. Try again in ${60 - Math.floor((Date.now() / 1000) % 60)} s.`);
  }
  await kv.put(`r:${me}`, JSON.stringify({ minute, n }), { expirationTtl: 120 });
  await setPixel(kv, x, y, c);
  const seq = await kv.incr('seq');
  await kv.put(`j:${seq % RING}`, JSON.stringify({ seq, x, y, c, who: label(me), at: Math.floor(Date.now() / 1000) }));
  const mine = (await kv.get(`m:${me}`, 'json')) || [];
  mine.push([x, y, seq]);
  await kv.put(`m:${me}`, JSON.stringify(mine.slice(-MINE_MAX)), { expirationTtl: MINE_TTL });
  return json({ seq });
}

async function cleared(kv) {
  return Number((await kv.get('cleared')) || 0);
}

async function journal(kv) {
  const [seq, gone] = [await seqOf(kv), await cleared(kv)];
  const n = Math.min(seq - gone, 20);
  const got = await Promise.all(Array.from({ length: n }, (_, k) => kv.get(`j:${(seq - k) % RING}`, 'json')));
  return got.filter((e) => e && !e.clear && e.seq > gone && e.seq > seq - RING);
}

async function mine(kv, me) {
  const gone = await cleared(kv);
  const dots = (await kv.get(`m:${me}`, 'json')) || [];
  return dots.filter((d) => !(d[2] <= gone)).map((d) => [d[0], d[1]]);
}

/** Blank tiles, then a ring entry that sends every poller to the whole canvas. */
async function clear(kv) {
  const blank = new Uint8Array(T * T).fill(BLANK);
  for (let i = 0; i < NTILES; i++) await kv.put(`t:${i}`, blank);
  const seq = await kv.incr('seq');
  await kv.put(`j:${seq % RING}`, JSON.stringify({ seq, clear: true, at: Math.floor(Date.now() / 1000) }));
  await kv.put('cleared', String(seq));
  return { cleared: true, seq };
}

export default {
  async fetch(request, env) {
    const kv = env.KV;
    const url = new URL(request.url);
    const path = url.pathname.replace(/^\/wall(?=\/|$)/, '') || '/';
    try {
      if (request.method === 'GET' && (path === '/' || path === '/index.html')) {
        return new Response(PAGE, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache', 'content-security-policy': CSP, ...SAFE } });
      }
      if (request.method === 'GET' && path === '/api/state') {
        const s = url.searchParams.get('since');
        return json(await state(kv, s !== null && /^\d+$/.test(s) ? Number(s) : null));
      }
      if (request.method === 'POST' && path === '/api/px') return await place(request, kv);
      if (request.method === 'GET' && path === '/api/mine') {
        const me = who(request);
        return json({ me: me && label(me), dots: me ? await mine(kv, me) : [] });
      }
      if (request.method === 'POST' && path === '/api/admin/clear' && request.headers.get('x-demo-admin') === 'clear') {
        return json(await clear(kv));
      }
      if (request.method === 'GET' && path === '/api/journal') return json(await journal(kv));
      return fail(404, 'not_found', 'Nothing here.');
    } catch (e) {
      return fail(503, 'keeper', `The canvas is unavailable right now (${e && e.code ? e.code : 'error'}).`);
    }
  },
};

const PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pixel wall · Spark on seL4</title>
<style>
  :root { --bg: #f4f2ee; --ink: #1d2230; --muted: #5d6472; --line: #d9d5cc; --accent: #1c3faa; }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--ink);
         font: 15px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; }
  main { max-width: 980px; margin: 0 auto; padding: 28px 20px 40px; }
  h1 { font-size: 26px; line-height: 1.2; margin: 0 0 6px; letter-spacing: -0.01em; }
  .lede { color: var(--muted); margin: 0 0 22px; max-width: 60ch; }
  .layout { display: grid; grid-template-columns: minmax(0, 640px) 1fr; gap: 24px; align-items: start; }
  @media (max-width: 860px) { .layout { grid-template-columns: 1fr; } }
  .board { position: relative; background: #fff; border: 1px solid var(--line); border-radius: 10px; padding: 10px; }
  .stack { position: relative; width: 100%; aspect-ratio: 1; }
  canvas { position: absolute; inset: 0; width: 100%; height: 100%; image-rendering: pixelated; cursor: crosshair;
           touch-action: manipulation; }
  #mine { pointer-events: none; }
  .bar { display: flex; justify-content: space-between; gap: 12px; color: var(--muted); font-size: 13px;
         margin-top: 8px; font-variant-numeric: tabular-nums; }
  .palette { display: grid; grid-template-columns: repeat(8, 1fr); gap: 6px; margin-bottom: 18px; }
  .swatch { aspect-ratio: 1; border-radius: 6px; border: 1px solid rgba(0,0,0,.15); cursor: pointer; padding: 0; }
  .swatch[aria-pressed="true"] { outline: 3px solid var(--ink); outline-offset: 2px; }
  .panel h2 { font-size: 13px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); margin: 0 0 8px; }
  .panel section { margin-bottom: 22px; }
  label.toggle { display: flex; gap: 8px; align-items: center; cursor: pointer; }
  ol { list-style: none; margin: 0; padding: 0; font-size: 13px; font-variant-numeric: tabular-nums; }
  ol li { display: flex; gap: 8px; align-items: center; padding: 3px 0; border-bottom: 1px solid var(--line); }
  .dot { width: 12px; height: 12px; border-radius: 3px; border: 1px solid rgba(0,0,0,.15); flex: none; }
  .who { color: var(--muted); margin-left: auto; font-family: ui-monospace, monospace; }
  .note { font-size: 13px; color: var(--muted); border-left: 3px solid var(--line); padding-left: 10px; }
  #msg { min-height: 1.5em; font-size: 13px; color: #c92a2a; }
</style>
</head>
<body>
<main>
  <h1>Pixel wall</h1>
  <p class="lede">One shared canvas. Pick a colour and click a pixel; everyone sees it within a couple of seconds.
  This page and the canvas are served by a Spark app in an seL4 cell.</p>
  <div class="layout">
    <div class="board">
      <div class="stack"><canvas id="wall" width="128" height="128" aria-label="Shared pixel canvas, 128 by 128"></canvas>
      <canvas id="mine" width="1536" height="1536"></canvas></div>
      <div class="bar"><span id="pos">&nbsp;</span><span id="count">loading…</span></div>
    </div>
    <div class="panel">
      <section>
        <h2>Colour</h2>
        <div class="palette" id="palette"></div>
        <div id="msg" role="status"></div>
      </section>
      <section>
        <h2>Your pixels</h2>
        <label class="toggle"><input type="checkbox" id="showMine"><span>Outline my pixels (<span id="mineN">0</span>)</span></label>
      </section>
      <section>
        <h2>Latest</h2>
        <ol id="journal"></ol>
      </section>
      <p class="note">The canvas lives in the node's memory. It lives until the node restarts; then it starts blank.
      Visitors are shown as a short code derived from their address by the node; the app never sees the address.</p>
    </div>
  </div>
</main>
<script>
(function () {
  var base = location.pathname.indexOf('/wall') === 0 ? '/wall' : '';
  var W = 128, H = 128, palette = [], cells = new Uint8Array(W * H), seq = null, colour = 3, mine = [];
  var wall = document.getElementById('wall'), ctx = wall.getContext('2d');
  var over = document.getElementById('mine'), octx = over.getContext('2d');
  var img = ctx.createImageData(W, H), rgb = [];

  function hex(c) { return [1, 3, 5].map(function (i) { return parseInt(c.substr(i, 2), 16); }); }
  function paint(i, c) {
    var p = rgb[c] || [255, 255, 255];
    img.data[i * 4] = p[0]; img.data[i * 4 + 1] = p[1]; img.data[i * 4 + 2] = p[2]; img.data[i * 4 + 3] = 255;
  }
  function draw() { ctx.putImageData(img, 0, 0); }
  function say(t) { document.getElementById('msg').textContent = t || ''; }

  function buildPalette() {
    var box = document.getElementById('palette');
    box.innerHTML = '';
    palette.forEach(function (c, i) {
      var b = document.createElement('button');
      b.className = 'swatch'; b.style.background = c; b.setAttribute('aria-label', 'Colour ' + c);
      b.setAttribute('aria-pressed', i === colour ? 'true' : 'false');
      b.onclick = function () {
        colour = i;
        Array.prototype.forEach.call(box.children, function (s, k) { s.setAttribute('aria-pressed', k === i ? 'true' : 'false'); });
      };
      box.appendChild(b);
    });
  }

  function apply(s) {
    if (s.full) {
      palette = s.palette; rgb = palette.map(hex); W = s.w; H = s.h;
      if (!document.getElementById('palette').children.length) buildPalette();
      var raw = atob(s.full);
      for (var i = 0; i < raw.length; i++) { cells[i] = raw.charCodeAt(i); paint(i, cells[i]); }
      draw();
    } else if (s.changes) {
      s.changes.forEach(function (ch) { var i = ch[1] * W + ch[0]; cells[i] = ch[2]; paint(i, ch[2]); });
      draw();
    }
    if (s.seq !== seq) { seq = s.seq; document.getElementById('count').textContent = seq + ' pixels placed'; loadJournal(); }
  }

  function poll() {
    fetch(base + '/api/state' + (seq === null || !palette.length ? '' : '?since=' + seq), { cache: 'no-store' })
      .then(function (r) { return r.json(); }).then(apply)
      .catch(function () { document.getElementById('count').textContent = 'reconnecting…'; })
      .then(function () { setTimeout(poll, document.hidden ? 10000 : 2000); });
  }

  function loadJournal() {
    fetch(base + '/api/journal', { cache: 'no-store' }).then(function (r) { return r.json(); }).then(function (list) {
      var ol = document.getElementById('journal'); ol.innerHTML = '';
      list.slice(0, 8).forEach(function (e) {
        var li = document.createElement('li'), d = document.createElement('span'), t = document.createElement('span'),
            w = document.createElement('span');
        d.className = 'dot'; d.style.background = palette[e.c] || '#fff';
        t.textContent = '(' + e.x + ', ' + e.y + ')';
        w.className = 'who'; w.textContent = e.who;
        li.appendChild(d); li.appendChild(t); li.appendChild(w); ol.appendChild(li);
      });
    }).catch(function () {});
  }

  function drawMine() {
    octx.clearRect(0, 0, over.width, over.height);
    document.getElementById('mineN').textContent = mine.length;
    if (!document.getElementById('showMine').checked) return;
    var s = over.width / W;
    octx.lineWidth = 2;   // a ring around the pixel, dark outside, light inside: visible on any colour
    mine.forEach(function (p) {
      octx.strokeStyle = '#1d2230'; octx.strokeRect(p[0] * s - 1, p[1] * s - 1, s + 2, s + 2);
      octx.strokeStyle = '#ffffff'; octx.strokeRect(p[0] * s + 1, p[1] * s + 1, s - 2, s - 2);
    });
  }
  function loadMine() {
    fetch(base + '/api/mine', { cache: 'no-store' }).then(function (r) { return r.json(); })
      .then(function (m) { mine = m.dots || []; drawMine(); }).catch(function () {});
  }
  document.getElementById('showMine').onchange = drawMine;

  function cellAt(ev) {
    var r = wall.getBoundingClientRect();
    var x = Math.floor((ev.clientX - r.left) / r.width * W), y = Math.floor((ev.clientY - r.top) / r.height * H);
    return x >= 0 && y >= 0 && x < W && y < H ? [x, y] : null;
  }
  wall.addEventListener('mousemove', function (ev) {
    var p = cellAt(ev); document.getElementById('pos').textContent = p ? 'x ' + p[0] + ', y ' + p[1] : ' ';
  });
  wall.addEventListener('click', function (ev) {
    var p = cellAt(ev); if (!p) return;
    var i = p[1] * W + p[0], before = cells[i];
    cells[i] = colour; paint(i, colour); draw(); say('');
    var body = JSON.stringify({ x: p[0], y: p[1], c: colour });
    function send(tries) {
      return fetch(base + '/api/px', { method: 'POST', headers: { 'content-type': 'application/json' }, body: body })
        .then(function (r) {
          if (r.status === 503 && tries > 0) {   // the cell is busy: try again shortly
            return new Promise(function (ok) { setTimeout(ok, 250 + Math.random() * 500); })
              .then(function () { return send(tries - 1); });
          }
          return r.json().then(function (b) { return { ok: r.ok, b: b }; });
        });
    }
    send(4)
      .then(function (res) {
        if (!res.ok) { cells[i] = before; paint(i, before); draw(); say(res.b.message || 'Not placed.'); return; }
        mine.push(p); if (mine.length > 100) mine.shift(); drawMine();
      })
      .catch(function () { cells[i] = before; paint(i, before); draw(); say('Not placed: the node did not answer.'); });
  });

  poll(); loadMine();
})();
</script>
</body>
</html>
`;
