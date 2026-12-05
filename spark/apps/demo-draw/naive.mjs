// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// TESTS ONLY — never in a pack. The naive board the abuse review (REVIEW-DRAW-ABUSE.md) took apart, for
// apps/demo-draw/test.mjs to be red on: one KV key a board, rewritten whole on every batch; a board made by any
// request that names it; a 6-character id from Math.random; the whole board on every poll; strokes stored as sent.
//   node apps/demo-draw/test.mjs apps/demo-draw/naive.mjs      (expected: the P0 tests FAIL)
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });
const id = () => Math.random().toString(36).slice(2, 8);

export default {
  async fetch(request, env) {
    const kv = env.KV;
    const url = new URL(request.url);
    const path = url.pathname.replace(/^\/draw(?=\/|$)/, '') || '/';
    const room = url.searchParams.get('room');
    if (request.method === 'GET' && path === '/') return new Response('<!doctype html><title>Draw</title>', { headers: { 'content-type': 'text/html' } });
    if (path === '/api/room') {
      const r = id();
      await kv.put(`room:${r}`, JSON.stringify({ seq: 0, batches: [] }));
      return json({ room: r }, 201);
    }
    if (!room) return json({ error: 'no_board' }, 404);
    let b = await kv.get(`room:${room}`, 'json');
    if (!b) {
      b = { seq: 0, batches: [] }; // made on first sight
      await kv.put(`room:${room}`, JSON.stringify(b));
    }
    if (request.method === 'GET' && path === '/api/state') {
      const since = Number(url.searchParams.get('since') || 0);
      return json({ seq: b.seq, head: b.seq, batches: b.batches.filter((x) => x[0] > since) });
    }
    if (request.method === 'POST' && path === '/api/strokes') {
      if (b.frozen) return json({ error: 'frozen' }, 423);
      const body = await request.json().catch(() => null);
      if (!body || !Array.isArray(body.s)) return json({ error: 'bad_strokes' }, 400);
      b.seq++;
      b.batches.push([b.seq, '', body.s]);
      await kv.put(`room:${room}`, JSON.stringify(b));
      return json({ seq: b.seq });
    }
    const adm = path.match(/^\/api\/admin\/([a-z]+)$/);
    if (request.method === 'POST' && adm && request.headers.get('x-demo-admin') === adm[1]) {
      if (adm[1] === 'freeze' || adm[1] === 'unfreeze') b.frozen = adm[1] === 'freeze';
      if (adm[1] === 'clear') b.batches = [];
      await kv.put(`room:${room}`, JSON.stringify(b));
      return json({ room });
    }
    return json({ error: 'not_found' }, 404);
  },
};
