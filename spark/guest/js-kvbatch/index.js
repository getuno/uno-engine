// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// env.KV.batch / getWithVersion (spark-gw kv_batch.rs): «save, then act» all or nothing.
export default {
  async fetch(request, env) {
    const p = new URL(request.url).pathname;
    if (p === '/save') {
      const [state, log] = await env.KV.batch([
        { op: 'put', key: 'task/state', value: 's1', ifVersion: null },
        { op: 'put', key: 'task/log/1', value: new Uint8Array([0, 255, 7]) },
      ]);
      return Response.json({ state, log });
    }
    if (p === '/stale') {
      const cur = await env.KV.getWithVersion('task/state');
      try {
        await env.KV.batch([
          { op: 'put', key: 'task/log/2', value: 'e2' },
          { op: 'put', key: 'task/state', value: 's2', ifVersion: cur.version + 1000 },
        ]);
        return new Response('stale write passed', { status: 500 });
      } catch (e) {
        const log2 = await env.KV.getWithVersion('task/log/2');
        const ok = await env.KV.batch([
          { op: 'check', key: 'task/state', ifVersion: cur.version },
          { op: 'delete', key: 'task/log/1' },
        ]);
        return Response.json({ code: e.code, log2, cur, ok, gone: await env.KV.get('task/log/1') });
      }
    }
    if (p === '/read') {
      const r = await env.KV.getWithVersion('task/log/1', 'arrayBuffer');
      return Response.json({ state: await env.KV.getWithVersion('task/state'), log: r && [...new Uint8Array(r.value)] });
    }
    return new Response('?', { status: 404 });
  },
};
