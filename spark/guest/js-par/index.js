// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Parallel-fetch guest (docs/PARALLEL_FETCH_PLAN.md §3 item 3): `?n=` requests to the mock server
// named by the `x-mock` header, each answered after a delay, awaited together. The answer tells how
// long the whole took by the guest's clock and what came back; an error names the request that failed.
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const base = request.headers.get('x-mock');
    const n = Number(url.searchParams.get('n') || 2);
    const mode = url.searchParams.get('mode') || 'all';
    const t0 = Date.now();
    try {
      let bodies;
      if (mode === 'serial') {
        bodies = [];
        for (let i = 0; i < n; i++) bodies.push(await (await fetch(`${base}/slow/${i}`)).text());
      } else {
        bodies = await Promise.all(Array.from({ length: n }, (_, i) => fetch(`${base}/slow/${i}`).then((r) => r.text())));
      }
      return Response.json({ ms: Date.now() - t0, n, bodies });
    } catch (e) {
      return Response.json({ ms: Date.now() - t0, n, error: String(e && e.message || e) }, { status: 500 });
    }
  },
};
