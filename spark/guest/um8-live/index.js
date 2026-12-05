// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Live check: a Spark app runs a Linux command on an Uno machine of its owner through
// env.UNO (raw fetch to the reserved origin, so it works with any SDK version in prod).
const M = 'https://machines.uno.invalid';
async function uno(method, path, body) {
  const r = await fetch(M + path, { method, headers: { 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  return { status: r.status, body: await r.json().catch(() => null) };
}
export default {
  async fetch(request, env) {
    const u = new URL(request.url);
    const q = (k) => u.searchParams.get(k);
    if (u.pathname === "/run" && env.UM8_OPEN === "1")
      return Response.json(await uno('POST', '/v1/run', { cmd: 'uname -sr; nproc; echo um8-from-spark', size: q('size') ?? 'micro', expires_in_s: 120, wait_s: 8 }));
    if (u.pathname === '/machine') return Response.json(await uno('GET', `/v1/machines/${q('id')}`));
    if (u.pathname === '/result') return Response.json(await uno('GET', `/v1/machines/${q('id')}/runs/${q('run')}`));
    if (u.pathname === '/stop') return Response.json(await uno('DELETE', `/v1/machines/${q('id')}`));
    return Response.json({ routes: ['/run', '/machine?id', '/result?id&run', '/stop?id'] });
  },
};
