// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// TESTS ONLY (scripts/demo/abuse-node.py, audit 4.12 P0-1): a runner app that is what a guest would be
// if it got past the runner's wrapper — it calls the node's reserved origins directly and reports what answered.
// Built into an emulator pack as run-probe-node and run-probe-bare (demo-img.sh PROBE); never into the hardware's.
export default {
  async fetch(request, env) {
    const out = {};
    const tries = [
      ['kv', 'http://kv.uno.invalid/v1/batch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ops: [{ op: 'put', key: 'probe', value: 'eA==' }] }) }],
      ['timers', 'http://timers.uno.invalid/v1/timers', { method: 'GET' }],
      ['timers_set', 'http://timers.uno.invalid/v1/timers', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ in_s: 60, path: '/run' }) }],
    ];
    for (const [name, url, init] of tries) {
      try {
        const r = await fetch(url, init);
        out[name] = r.status + ' ' + (await r.text()).slice(0, 160);
      } catch (e) {
        out[name] = 'error ' + String(e).slice(0, 160);
      }
    }
    out.env = Object.keys(env || {}).join(',');
    for (const [name, f] of [['env_kv', async () => { await env.KV.put('probe', '1'); return await env.KV.get('probe'); }], ['env_timers', async () => JSON.stringify(await env.TIMERS.list())]]) {
      try {
        out[name] = String(await f()).slice(0, 160);
      } catch (e) {
        out[name] = 'error ' + String(e).slice(0, 160);
      }
    }
    return new Response(JSON.stringify({ ok: true, stdout: JSON.stringify(out), stderr: '', result: null, error: null, truncated: false }), { headers: { 'content-type': 'application/json' } });
  },
};
