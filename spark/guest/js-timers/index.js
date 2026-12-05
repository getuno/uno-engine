// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Timers guest (src/timers.rs, env.TIMERS): `/set` asks the gateway for a call of `/tick` now and
// for a schedule; the gateway's call of `/tick` writes what it got to KV; `/seen` reads it back.
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/set') {
      const tick = await env.TIMERS.after(0, { path: '/tick', body: { job: 7 }, id: 'tick' });
      const poll = await env.TIMERS.cron('0 9 * * 1-5', { path: '/poll', id: 'poll' });
      return Response.json({ tick, poll, list: await env.TIMERS.list() });
    }
    if (url.pathname === '/tick') {
      const got = { id: request.headers.get('x-uno-spark-timer'), attempt: request.headers.get('x-uno-spark-attempt'), body: await request.text() };
      await env.KV.put('tick', JSON.stringify(got));
      return new Response('ticked');
    }
    if (url.pathname === '/seen') return new Response((await env.KV.get('tick')) ?? 'none');
    if (url.pathname === '/cancel') {
      await env.TIMERS.cancel('poll');
      try {
        await env.TIMERS.cancel('poll');
        return new Response('cancelled twice?', { status: 500 });
      } catch (e) {
        return Response.json({ again: e.code ?? String(e) });
      }
    }
    return new Response('?', { status: 404 });
  },
};
