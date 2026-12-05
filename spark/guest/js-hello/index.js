// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Selftest guest for `spark-gw components` (Workers style). `?op=` picks a scenario; without it
// the handler exercises the Web APIs and every Uno binding and answers with a JSON report. The
// header `x-mock` carries the base URL of the selftest's mock server.
import { SparkError } from 'spark';

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

async function report(request, env, ctx, url) {
  const mock = request.headers.get('x-mock');
  const out = { lang: 'js', method: request.method, path: url.pathname, q: url.searchParams.get('q'), header: request.headers.get('x-test') };
  out.body = await request.text();
  out.greeting = env.GREETING;
  out.missing = env.NOPE === undefined;
  out.hits = await env.KV.incr('hits');
  await env.KV.put('greeting', 'héllo');
  out.kv_text = await env.KV.get('greeting');
  out.kv_none = await env.KV.get('nope', 'json');
  await env.KV.put('bin', new Uint8Array([1, 2, 255]));
  out.kv_bin = Array.from(new Uint8Array(await env.KV.get('bin', 'arrayBuffer'))).join(',');
  out.kv_list = (await env.KV.list({ prefix: 'gr' })).keys.map((k) => k.name).join(',');
  await env.STORAGE.put('x/y.txt', 'hello storage');
  out.storage = await (await env.STORAGE.get('x/y.txt')).text();
  out.ai = (await env.AI.run('default', { prompt: 'héllo' })).response;
  try {
    await env.db('shop').query('select 1');
    out.db = 'allowed';
  } catch (e) {
    out.db = e.code;
  }
  try {
    await env.kv('other').get('x');
    out.kv_other = 'allowed';
  } catch (e) {
    out.kv_other = e instanceof SparkError ? e.code : String(e);
  }
  out.utf8_len = new TextEncoder().encode('é€').length;
  out.sha256 = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('abc'))));
  out.random = hex(crypto.getRandomValues(new Uint8Array(16)));
  out.uuid_ok = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(crypto.randomUUID());
  out.now_ms = Date.now();
  const r = await fetch(`${mock}/echo`, { method: 'POST', body: 'ping', headers: { 'x-a': 'b' } });
  out.fetch_status = r.status;
  out.fetch_body = await r.text();
  const tok = env.TG_TOKEN;
  out.secret_placeholder = typeof tok === 'string' && tok.startsWith('__UNO_SECRET_TG_TOKEN_') && !tok.includes('123:ABC');
  out.secret_fetch = await (await fetch(`${mock}/bot${tok}/sendMessage`)).text();
  try {
    await fetch(`http://example.com/bot${tok}/x`);
    out.secret_other_host = 'sent';
  } catch (e) {
    out.secret_other_host = 'refused';
  }
  try {
    await fetch('http://169.254.169.254/latest/meta-data/');
    out.metadata = 'reached';
  } catch (e) {
    out.metadata = 'refused';
  }
  out.secret_equals = await env.secret('HOOK_SECRET').equals('s3cr3t');
  out.secret_equals_wrong = await env.secret('HOOK_SECRET').equals('guess');
  out.secret_hmac = await env.secret('HOOK_SECRET').hmac('sha256', 'body');
  const rs = new ReadableStream({
    start(c) {
      c.enqueue(new TextEncoder().encode('st'));
      c.enqueue(new TextEncoder().encode('ream'));
      c.close();
    },
  });
  out.stream = await new Response(rs).text();
  out.url_ok = new URL('/a/../b?x=1#f', 'https://h.example').href === 'https://h.example/b?x=1#f';
  out.headers_ok = new Headers({ 'X-A': '1' }).get('x-a') === '1';
  ctx.waitUntil(new Promise((r) => setTimeout(r, 5)));
  out.wait_until = true;
  return Response.json(out, { headers: { 'x-spark': 'js' } });
}

// A bot-like request: parse a Telegram-style update batch, aggregate, answer JSON. The same work
// in guest/py-hello and guest/javy-hello.
function work(text) {
  const updates = JSON.parse(text);
  const byUser = {};
  let words = 0;
  for (const u of updates) {
    const m = u.message;
    const key = m.from.username.toLowerCase();
    byUser[key] = (byUser[key] ?? 0) + 1;
    words += m.text.split(/\s+/).filter(Boolean).length;
  }
  const top = Object.entries(byUser).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 3);
  return Response.json({ updates: updates.length, words, top });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    switch (url.searchParams.get('op')) {
      case 'ping':
        return new Response('pong');
      case 'burn': {
        let x = 0;
        const n = Number(url.searchParams.get('n') ?? 1e10);
        for (let i = 0; i < n; i++) x = (x * 31 + i) | 0;
        return new Response(String(x));
      }
      case 'alloc': {
        const keep = [];
        for (let i = 0; i < Number(url.searchParams.get('mb')); i++) keep.push(new Uint8Array(1 << 20).fill(i));
        return new Response(String(keep.length));
      }
      case 'sleep': {
        const t0 = Date.now();
        await new Promise((r) => setTimeout(r, Number(url.searchParams.get('ms'))));
        return Response.json({ slept_ms: Date.now() - t0 });
      }
      case 'slow_fetch': {
        const r = await fetch(`${request.headers.get('x-mock')}/slow`);
        return new Response(await r.text());
      }
      case 'log':
        console.log('hello from js');
        console.error('stderr line from js');
        console.warn('warn line from js');
        return new Response('logged');
      case 'throw':
        throw new Error('boom from js');
      case 'recurse': {
        const depth = (n) => (n === 0 ? 0 : 1 + depth(n - 1));
        try {
          return new Response(String(depth(Number(url.searchParams.get('n')))));
        } catch (e) {
          return new Response(`caught: ${e}`, { status: 500 });
        }
      }
      case 'round': {
        // Rounding of doubles by the engine's own code (Math.*, %, |0, toFixed) and through its C
        // library (dates): the gateway's suites know the answers (crates/spark-gw, ROUND_JS).
        const s = (v) => (Object.is(v, -0) ? '-0' : String(v));
        const f = (v) =>
          [Math.floor(v), Math.ceil(v), Math.trunc(v), Math.round(v), Math.sqrt(Math.abs(v)), v % 1, v | 0, Number(v.toFixed(0)), parseInt(String(v), 10), Math.fround(v), new Date(v * 86400000).getUTCDate()]
            .map(s)
            .join(' ');
        return Response.json([2.5, -2.5, 0.5, -0.5, 1.5, -1.5, 0.49999999999999994, 7.9, -7.9, 123456.789, 4294967295.5, 1e21].map(f));
      }
      case 'work':
        return work(await request.text());
      default:
        return report(request, env, ctx, url);
    }
  },
};
