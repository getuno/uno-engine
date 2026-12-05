// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Uno Spark SDK for JavaScript (docs/COMPONENTS.md).
//
// Cloudflare Workers style on top of the `uno:spark` WIT imports:
//
//   export default {
//     async fetch(request, env, ctx) {
//       const n = await env.KV.incr('hits');
//       const { rows } = await env.space('tracker:acme').query({ table: 'tasks' });
//       const r = await fetch(`https://api.telegram.org/bot${env.TG_TOKEN}/getMe`);
//       return Response.json({ n, ok: r.ok });
//     },
//   };
//
// Request/Response/Headers/URL/TextEncoder/crypto.subtle/streams and the global `fetch` are the
// engine's own (StarlingMonkey); `fetch` goes out through wasi:http and the gateway (SSRF guard,
// secret placeholders, plan limits). Platform calls are synchronous under the hood (waiting is
// I/O, not CPU) and exposed as promises, as in Workers. `tools/js/build.mjs` wraps the entry
// module with `serve()` and bundles it with this file.

import * as kv from 'uno:spark/kv@0.1.0';
import * as storage from 'uno:spark/storage@0.1.0';
import * as db from 'uno:spark/db@0.1.0';
import * as ai from 'uno:spark/ai@0.1.0';
import * as spaceApi from 'uno:spark/space@0.1.0';
import * as envApi from 'uno:spark/env@0.1.0';
import * as secrets from 'uno:spark/secrets@0.1.0';
import * as log from 'uno:spark/log@0.1.0';

/** A platform call failed. `code` is one of the ABI codes: not-found, bad-arg, denied, limit,
 *  too-large, timeout, unavailable, conflict, internal. */
export class SparkError extends Error {
  constructor(op, code, detail) {
    super(detail ? `${op}: ${code} (${detail})` : `${op}: ${code}`);
    this.name = 'SparkError';
    this.code = code;
  }
}

function call(op, f) {
  try {
    return f();
  } catch (e) {
    // componentize-js throws WIT `result` errors as an object whose `payload` is the enum value.
    if (e && typeof e.payload === 'string') throw new SparkError(op, e.payload);
    throw e;
  }
}

const enc = new TextEncoder();
const dec = new TextDecoder();

// Web platform gaps of the engine (StarlingMonkey).
// `AbortSignal.any` answers a signal that is already aborted, with the bare number 5e-324 as its
// reason, so a `fetch` with it throws that number: replaced when it is broken.
if (typeof AbortSignal === 'function' && typeof AbortController === 'function') {
  let broken = typeof AbortSignal.any !== 'function';
  try {
    broken ||= AbortSignal.any([new AbortController().signal]).aborted;
  } catch {
    broken = true;
  }
  if (broken) {
    Object.defineProperty(AbortSignal, 'any', {
      configurable: true,
      writable: true,
      value: function any(signals) {
        const c = new AbortController();
        for (const s of signals) {
          if (s.aborted) {
            c.abort(s.reason);
            return c.signal;
          }
        }
        for (const s of signals) s.addEventListener('abort', () => c.abort(s.reason), { once: true });
        return c.signal;
      },
    });
  }
}
// `Response.prototype.clone` is missing. The copy and the original read the two branches of one
// `tee()`; the original's own body is then locked, so the methods that read it are replaced on
// the instance, and a cloned original returned by the app is rebuilt by `respond` below.
const RESPOND = Symbol.for('uno.spark.respond');
if (typeof Response === 'function' && typeof Response.prototype.clone !== 'function') {
  Object.defineProperty(Response.prototype, 'clone', {
    configurable: true,
    writable: true,
    value: function clone() {
      if (this.bodyUsed) throw new TypeError("Failed to execute 'clone' on 'Response': Response body is already used");
      const init = { status: this.status, statusText: this.statusText, headers: new Headers(this.headers) };
      const extra = { url: this.url, redirected: this.redirected, type: this.type };
      const body = this.body;
      if (!body) return Object.defineProperties(new Response(null, init), descr(extra));
      const [a, b] = body.tee();
      const own = new Response(a, init);
      const props = { body: { configurable: true, get: () => own.body }, bodyUsed: { configurable: true, get: () => own.bodyUsed } };
      for (const m of ['text', 'json', 'arrayBuffer', 'blob', 'formData', 'bytes', 'clone']) {
        if (typeof own[m] === 'function') props[m] = { configurable: true, writable: true, value: (...args) => own[m](...args) };
      }
      props[RESPOND] = { configurable: true, value: () => respond(own) };
      Object.defineProperties(this, props);
      return Object.defineProperties(new Response(b, init), descr(extra));
    },
  });
}
function descr(o) {
  const d = {};
  for (const [k, v] of Object.entries(o)) d[k] = { configurable: true, value: v };
  return d;
}
/** What the platform sends for the app's answer `r` (a cloned original: its untouched branch). */
function respond(r) {
  return typeof r[RESPOND] === 'function' ? r[RESPOND]() : r;
}


function bytesSync(value, op) {
  if (typeof value === 'string') return enc.encode(value);
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  throw new SparkError(op, 'bad-arg', 'expected a string, ArrayBuffer or typed array');
}

async function bytes(value, op) {
  if (value == null) return new Uint8Array(0);
  if (typeof value === 'object' && (typeof value.getReader === 'function' || (typeof Blob === 'function' && value instanceof Blob))) {
    return new Uint8Array(await new Response(value).arrayBuffer());
  }
  return bytesSync(value, op);
}

function decode(b, type) {
  switch (type ?? 'text') {
    case 'text':
      return dec.decode(b);
    case 'json':
      return JSON.parse(dec.decode(b));
    case 'arrayBuffer':
      return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
    case 'bytes':
      return b;
    case 'stream':
      return new Response(b).body;
    default:
      throw new SparkError('kv.get', 'bad-arg', `unknown type ${type}`);
  }
}

const num = (v) => (typeof v === 'bigint' ? Number(v) : v);

/** A KV namespace (Workers KVNamespace API, strongly consistent; plus `incr`). */
export class KVNamespace {
  #ns;
  constructor(ns) {
    this.#ns = ns;
  }
  async get(key, opts) {
    const type = typeof opts === 'string' ? opts : opts?.type;
    const v = call('kv.get', () => kv.get(this.#ns, key));
    return v === undefined ? null : decode(v, type);
  }
  async getWithMetadata(key, opts) {
    return { value: await this.get(key, opts), metadata: null };
  }
  /** Workers options: `expirationTtl` (s, ≥ 60), `expiration` (epoch s). Uno: `ifVersion` (CAS).
   *  Returns the new version (Workers returns nothing). */
  async put(key, value, opts = {}) {
    if (opts.metadata !== undefined) throw new SparkError('kv.put', 'bad-arg', 'metadata is not supported');
    let ttl = opts.expirationTtl;
    if (ttl === undefined && opts.expiration !== undefined) ttl = Math.max(0, Math.ceil(opts.expiration - Date.now() / 1000));
    const v = await bytes(value, 'kv.put');
    const options = { ttl: ttl === undefined ? undefined : BigInt(Math.ceil(ttl)), ifVersion: opts.ifVersion === undefined ? undefined : BigInt(opts.ifVersion) };
    return num(call('kv.put', () => kv.put(this.#ns, key, v, options)));
  }
  async delete(key) {
    call('kv.delete', () => kv.delete(this.#ns, key));
  }
  async list(opts = {}) {
    const options = { prefix: opts.prefix, cursor: opts.cursor, limit: opts.limit };
    const r = JSON.parse(call('kv.list', () => kv.list(this.#ns, options)));
    const keys = r.keys.map((k) => (k.expires_at == null ? { name: k.key } : { name: k.key, expiration: k.expires_at }));
    return r.cursor == null ? { keys, list_complete: true } : { keys, list_complete: false, cursor: r.cursor };
  }
  /** Atomic counter; returns the new value. */
  async incr(key, delta = 1) {
    return num(call('kv.incr', () => kv.incr(this.#ns, key, BigInt(delta))));
  }
  /** Uno: the value and its version, `{value, version}` (null if there is none), for `ifVersion`. */
  async getWithVersion(key, opts) {
    const type = typeof opts === 'string' ? opts : opts?.type;
    try {
      const r = await unoCall('kv.getWithVersion', 'POST', '/v1/get', { ns: this.#ns, key }, UNO_KV);
      const b = r.value_b64 === undefined ? enc.encode(r.value) : Uint8Array.from(atob(r.value_b64), (c) => c.charCodeAt(0));
      return { value: decode(b, type), version: r.version };
    } catch (e) {
      if (e?.code === 'not-found') return null;
      throw e;
    }
  }
  /** Uno: all of `ops` or none — `[{op: 'put'|'delete'|'check', key, value?, expirationTtl?, ifVersion?}]`;
   *  `ifVersion`: the key's version must be this one (`null` or 0: the key must not exist; a check
   *  writes nothing). Returns the versions given, in order (0 for a delete or a check). A condition that
   *  does not hold throws SparkError code 'conflict' and nothing is written. Up to 128 operations. */
  async batch(ops) {
    const list = [];
    for (const o of ops) {
      const w = { op: o.op, key: o.key };
      if (o.ifVersion !== undefined) w.if_version = o.ifVersion === null ? 0 : Number(o.ifVersion);
      if (o.expirationTtl !== undefined) w.ttl = Math.ceil(o.expirationTtl);
      if (o.op === 'put') {
        if (typeof o.value === 'string') w.value = o.value;
        else {
          const b = await bytes(o.value, 'kv.batch');
          let bin = '';
          for (let i = 0; i < b.length; i += 0x8000) bin += String.fromCharCode(...b.subarray(i, i + 0x8000));
          w.value_b64 = btoa(bin);
        }
      }
      list.push(w);
    }
    return (await unoCall('kv.batch', 'POST', '/v1/batch', { ns: this.#ns, ops: list }, UNO_KV)).versions;
  }
}
const UNO_KV = 'https://kv.uno.invalid';

class StoredObject {
  #b;
  constructor(key, b) {
    this.key = key;
    this.size = b.length;
    this.#b = b;
  }
  get body() {
    return new Response(this.#b).body;
  }
  async text() {
    return dec.decode(this.#b);
  }
  async json() {
    return JSON.parse(dec.decode(this.#b));
  }
  async arrayBuffer() {
    return this.#b.buffer.slice(this.#b.byteOffset, this.#b.byteOffset + this.#b.byteLength);
  }
  async bytes() {
    return this.#b;
  }
}

/** The account's Cloud storage under `sparks/<name>/` (R2-like subset). */
export class Bucket {
  async get(key) {
    const v = call('storage.get', () => storage.get(key));
    return v === undefined ? null : new StoredObject(key, v);
  }
  async put(key, value, opts = {}) {
    const b = await bytes(value, 'storage.put');
    const ct = opts.httpMetadata?.contentType ?? (typeof value === 'string' ? 'text/plain;charset=utf-8' : 'application/octet-stream');
    call('storage.put', () => storage.put(key, b, ct));
    return { key, size: b.length };
  }
  async delete(keys) {
    for (const k of Array.isArray(keys) ? keys : [keys]) call('storage.delete', () => storage.delete(k));
  }
  async list(opts = {}) {
    const r = JSON.parse(call('storage.list', () => storage.list(opts.prefix ?? '', opts.limit)));
    return { objects: r.objects.map((o) => ({ key: o.path, size: o.size })), truncated: false, delimitedPrefixes: [] };
  }
  /** Presigned URL, so large bodies bypass the Spark. */
  async signedUrl(key, { method = 'GET', expiresIn } = {}) {
    return call('storage.signed-url', () => storage.signedUrl(key, method, expiresIn === undefined ? undefined : BigInt(Math.ceil(expiresIn))));
  }
}

/** Postgres over HTTP (paid plans): `query(sql, params)`, `batch([...])` in one transaction. */
export class Database {
  #name;
  constructor(name) {
    this.#name = name;
  }
  async query(sql, params = []) {
    return JSON.parse(call('db.query', () => db.query(this.#name, sql, JSON.stringify(params))));
  }
  async batch(statements) {
    const list = statements.map((s) => (typeof s === 'string' ? { sql: s, params: [] } : { sql: s.sql, params: s.params ?? [] }));
    return JSON.parse(call('db.batch', () => db.batch(this.#name, JSON.stringify(list))));
  }
}

/** Uno AI: OpenAI chat-completions (`chat`) and the Workers-AI-style `run`. */
export const AI = {
  async chat(request) {
    const r = JSON.parse(call('ai.chat', () => ai.chat(JSON.stringify(request))));
    // `stream: true`: the model's events go straight to the client — return this Response from
    // `fetch` (its body is empty here; a token in its headers claims the stream).
    if (request?.stream === true && typeof r?.stream === 'string') {
      return new Response('', { status: r.status, headers: r.headers });
    }
    return r;
  },
  async run(model, input = {}) {
    const { messages, prompt, ...rest } = input;
    const r = await AI.chat({ model, messages: messages ?? [{ role: 'user', content: prompt ?? '' }], ...rest });
    return { response: r.choices?.[0]?.message?.content ?? '', raw: r };
  },
};

/** Uno machines (docs/RUN_LINUX.md): a Linux command on a machine of the account that owns this
 *  Spark, paid from its Uno balance under the machine limits it set — the same call as the API's
 *  `POST /v1/run` with `cmd`. `run({cmd, size?, ttl?, env?, machine?, timeout?, wait_s?})` answers
 *  `{id, run_id, status, exit_code, stdout, stderr, …}` (status "running" with a 202: the command
 *  outlived the call's time — `result(id, run_id)` later). Images: an app gets the base image
 *  only. The gateway adds the key; a refusal throws a SparkError (code denied, limit, timeout…). */
const UNO_MACHINES = 'https://machines.uno.invalid';
async function unoCall(op, method, path, body, origin = UNO_MACHINES) {
  const init = { method, headers: { accept: 'application/json' } };
  if (body !== undefined) {
    init.headers['content-type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const r = await globalThis.fetch(origin + path, init);
  const text = await r.text();
  let v;
  try {
    v = text ? JSON.parse(text) : {};
  } catch {
    v = { error: 'unavailable', message: text };
  }
  if (r.status === 202) return { ...v, status: v.status ?? 'running', accepted: true };
  if (r.status >= 200 && r.status < 300) return v;
  throw new SparkError(op, v.code ?? 'unavailable', v.message ?? `${r.status}`);
}
export const UNO = {
  run(opts) {
    const o = typeof opts === 'string' ? { cmd: opts } : { ...(opts ?? {}) };
    for (const [short, long] of [['ttl', 'expires_in_s'], ['timeout', 'timeout_s'], ['machine', 'instance_key']]) {
      if (short in o) {
        o[long] = o[short];
        delete o[short];
      }
    }
    return unoCall('UNO.run', 'POST', '/v1/run', o);
  },
  get(id) {
    return unoCall('UNO.get', 'GET', `/v1/machines/${encodeURIComponent(id)}`);
  },
  result(id, run) {
    return unoCall('UNO.result', 'GET', `/v1/machines/${encodeURIComponent(id)}/runs/${encodeURIComponent(run)}`);
  },
  stop(id) {
    return unoCall('UNO.stop', 'DELETE', `/v1/machines/${encodeURIComponent(id)}`);
  },
};

/** Timers and schedules: the gateway calls this app later by itself — an ordinary request of the
 *  app (`path`, `method`, `body`), counted like any other. Kept across restarts of the gateway,
 *  delivered at least once: the request carries `x-uno-spark-timer` (the id),
 *  `x-uno-spark-timer-at` (the moment, unix ms) and `x-uno-spark-attempt`, so a repeat can be
 *  told. Free: up to 10 timers an app and a call by them at most once a minute.
 *
 *    await env.TIMERS.after(60, { path: '/tick', body: { job: 7 } });   // in a minute
 *    await env.TIMERS.at(new Date('2026-11-01T09:00:00Z'), { path: '/remind', id: 'r1' });
 *    await env.TIMERS.cron('0 9 * * 1-5', { path: '/digest', id: 'digest' }); // 09:00 UTC on weekdays
 *    await env.TIMERS.list(); await env.TIMERS.cancel('digest');
 *
 *  The same `id` replaces a timer. A refusal throws a SparkError. */
const UNO_TIMERS = 'https://timers.uno.invalid';
function timerSet(op, when, opts = {}) {
  const o = { ...when, path: opts.path ?? '/', method: opts.method ?? 'POST' };
  if (opts.body !== undefined) o.body = typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body);
  if (opts.id !== undefined) o.id = opts.id;
  return unoCall(op, 'POST', '/v1/timers', o, UNO_TIMERS);
}
export const TIMERS = {
  after(seconds, opts) {
    return timerSet('TIMERS.after', { in_s: seconds }, opts);
  },
  at(when, opts) {
    return timerSet('TIMERS.at', { at: when instanceof Date ? when.getTime() : Number(when) }, opts);
  },
  cron(expr, opts) {
    return timerSet('TIMERS.cron', { cron: expr }, opts);
  },
  async list() {
    return (await unoCall('TIMERS.list', 'GET', '/v1/timers', undefined, UNO_TIMERS)).timers;
  },
  get(id) {
    return unoCall('TIMERS.get', 'GET', `/v1/timers/${encodeURIComponent(id)}`, undefined, UNO_TIMERS);
  },
  cancel(id) {
    return unoCall('TIMERS.cancel', 'DELETE', `/v1/timers/${encodeURIComponent(id)}`, undefined, UNO_TIMERS);
  },
};

/** The Guardian refused a space call: `code` is its machine code (`ticket_invalid`,
 *  `denied_by_policy`, `invariant_failed`, `check_failed`, `id_reused`, `conflict`, …), `status`
 *  its HTTP status, `answer` the whole JSON. The call itself failing (no ceiling for spaces in
 *  the manifest, the Guardian down) is a `SparkError` (`denied`, `unavailable`). */
export class SpaceError extends Error {
  constructor(op, answer) {
    super(answer.message ? `${op}: ${answer.error} (${answer.message})` : `${op}: ${answer.error}`);
    this.name = 'SpaceError';
    this.code = answer.error;
    this.status = answer.status;
    this.answer = answer;
  }
}

function spaceAnswer(op, f) {
  const v = JSON.parse(call(op, f));
  if (v && typeof v === 'object' && typeof v.error === 'string') throw new SpaceError(op, v);
  return v;
}

function retryId() {
  if (typeof crypto?.randomUUID === 'function') return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

/** A space of Uno Foundation, guarded by the Guardian: `env.space('bank:main')`. The function's
 *  rights are the user's ticket of the request (`Authorization: Bearer`) ∩ its ceiling (the
 *  manifest's `ticket` line), or a service ticket for this one call; the space's policy decides. */
export class Space {
  #id;
  constructor(id) {
    this.#id = String(id);
  }
  get id() {
    return this.#id;
  }
  /** `{ table, where?, order?, limit? }` → `{ rows, pos }` (only the rows the policy shows you). */
  async query(req) {
    return spaceAnswer('space.query', () => spaceApi.query(this.#id, JSON.stringify(req ?? {})));
  }
  /** An operation, or a builtin (`insert`, `update`, `delete`) → `{ ok, pos, hash }`.
   *  `id`: your retry id — the same id with the same call is answered once, never done twice.
   *  Without one a random id is used (no protection against a retry). `if: { pos }`: only if the
   *  space is still at that position. */
  async op(name, args = {}, opts = {}) {
    const req = { op: name, args, id: opts.id ?? retryId() };
    if (opts.if) req.if = opts.if;
    return spaceAnswer('space.op', () => spaceApi.op(this.#id, JSON.stringify(req)));
  }
  /** `{ pos, hash }`: poll it to see changes. */
  async head() {
    return spaceAnswer('space.head', () => spaceApi.head(this.#id));
  }
}

/** `env.SPACE`: the same calls by space id, requests as the Guardian's HTTP API takes them. */
const SPACE = {
  query: (space, req) => new Space(space).query(req),
  op: async (space, req) => spaceAnswer('space.op', () => spaceApi.op(String(space), JSON.stringify(req ?? {}))),
  head: (space) => new Space(space).head(),
};

/** Using a secret without seeing its value: `env.secret('HOOK_SECRET').equals(token)`,
 *  `.hmac('sha256', body)`. The secret itself reads as a plain string placeholder (`env.TG_TOKEN`),
 *  which the gateway replaces with the value only in outgoing HTTP to the secret's hosts; it stays
 *  a primitive string so libraries that check `typeof token === 'string'` keep working. */
export class Secret {
  #name;
  constructor(name) {
    this.#name = name;
  }
  async equals(data) {
    return call('secrets.equals', () => secrets.equals(this.#name, bytesSync(data, 'secrets.equals')));
  }
  /** `algorithm`: "sha256". Hex by default; `'bytes'` for a Uint8Array. */
  async hmac(algorithm, data, encoding = 'hex') {
    const mac = call('secrets.hmac', () => secrets.hmac(this.#name, algorithm, bytesSync(data, 'secrets.hmac')));
    return encoding === 'hex' ? Array.from(mac, (x) => x.toString(16).padStart(2, '0')).join('') : mac;
  }
}

const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const cache = new Map();

/** `env.KV` (namespace "default"), `env.kv(name)`, `env.STORAGE`, `env.DB` (database "default"),
 *  `env.db(name)`, `env.AI`, `env.UNO`, `env.TIMERS`, `env.secret(name)`, `env.space(id)`, `env.SPACE`; any other NAME is a public variable or a secret's
 *  placeholder string (undefined if neither). Also importable: `import { env } from 'spark'`. */
export const env = new Proxy(
  {},
  {
    get(_, prop) {
      if (typeof prop !== 'string' || prop === 'then' || prop === 'toJSON' || !NAME.test(prop)) return undefined;
      if (cache.has(prop)) return cache.get(prop);
      let v;
      switch (prop) {
        case 'KV':
          v = new KVNamespace('default');
          break;
        case 'kv':
          v = (ns) => new KVNamespace(ns);
          break;
        case 'STORAGE':
          v = new Bucket();
          break;
        case 'DB':
          v = new Database('default');
          break;
        case 'db':
          v = (name) => new Database(name);
          break;
        case 'AI':
          v = AI;
          break;
        case 'UNO':
          v = UNO;
          break;
        case 'TIMERS':
          v = TIMERS;
          break;
        case 'secret':
          v = (name) => new Secret(name);
          break;
        case 'space':
          v = (id) => new Space(id);
          break;
        case 'SPACE':
          v = SPACE;
          break;
        default:
          v = call('env.get', () => envApi.get(prop));
      }
      cache.set(prop, v);
      return v;
    },
    has(target, prop) {
      return this.get(target, prop) !== undefined;
    },
  },
);

function fmt(args) {
  return args
    .map((a) => {
      if (typeof a === 'string') return a;
      if (a instanceof Error) return a.stack ? `${a}\n${a.stack}` : String(a);
      try {
        return JSON.stringify(a, (_, v) => (typeof v === 'bigint' ? String(v) : v)) ?? String(a);
      } catch {
        return String(a);
      }
    })
    .join(' ');
}

// console.log/info → info and console.error → error already (stdout/stderr); give warn and debug
// their own levels in the Spark's log.
console.warn = (...a) => log.write('warn', fmt(a));
console.debug = (...a) => log.write('debug', fmt(a));

// `fetch(url, { stream: true })`: the body is not read here — return this Response (or one with
// its headers) and the client gets the body as it arrives, an LLM's answer token by token, up to
// 120 s (docs/STREAMING.md). Its body here is empty.
const engineFetch = globalThis.fetch;
globalThis.fetch = function fetch(input, init) {
  if (init && init.stream === true) {
    const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined));
    headers.set('x-uno-spark-stream', '1');
    init = { ...init, headers };
    delete init.stream;
  }
  return engineFetch(input, init);
};

/** Register a Workers-style module (`export default { fetch }`) as the request handler. */
export function serve(mod) {
  const handler = mod?.default ?? mod;
  if (!handler || typeof handler.fetch !== 'function') {
    throw new TypeError('the entry module must `export default { async fetch(request, env, ctx) { ... } }`');
  }
  addEventListener('fetch', (event) => {
    const ctx = { waitUntil: (p) => event.waitUntil(p), passThroughOnException() {} };
    event.respondWith(
      (async () => {
        try {
          const r = await handler.fetch(event.request, env, ctx);
          if (!(r instanceof Response)) throw new TypeError('fetch() must return a Response');
          return respond(r);
        } catch (e) {
          console.error(e instanceof Error && e.stack ? `${e}\n${e.stack}` : String(e));
          throw e;
        }
      })(),
    );
  });
}
