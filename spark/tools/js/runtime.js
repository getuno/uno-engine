// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// The JS shared runtime (docs/SHARED_RUNTIME.md): StarlingMonkey + the SDK + this loader, built
// once per system by `tools/js/build.mjs --runtime` (Wizer snapshot of *this* file only). Every JS
// app runs on the same artifact; the app's own code is `_spark/app.js` in its deploy bundle (esbuild,
// CommonJS, `spark` external — `tools/js/build.mjs --shared`), read and evaluated in every
// instance: the host calls `loader.load()` before each request (instance per request), as
// start-up. Its top-level code therefore runs in the cell for every request, not at build time.

import * as sdk from 'spark';
import * as kv from 'uno:spark/kv@0.1.0';
import * as storage from 'uno:spark/storage@0.1.0';
import * as db from 'uno:spark/db@0.1.0';
import * as ai from 'uno:spark/ai@0.1.0';
import * as envApi from 'uno:spark/env@0.1.0';
import * as secrets from 'uno:spark/secrets@0.1.0';
import * as log from 'uno:spark/log@0.1.0';
import { getDirectories } from 'wasi:filesystem/preopens@0.2.10';

/** The app's code in the bundle (the bundle is the preopened `/`, read-only). */
const APP = '_spark/app.js';

const modules = {
  spark: sdk,
  'uno:spark/kv@0.1.0': kv,
  'uno:spark/storage@0.1.0': storage,
  'uno:spark/db@0.1.0': db,
  'uno:spark/ai@0.1.0': ai,
  'uno:spark/env@0.1.0': envApi,
  'uno:spark/secrets@0.1.0': secrets,
  'uno:spark/log@0.1.0': log,
};

function readApp() {
  const dirs = getDirectories();
  if (!dirs.length) throw new Error('the deploy bundle is missing (no preopened directory)');
  const root = dirs[0][0];
  let f;
  try {
    f = root.openAt({}, APP, {}, { read: true });
  } catch (e) {
    throw new Error(`the deploy bundle has no ${APP} (${e && e.payload ? e.payload : e})`);
  }
  const parts = [];
  let off = 0n;
  for (;;) {
    const [chunk, eof] = f.read(1n << 20n, off);
    if (chunk.length) parts.push(chunk);
    off += BigInt(chunk.length);
    if (eof || chunk.length === 0) break;
  }
  let n = 0;
  for (const p of parts) n += p.length;
  const all = new Uint8Array(n);
  n = 0;
  for (const p of parts) {
    all.set(p, n);
    n += p.length;
  }
  return new TextDecoder().decode(all);
}

let handler = null;
let failed = null;

function load() {
  if (handler) return handler;
  if (failed) throw failed;
  try {
    const src = readApp();
    const module = { exports: {} };
    const require = (name) => {
      const m = modules[name];
      if (!m) throw new Error(`cannot load module '${name}' (only 'spark' and npm packages bundled at build time)`);
      return m;
    };
    new Function('module', 'exports', 'require', `${src}\n//# sourceURL=${APP}`)(module, module.exports, require);
    const mod = module.exports;
    const h = mod && mod.default !== undefined ? mod.default : mod;
    if (!h || typeof h.fetch !== 'function') {
      throw new TypeError('the entry module must `export default { async fetch(request, env, ctx) { ... } }`');
    }
    handler = h;
    return h;
  } catch (e) {
    failed = e;
    throw e;
  }
}

/** `uno:spark/loader`: the host calls it before the request (start-up, not the request's CPU). */
export const loader = {
  load() {
    try {
      load();
    } catch (e) {
      console.error(e instanceof Error && e.stack ? `${e}\n${e.stack}` : String(e));
      throw e;
    }
  },
};

addEventListener('fetch', (event) => {
  const ctx = { waitUntil: (p) => event.waitUntil(p), passThroughOnException() {} };
  event.respondWith(
    (async () => {
      try {
        const h = load();
        const r = await h.fetch(event.request, sdk.env, ctx);
        if (!(r instanceof Response)) throw new TypeError('fetch() must return a Response');
        // A cloned original (sdk/js `Response.prototype.clone`): its untouched branch.
        const fix = r[Symbol.for('uno.spark.respond')];
        return typeof fix === 'function' ? fix() : r;
      } catch (e) {
        console.error(e instanceof Error && e.stack ? `${e}\n${e.stack}` : String(e));
        throw e;
      }
    })(),
  );
});
