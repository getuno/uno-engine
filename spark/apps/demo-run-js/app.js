// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Spark on seL4 — the JavaScript runner `run-js` (docs/DEMO_APPS.md §1, contract docs/DEMO_NODE.md §1.3).
//
// A visitor's code comes in the request body and runs once, in this cell's fresh instance: the
// shared JS runtime creates a new instance for every request (docs/SHARED_RUNTIME.md §1), so
// nothing a visitor does survives into the next request. The code runs as the body of an async
// function through `new Function`, the same way the runtime itself loads an app. The cell's CPU,
// memory and wall limits stop a runaway; the node's entry checks size, language and rate; this
// file only runs the code and shapes the answer.
//
//   POST /run (or any path)  body: the code, text/plain (as the entry sends it)
//                            or JSON {"code": "..."} / {"example": "<id>"} (local tries)
//   GET  /examples           the examples: [{id, title, code}]
//   GET  /?example=<id>      runs one example
//
// Answer: 200 JSON {ok, stdout, stderr, result, error, truncated, phases_us} once the code was run,
// even if it threw (DEMO_NODE.md §1.3):
//   stdout/stderr — console.log/info/debug and console.warn/error, one line per call; together at
//                   most 64 KiB as they stand in the answer's JSON (UTF-8, escapes counted), the rest
//                   cut, truncated: true
//   result        — what the code returned (`return x`), or the value of the code if it is a single
//                   expression (an extension: `6 * 7` gives "42"), JSON.stringify'd, at most 4 KiB
//   (so the whole answer stays under 72 KiB whatever the code prints)
// The visitor's code shares this realm: see `harden` below for what keeps the answer the wrapper's own.
//   error         — null or {type, message, line, column}: line/column in the visitor's code
//   phases_us     — {load: compiling the code, exec: running it}; the cell's clock ticks in ms

const MAX_CODE = 65536; // bytes of code (the entry checks it first)
const MAX_OUT = 64 * 1024; // bytes of stdout + stderr
const MAX_RESULT = 4 * 1024; // bytes of the result
const SRC = 'sandbox.js';

const EXAMPLES = [
  {
    id: 'hello',
    title: 'Hello from a seL4 cell',
    code: `const who = "seL4";
console.log(\`Hello from a \${who} cell!\`);
console.log("This instance was created for this request and is gone after it.");
return { now: new Date().toISOString(), random: Math.random() };`,
  },
  {
    id: 'primes',
    title: 'Primes below 20 000 (sieve)',
    code: `const n = 20000;
const sieve = new Uint8Array(n + 1);
let count = 0, last = 0;
for (let i = 2; i <= n; i++) {
  if (sieve[i]) continue;
  count++; last = i;
  for (let j = i * i; j <= n; j += i) sieve[j] = 1;
}
console.log(\`\${count} primes below \${n}, the largest is \${last}\`);
return count;`,
  },
  {
    id: 'csv',
    title: 'CSV to JSON with a regex',
    code: `const csv = \`city,country,population
Tokyo,Japan,37400068
Delhi,India,28514000
Shanghai,China,25582000
São Paulo,Brazil,21650000\`;
const [head, ...rows] = csv.split("\\n").map(l => l.split(/,(?=(?:[^"]*"[^"]*")*[^"]*$)/));
const data = rows.map(r => Object.fromEntries(r.map((v, i) => [head[i], /^\\d+$/.test(v) ? +v : v])));
data.sort((a, b) => b.population - a.population);
console.log(data.map(d => \`\${d.city.padEnd(10)} \${(d.population / 1e6).toFixed(1)} M\`).join("\\n"));
return data;`,
  },
  {
    id: 'bigint',
    title: 'Fibonacci(300) with BigInt and SHA-256',
    code: `let a = 0n, b = 1n;
for (let i = 0; i < 300; i++) [a, b] = [b, a + b];
console.log("fib(300) =", a.toString());
const bytes = new TextEncoder().encode(a.toString());
const hash = await crypto.subtle.digest("SHA-256", bytes);
return [...new Uint8Array(hash)].map(x => x.toString(16).padStart(2, "0")).join("");`,
  },
];

// ---- What the wrapper needs once the visitor's code has run, taken now, before any of it runs. -------------
// The visitor's code shares this realm: it can replace any global or method (JSON.stringify,
// Array.prototype.join, Response, …). So after it the wrapper only calls these copies, builds the answer
// from plain strings and numbers in objects without a prototype, and before it (`harden`) freezes what the
// answer passes through on its way out (promise resolution, the runtime's checks of the Response) and
// closes the ways to compile more code (`import()` of the platform's modules — KV and the rest — eval,
// the Function constructors). The node still enforces its limits itself: this keeps the runner's
// answer honest, it is not the boundary.
const apply = Reflect.apply;
const ToString = String;
const charCodeAt = String.prototype.charCodeAt;
const strSlice = String.prototype.slice;
const stringify = JSON.stringify;
const RealResponse = Response;
const create = Object.create;
const freeze = Object.freeze;
const defineProperty = Object.defineProperty;
const getOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
const ownKeys = Reflect.ownKeys;
const getPrototypeOf = Object.getPrototypeOf;
const regexpExec = RegExp.prototype.exec;
const mathRound = Math.round;
const mathMax = Math.max;
const ToNumber = Number;
const RealError = Error;
const RealTypeError = TypeError;
const perf = typeof performance !== 'undefined' && performance && typeof performance.now === 'function' ? performance : null;
const perfNow = perf ? perf.now : null;
const dateNow = Date.now;
const now = () => (perf ? apply(perfNow, perf, []) : dateNow());
const AsyncFunction = getPrototypeOf(async () => {}).constructor;
const GeneratorFunction = getPrototypeOf(function* () {}).constructor;
const AsyncGeneratorFunction = getPrototypeOf(async function* () {}).constructor;
// `import(` — the only import a function body can hold (a static import or import.meta is a SyntaxError
// there), also with a comment or a line break before the bracket. The word alone (a comment, a string,
// `o.import`) is fine: REVIEW-DEMO-ABUSE-3 §4.3.
const IMPORT = /\bimport\s*(?:\(|\/[*/]|<!--|-->)/;

/** A record for the answer: no prototype, so nothing the visitor adds to Object.prototype is seen. */
function rec(fields) {
  const o = create(null);
  const keys = ownKeys(fields);
  for (let i = 0; i < keys.length; i++) o[keys[i]] = fields[keys[i]];
  return o;
}

/** How many UTF-16 units of `s` fit in `max` bytes; `fitBytes` — the bytes they take. Bytes are UTF-8, or with
 *  `esc` as the string takes inside the answer's JSON (`"`, `\\`, control characters and lone surrogates
 *  escaped): so 64 KiB of output is at most 64 KiB of the answer, whatever characters it has.
 *  Runs of characters of one width are measured by the regexp engine (the captured `exec` on the wrapper's
 *  own sticky regexps: groups of 1, 2 and 3 bytes per unit, surrogate pairs 4 per pair), the rest one by one:
 *  a JS loop over every character of 64 KiB cost the cell more than its 50 ms of CPU (docs/DEMO_NODE.md §4,
 *  the size finding). */
const RUNS_JSON = /([\x20\x21\x23-\x5b\x5d-\x7e]+)|([\x08-\x0a\x0c\x0d\x22\x5c\x80-\u07ff]+)|([\u0800-\ud7ff\ue000-\uffff]+)|((?:[\ud800-\udbff][\udc00-\udfff])+)/y;
const RUNS_UTF8 = /([\x00-\x7f]+)|([\x80-\u07ff]+)|([\u0800-\ud7ff\ue000-\uffff]+)|((?:[\ud800-\udbff][\udc00-\udfff])+)/y;
let fitBytes = 0;
function fit(s, max, esc) {
  const len = s.length;
  const runs = esc ? RUNS_JSON : RUNS_UTF8;
  let n = 0;
  let i = 0;
  while (i < len) {
    runs.lastIndex = i;
    const m = apply(regexpExec, runs, [s]);
    if (m !== null) {
      // a step: one unit of 1, 2 or 3 bytes, or a surrogate pair (two units, 4 bytes)
      const pairs = m[4] !== undefined;
      const unit = pairs ? 2 : 1;
      const w = m[1] !== undefined ? 1 : m[2] !== undefined ? 2 : m[3] !== undefined ? 3 : 4;
      const k = m[0].length;
      if (n + (k / unit) * w > max) {
        const steps = ((max - n) / w) | 0;
        fitBytes = n + steps * w;
        return i + steps * unit;
      }
      n += (k / unit) * w;
      i += k;
      continue;
    }
    // what JSON writes as \u00XX (other control characters, DEL) and lone surrogates
    const c = apply(charCodeAt, s, [i]);
    const w = c >= 0xd800 && c < 0xe000 && !esc ? 3 : 6;
    if (n + w > max) {
      fitBytes = n;
      return i;
    }
    n += w;
    i++;
  }
  fitBytes = n;
  return len;
}
const bytesOf = (s) => (fit(s, Infinity, false), fitBytes);
const cutTo = (s, k) => (k < s.length ? apply(strSlice, s, [0, k]) : s);

/** Any value as text without trusting it: String() always gives a string or throws. */
function text(v) {
  try {
    const s = ToString(v);
    return typeof s === 'string' ? s : '';
  } catch {
    return '[unprintable]';
  }
}

/** console arguments: strings as they are, the rest as the result is shown. */
function show(v) {
  return typeof v === 'string' ? v : asResult(v);
}

/** The result: JSON.stringify (strings quoted), with what JSON cannot say written out. */
function asResult(v) {
  try {
    if (v === undefined) return 'undefined';
    if (typeof v === 'bigint') return `${v}n`;
    if (typeof v === 'symbol') return text(v);
    if (typeof v === 'function') return `[Function ${text(v.name) || 'anonymous'}]`;
    if (v instanceof RealError) return `${text(v.name)}: ${text(v.message)}`;
    const s = stringify(v, (_, x) => (typeof x === 'bigint' ? `${x}n` : x));
    return typeof s === 'string' ? s : text(v);
  } catch {
    return text(v);
  }
}

// Where an error points in the visitor's code: the first stack frame in SRC (SpiderMonkey frames
// read `fn@sandbox.js:LINE:COL`), minus the lines the wrapper adds before the code (`offset`).
// A SyntaxError from the Function constructor has no frame: its lineNumber/columnNumber.
const FRAME = /sandbox\.js:(\d+):(\d+)/;
function errorOf(e, offset) {
  let isError = false;
  try {
    isError = e instanceof RealError;
  } catch {
    // a hostile Symbol.hasInstance: treat as a thrown value
  }
  if (!isError) return rec({ type: 'Uncaught', message: show(e), line: null, column: null });
  let line = null;
  let column = null;
  let st = '';
  let ln;
  let cn;
  try {
    st = e.stack;
    ln = e.lineNumber;
    cn = e.columnNumber;
  } catch {
    // getters that throw
  }
  const m = typeof st === 'string' ? apply(regexpExec, FRAME, [st]) : null;
  if (m) {
    line = mathMax(1, ToNumber(m[1]) - offset);
    column = ToNumber(m[2]);
  } else if (typeof ln === 'number' && ln > offset) {
    line = ln - offset;
    column = typeof cn === 'number' && cn ? cn : null;
  }
  let type = 'Error';
  let message = '';
  try {
    type = text(e.name) || 'Error';
    message = text(e.message);
  } catch {
    // getters that throw
  }
  return rec({ type: cutTo(type, fit(type, 200, true)), message: cutTo(message, fit(message, 2048, true)), line, column });
}

// Compiles the code: a single expression first (its value is the result), else the body of an
// async function (`return x` gives the result). SpiderMonkey's Function source is
// `async function anonymous(console\n) {\n<body>`: two lines before the body, three before an
// expression (`return (\n`). Returns [fn, offset] or throws the body's SyntaxError.
function compile(code) {
  try {
    return [new AsyncFunction('console', `return (\n${code}\n);\n//# sourceURL=${SRC}`), 3];
  } catch {
    // not an expression
  }
  return [new AsyncFunction('console', `${code}\n//# sourceURL=${SRC}`), 2];
}

function refuseCompile() {
  throw new RealTypeError('the sandbox runs only the code you sent: eval, Function and import are off');
}

/** Freezes `o`; its writable data properties become accessors whose setter makes an own property on the
 *  object being assigned to, so `obj.toString = f` in the visitor's code still works (it would silently
 *  fail on a frozen prototype otherwise). */
function lock(o) {
  if (!o || (typeof o !== 'object' && typeof o !== 'function')) return;
  const keys = ownKeys(o);
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    const d = getOwnPropertyDescriptor(o, k);
    if (!d || !('value' in d) || !d.writable || !d.configurable) continue;
    const value = d.value;
    defineProperty(o, k, {
      get() {
        return value;
      },
      set(v) {
        if (this === o) throw new RealTypeError(`${text(k)} is locked in the sandbox`);
        defineProperty(this, k, { value: v, writable: true, enumerable: true, configurable: true });
      },
      enumerable: d.enumerable,
      configurable: false,
    });
  }
  freeze(o);
}

function pin(name) {
  const d = getOwnPropertyDescriptor(globalThis, name);
  if (d && d.configurable) defineProperty(globalThis, name, { value: globalThis[name], writable: false, enumerable: d.enumerable, configurable: false });
}

let hardened = false;
function harden(con) {
  if (hardened) return;
  hardened = true;
  // No more code than the visitor sent: the Function constructors and eval refuse (the wrapper keeps
  // its own AsyncFunction); `import()` is refused before compiling (see run).
  const stub = function Function() {
    refuseCompile();
  };
  for (const F of [Function, AsyncFunction, GeneratorFunction, AsyncGeneratorFunction]) {
    defineProperty(F.prototype, 'constructor', { value: stub, writable: false, enumerable: false, configurable: false });
  }
  defineProperty(globalThis, 'Function', { value: stub, writable: false, enumerable: false, configurable: false });
  defineProperty(globalThis, 'eval', { value: refuseCompile, writable: false, enumerable: false, configurable: false });
  // The node has no network at all; this only makes the message plain.
  defineProperty(globalThis, 'fetch', {
    value: () => Promise.reject(new RealTypeError('the sandbox has no network')),
    writable: false, enumerable: true, configurable: false,
  });
  // console.* outside the `console` parameter goes to the answer too, not the cell's log.
  defineProperty(globalThis, 'console', { value: con, writable: true, enumerable: false, configurable: true });
  // The answer's way out: promise resolution looks up `then` and `constructor`; the runtime checks
  // `instanceof Response` and a Symbol.for hook on it (tools/js/runtime.js).
  lock(Object.prototype);
  lock(Promise.prototype);
  lock(Promise);
  lock(RealResponse.prototype);
  lock(RealResponse);
  lock(Symbol);
  for (const g of ['Response', 'Symbol', 'Promise', 'Object', 'Reflect']) pin(g);
}

async function run(code) {
  let out = '';
  let err = '';
  let used = 0;
  let cut = false;
  let closed = false;
  const write = (stream) =>
    function (...args) {
      if (closed || cut) return;
      let line = '';
      for (let i = 0; i < args.length; i++) line += (i ? ' ' : '') + show(args[i]);
      line += '\n';
      const k = fit(line, MAX_OUT - used, true);
      const part = cutTo(line, k);
      if (stream === 'out') out += part;
      else err += part;
      if (k < line.length) {
        used = MAX_OUT;
        cut = true;
      } else used += fitBytes;
    };
  const con = { log: write('out'), info: write('out'), debug: write('out'), warn: write('err'), error: write('err') };
  con.table = con.log;
  con.dir = con.log;
  con.trace = con.error;

  const t0 = now();
  let fn;
  let offset = 0;
  let early = null;
  if (apply(regexpExec, IMPORT, [code])) {
    early = rec({ type: 'Error', message: 'import is off in the sandbox: it has no modules, network or storage', line: null, column: null });
  } else {
    try {
      [fn, offset] = compile(code);
    } catch (e) {
      early = errorOf(e, 2);
    }
  }
  if (early) {
    const load = mathRound((now() - t0) * 1000);
    return answer(false, '', '', null, early, false, load, 0);
  }
  harden(con);
  const t1 = now();
  let result = null;
  let error = null;
  try {
    const v = await fn(con);
    if (v !== undefined) result = asResult(v);
  } catch (e) {
    error = errorOf(e, offset);
  }
  closed = true;
  const t2 = now();
  let rcut = false;
  if (result !== null) {
    const k = fit(result, MAX_RESULT, true);
    rcut = k < result.length;
    result = cutTo(result, k);
  }
  return answer(error === null, out, err, result, error, cut || rcut, mathRound((t1 - t0) * 1000), mathRound((t2 - t1) * 1000));
}

/** The runner's answer, serialized here: what `run` returns is already the finished Response. */
function answer(ok, stdout, stderr, result, error, truncated, load, exec) {
  return json(rec({ ok, stdout, stderr, result, error, truncated, phases_us: rec({ load, exec }) }));
}

function json(v, status = 200) {
  return new RealResponse(stringify(v), rec({
    status,
    headers: rec({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }),
  }));
}

const refuse = (message, status) => json(rec({ error: status === 413 ? 'code_too_large' : 'bad_request', message }), status);

async function codeFrom(request) {
  const raw = await request.text();
  const ct = (request.headers.get('content-type') || '').toLowerCase();
  let code = raw;
  if (ct.includes('application/json')) {
    let body;
    try {
      body = JSON.parse(raw);
    } catch {
      return [null, 'the body is not valid JSON'];
    }
    if (body && typeof body.example === 'string') {
      const ex = EXAMPLES.find((x) => x.id === body.example);
      return ex ? [ex.code, null] : [null, `no example "${body.example}"`];
    }
    if (!body || typeof body.code !== 'string') return [null, 'send {"code": "..."} or the code as text'];
    code = body.code;
  }
  const n = bytesOf(code);
  if (n > MAX_CODE) return [null, `Code is limited to ${MAX_CODE} bytes; yours is ${n}.`];
  return [code, null];
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    if (request.method === 'GET' && path === '/examples') return json(EXAMPLES);
    if (request.method === 'GET') {
      const id = url.searchParams.get('example');
      const ex = id && EXAMPLES.find((x) => x.id === id);
      if (ex) return run(ex.code);
      return json({ about: 'JavaScript runner of the Spark demo on seL4. POST the code; it runs once in a fresh instance.', examples: EXAMPLES.map((x) => x.id) }, id ? 404 : 200);
    }
    if (request.method !== 'POST') return refuse('POST the code', 405);
    const [code, err] = await codeFrom(request);
    if (err) return refuse(err, err.startsWith('Code is limited') ? 413 : 400);
    return run(code);
  },
};
