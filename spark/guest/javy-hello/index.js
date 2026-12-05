// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Javy (QuickJS) baseline for the JS/Python benchmark: the same "simple request" work as the
// `ping` path of guest/js-hello (parse the request head, read a query parameter, build a small
// response), run as a WASI preview 1 command (`_start`), which is how Javy executes a script.
// Javy has no Request/Response/URL/fetch; the request head is a JSON string like the one the
// gateway hands core modules, and the "response" goes to stdout (= the Spark's log).
const head = '{"method":"GET","url":"https://bench.spark.local/?op=ping&q=1","headers":[["x-test","1"]]}';
const req = JSON.parse(head);
const query = req.url.split('?')[1] || '';
const params = Object.fromEntries(query.split('&').filter(Boolean).map((kv) => kv.split('=').map(decodeURIComponent)));
const body = params.op === 'ping' ? 'pong' : JSON.stringify(params);
const resp = JSON.stringify({ status: 200, headers: [['content-type', 'text/plain']], body });
(Javy.writeSync ?? Javy.IO.writeSync)(1, new TextEncoder().encode(resp + "\n"));
