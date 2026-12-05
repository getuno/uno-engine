// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
// Loads the uno-policy wasm module (crates/uno-policy/src/module.rs, ABI 1) in Node's WASI and
// runs wire-v2 calls through it — a stand-in for the guardian PD's Wasmtime host.
//
//   cargo rustc -p uno-policy --release --target wasm32-wasip1 --features module --crate-type cdylib
//   node scripts/fnd-policy-wasm-check.mjs <uno_policy.wasm> <root pubkey hex> <ticket> <cedar file>
//
// Prints one line per check; exit code 0 = all passed.
import { readFileSync } from 'node:fs';
import { WASI } from 'node:wasi';

const [wasmPath, pubkey, ticket, cedarPath] = process.argv.slice(2);
if (!cedarPath) {
  console.error('usage: node fnd-policy-wasm-check.mjs <wasm> <pubkey hex> <ticket> <cedar file>');
  process.exit(2);
}
const wasi = new WASI({ version: 'preview1', args: [], env: {} });
const { instance } = await WebAssembly.instantiate(readFileSync(wasmPath), { wasi_snapshot_preview1: wasi.wasiImport });
wasi.initialize(instance);
const x = instance.exports;
const enc = new TextEncoder();
const dec = new TextDecoder();

function put(bytes) {
  const p = x.uno_policy_alloc(bytes.length);
  new Uint8Array(x.memory.buffer, p, bytes.length).set(bytes);
  return p;
}
function call(msg) {
  const b = enc.encode(JSON.stringify({ v: 2, ...msg }));
  const p = put(b);
  const r = x.uno_policy_call(p, b.length);
  x.uno_policy_free(p, b.length);
  if (r === 0n) throw new Error('not initialised');
  const rp = Number(r >> 32n), rl = Number(r & 0xffffffffn);
  const out = JSON.parse(dec.decode(new Uint8Array(x.memory.buffer, rp, rl)));
  x.uno_policy_free(rp, rl);
  return out;
}

let fails = 0;
const check = (label, ok, got) => {
  console.log(`  ${ok ? 'ok  ' : 'FAIL'} ${label}${ok ? '' : ' — got ' + JSON.stringify(got)}`);
  if (!ok) fails++;
};

check('abi 1', x.uno_policy_abi() === 1);
const kb = enc.encode(pubkey);
const kp = put(kb);
check('init with the root key', x.uno_policy_init(kp, kb.length) === 0);
x.uno_policy_free(kp, kb.length);

const now = Math.floor(Date.now() / 1000);
let r = call({ m: 'verify_ticket', ticket, check: { now_s: now, operation: 'read', space: 'tracker:acme' } });
check('verify_ticket: bob reads tracker:acme', r.r === 'ticket' && r.ticket.user === 'bob', r);
r = call({ m: 'verify_ticket', ticket, check: { now_s: now, operation: 'read', space: 'bank:main' } });
check('verify_ticket: another space is wrong_space', r.r === 'ticket_error' && r.error === 'WrongSpace', r);
r = call({ m: 'attenuate', ticket, read_only: true, until_s: now + 60 });
check('attenuate (needs WASI random)', r.r === 'token' && r.token.length > ticket.length, r);
const ro = r.token;
r = call({ m: 'verify_ticket', ticket: ro, check: { now_s: now, operation: 'op', space: 'tracker:acme' } });
check('the attenuated ticket cannot op', r.r === 'ticket_error' && r.error.Denied !== undefined, r);

const policy = readFileSync(cedarPath, 'utf8');
r = call({ m: 'compile', policy });
check('compile tracker.cedar → its id', r.r === 'compiled' && /^[0-9a-f]{64}$/.test(r.id), r);
const pid = r.id;
r = call({ m: 'authorize', policy: '00'.repeat(32), principal: {}, action: 'read', table: 't', id: '1', row: null, context: {} });
check('an id never compiled → unknown_policy', r.r === 'unknown_policy', r);
r = call({ m: 'compile', policy: 'permit(principal, action, resource) when {' });
check('compile a broken policy → policy_error', r.r === 'policy_error', r);
const bob = { id: 'bob', role: 'member', projects: ['P1'] };
const t1 = { project: 'P1', assignee: 'bob', status: 'todo' };
const t3 = { project: 'P2', assignee: 'alice', status: 'todo' };
r = call({ m: 'authorize', policy: pid, principal: bob, action: 'op:set_status', table: 'tasks', id: 'T-1', row: t1, context: { args: {} } });
check('authorize: bob sets his task', r.r === 'allow' && r.allow === true, r);
r = call({ m: 'authorize', policy: pid, principal: bob, action: 'op:set_status', table: 'tasks', id: 'T-3', row: t3, context: { args: {} } });
check('authorize: not alice\'s task', r.r === 'allow' && r.allow === false, r);
r = call({ m: 'filter_rows', policy: pid, principal: bob, action: 'read', table: 'tasks', rows: [['T-1', t1], ['T-3', t3]] });
check('filter_rows: bob sees P1 only', JSON.stringify(r.mask) === '[true,false]', r);
r = call({ v: 1, m: 'compile', policy });
check('wire v1 is refused', r.r === 'bad_call', r);

// Rough cost of a call through the module (JSON in, JSON out).
const N = 2000;
let t = process.hrtime.bigint();
for (let i = 0; i < N; i++) call({ m: 'authorize', policy: pid, principal: bob, action: 'read', table: 'tasks', id: 'T-1', row: t1, context: {} });
const authUs = Number(process.hrtime.bigint() - t) / N / 1000;
t = process.hrtime.bigint();
for (let i = 0; i < N / 10; i++) call({ m: 'verify_ticket', ticket, check: { now_s: now, operation: 'read', space: 'tracker:acme' } });
const verUs = Number(process.hrtime.bigint() - t) / (N / 10) / 1000;
console.log(`  authorize ${authUs.toFixed(1)} µs/call, verify_ticket ${verUs.toFixed(1)} µs/call (Node/V8, not Wasmtime)`);
console.log(fails ? `${fails} FAILED` : 'all passed');
process.exit(fails ? 1 : 0);
