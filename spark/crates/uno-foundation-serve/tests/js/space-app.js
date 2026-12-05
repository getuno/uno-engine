// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
// Test app for tests/space_cell.rs: the JS SDK's spaces (`env.space`, `env.SPACE`, `SpaceError`).
// Built with `node tools/js/build.mjs crates/uno-foundation-serve/tests/js/space-app.js <out.wasm>`.
import { SpaceError, SparkError } from 'spark';

async function attempt(f) {
  try {
    return { ok: await f() };
  } catch (e) {
    if (e instanceof SpaceError) return { refused: e.code, status: e.status };
    if (e instanceof SparkError) return { err: e.code };
    return { threw: String(e) };
  }
}

export default {
  async fetch(request, env) {
    const bank = env.space('bank:main');
    const out = {};
    out.mine = await attempt(() => bank.query({ table: 'accounts' }));
    out.pay = await attempt(() => bank.op('transfer', { from: 'alice', to: 'bob', amount: 7 }, { id: 'js-1' }));
    out.again = await attempt(() => bank.op('transfer', { from: 'alice', to: 'bob', amount: 7 }, { id: 'js-1' }));
    out.head = await attempt(() => env.SPACE.head('bank:main'));
    out.overdraft = await attempt(() => bank.op('transfer', { from: 'alice', to: 'bob', amount: 999999 }, { id: 'js-2' }));
    out.outside = await attempt(() => env.space('shop:main').query({ table: 'x' }));
    return Response.json(out);
  },
};
