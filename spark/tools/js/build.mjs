// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
// Build a Spark JS component (docs/COMPONENTS.md):
//   node tools/js/build.mjs <entry.js> <out.wasm> [--aot]
// 1. A generated entry imports the customer's module and registers it with `serve()` (sdk/js).
// 2. esbuild bundles it into one ES module; `uno:spark/*` and `wasi:*` stay imports.
// 3. componentize-js (StarlingMonkey) evaluates the bundle at build time (Wizer snapshot) and
//    produces a component for the world `uno:spark/spark`.
//    `--aot`: StarlingMonkey's interpreter specialized for this code by weval (vendor/weval,
//    pinned in SETUP.md): bigger artifact, faster JS.
// The AOT step (`wasmtime compile`, same flags as the cell's engine) is in the Makefile.
// Everything runs on the build machine; nothing here is ever loaded into a cell.
//
// Shared runtime (docs/SHARED_RUNTIME.md), one engine for every JS app of a system:
//   node tools/js/build.mjs --runtime <out.wasm>       the engine: StarlingMonkey + SDK + loader
//                                                     (tools/js/runtime.js), world spark-shared
//   node tools/js/build.mjs --shared <entry.js> <out.js>  the app: one CommonJS file (`app.js` of
//                                                     its deploy bundle), `spark` left to the engine

import { componentize } from '@bytecodealliance/componentize-js';
import { build } from 'esbuild';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..', '..');
const args = process.argv.slice(2);
const aot = args.includes('--aot');
const mode = args.includes('--runtime') ? 'runtime' : args.includes('--shared') ? 'shared' : 'app';
const pos = args.filter((a) => !a.startsWith('--'));
if (mode === 'runtime') pos.unshift(join(here, 'runtime.js'));
const [entryArg, outArg] = pos;
if (!entryArg || !outArg) {
  console.error('usage: node tools/js/build.mjs <entry.js> <out.wasm> [--aot] | --runtime <out.wasm> | --shared <entry.js> <out.js>');
  process.exit(2);
}
// Never let componentize-js download weval itself: only the pinned, checksum-verified binary.
// (SPARK_WEVAL: scripts/host.sh, set by the Makefile; the default is the macOS one.)
const wevalBin = process.env.SPARK_WEVAL || join(root, 'vendor/weval/weval-v0.5.0-aarch64-macos/weval');
const entry = resolve(entryArg);
const out = resolve(outArg);
const dir = await mkdtemp(join(tmpdir(), 'spark-js-'));
// esbuild names every module in a comment by its path from absWorkingDir: from the tree's root, the
// same text wherever the tree is checked out (else the build's directory shows in the artifact).
const common = {
  absWorkingDir: root,
  bundle: true,
  platform: 'neutral',
  target: 'es2022',
  mainFields: ['module', 'main'],
  conditions: ['workerd', 'worker', 'browser'],
  logLevel: 'warning',
};
try {
  if (mode === 'shared') {
    // The app alone: no engine, no SDK (the engine has both). CommonJS so the loader can
    // evaluate it with `new Function` and hand it `spark` through `require`.
    // The app's modules are named from its own directory (a build directory of a random name).
    await build({ ...common, absWorkingDir: dirname(entry), entryPoints: [entry], outfile: out, format: 'cjs', external: ['spark', 'uno:spark/*', 'wasi:*'] });
    console.log(`${out}: shared-runtime app`);
  } else {
  const main = join(dir, 'main.js');
  if (mode === 'runtime') {
    await writeFile(main, `export { loader } from ${JSON.stringify(entry)};\n`);
  } else await writeFile(
    main,
    `import * as user from ${JSON.stringify(entry)};\nimport { serve } from ${JSON.stringify(join(root, 'sdk/js/spark.js'))};\nserve(user);\n`,
  );
  const bundle = join(dir, 'bundle.js');
  await build({
    entryPoints: [main],
    outfile: bundle,
    absWorkingDir: root,
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    target: 'es2022',
    external: ['uno:spark/*', 'wasi:*'],
    // `spark` = the SDK, so customer code can `import { env, SparkError } from 'spark'`.
    alias: { spark: join(root, 'sdk/js/spark.js') },
    mainFields: ['module', 'main'],
    conditions: ['workerd', 'worker', 'browser'],
    logLevel: 'warning',
  });
  const { component } = await componentize({
    sourcePath: bundle,
    witPath: join(root, 'wit'),
    worldName: mode === 'runtime' ? 'spark-shared' : 'spark',
    ...(aot ? { enableAot: true, wevalBin } : {}),
  });
  await writeFile(out, component);
  console.log(`${out}: ${component.length} bytes`);
  }
} finally {
  await rm(dir, { recursive: true, force: true });
}
