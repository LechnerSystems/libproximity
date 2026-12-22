// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Loads the files of the browser package (wasm-pack --target web) in Node.js: the glue code as an ES module and
// the WebAssembly module through the synchronous initializer, which takes the bytes the browser would fetch.
//   node web-consume.mjs <folder of the built package>
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const folder = resolve(process.argv[2]);
const lp = await import(pathToFileURL(join(folder, 'libproximity_wasm.js')).href);
lp.initSync({ module: readFileSync(join(folder, 'libproximity_wasm_bg.wasm')) });

const a = lp.gridSnap(48.2082, 16.3738);
const b = lp.gridSnap(47.0707, 15.4395);
assert.equal(a, '33UXP04');
assert.equal(lp.bandsBetween([10000, 25000, 50000, 100000], a, b), 4);
// A parameter that is not a number is refused, and does not read as 0.
const failure = (() => { try { lp.gridSnap(null, 16.3738); } catch (error) { return error; } })();
assert.ok(failure instanceof Error && failure.code === 2);
console.log('ok');