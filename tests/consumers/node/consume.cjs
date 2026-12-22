// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Loads the installed npm package of the Node.js addon by its name, as an app does, and runs one call per layer.
const assert = require('node:assert/strict');
const lp = require('@lechnersystems/libproximity');

assert.equal(lp.gridSnap(48.2082, 16.3738), '33UXP04');
const pair = lp.identityGenerate();
assert.match(lp.identityOwnDigits(pair.publicKey), /^[0-9]{30}$/);
assert.ok(pair.secretKey instanceof lp.Secret);
console.log('ok', process.platform, process.arch, process.version);