// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Smoke test for both JavaScript packages, which share one API:
//   node bindings/js-smoke.cjs <path to the built Node.js or wasm package>
const assert = require('node:assert/strict');
const path = require('node:path');

const lp = require(path.resolve(process.argv[2]));
const code = (fn) => {
    try {
        fn();
    } catch (error) {
        assert.ok(error instanceof Error);
        return error.code;
    }
    return 0;
};

// Layer 1
const vienna = lp.gridSnap(48.2082, 16.3738);
const graz = lp.gridSnap(47.0707, 15.4395, 10000);
assert.equal(vienna, '33UXP04');
assert.equal(lp.bandsBetween([10000, 25000, 50000, 100000], vienna, graz), 4);
assert.equal(code(() => lp.gridSnap(91, 0)), 1);
assert.equal(code(() => lp.bandsBetween([25000, 10000], vienna, graz)), 2);
const sticky = lp.gridSnapSticky(10000, new Uint8Array(), 48.2082, 16.3738, 200, 1700000000n, 600);
assert.equal(sticky.cellRef, vienna);
// In the same slot the cell stays, even far away.
assert.equal(lp.gridSnapSticky(10000, sticky.bytes, 47.0707, 15.4395, 200, 1700000060n, 600).cellRef, vienna);
const stickyGraz = lp.gridSnapSticky(10000, new Uint8Array(), 47.0707, 15.4395, 200, 1700000060n, 600);
// A number outside the range of its parameter is refused. JavaScript would wrap it or cut off the fraction.
assert.equal(code(() => lp.gridSnap(48.2082, 16.3738, 2 ** 32 + 10000)), 2);
assert.equal(code(() => lp.gridSnap(48.2082, 16.3738, 1000.9)), 2);
assert.equal(code(() => lp.gridSnap(48.2082, 16.3738, -4294966296)), 2);
assert.equal(code(() => lp.gridSnapSticky(10000, new Uint8Array(), 48.2082, 16.3738, -1, 1700000000n, 600)), 2);
assert.equal(code(() => lp.gridSnapSticky(10000, new Uint8Array(), 48.2082, 16.3738, 200, -1n, 600)), 2);
assert.equal(code(() => lp.bandsBetween([10000, 2 ** 32 + 25000], vienna, graz)), 2);

// Layer 2
const config = { maxSpeedMS: 70, lockoutS: 3600, maxCellsPerHour: 6, maxQueryCellsPerTarget: 3, queryWindowS: 86400, maxAccountsPerOrigin: 2, sybilWindowS: 86400 };
assert.equal(lp.limitsCheckQuery(config, new Uint8Array(), new Uint8Array(16), 0n).decision, lp.Decision.Deny);
// A bare cell reference is refused (UnsupportedVersion).
assert.equal(code(() => lp.limitsCheckMove(config, new Uint8Array(), new TextEncoder().encode(vienna), 0n)), 4);
const first = lp.limitsCheckMove(config, new Uint8Array(), sticky.bytes, 1700000000n);
assert.equal(first.decision, lp.Decision.Allow);
assert.equal(lp.limitsCheckMove(config, first.state, stickyGraz.bytes, 1700000060n).decision, lp.Decision.Deny);
assert.equal(code(() => lp.limitsCheckMove({ ...config, lockoutS: 0 }, new Uint8Array(), sticky.bytes, 0n)), 2);
assert.equal(code(() => lp.limitsCheckMove({ ...config, maxSpeedMS: -1 }, new Uint8Array(), sticky.bytes, 0n)), 2);
assert.equal(code(() => lp.limitsCheckMove({ ...config, maxSpeedMS: 70.5 }, new Uint8Array(), sticky.bytes, 0n)), 2);
assert.equal(lp.limitsCheckQuery(config, first.state, new Uint8Array(16), 1700000100n).decision, lp.Decision.Allow);
assert.equal(lp.limitsCheckSybil(config, new Uint8Array(), new Uint8Array(16), 1700000000n).signal, false);

// Layer 3
const now = 1700000000n;
const side = () => {
    const id = lp.identityGenerate();
    const kem = lp.kemKeypair();
    return { id: id.publicKey, secret: kem.secretKey, signed: lp.identitySignBundle(id.secretKey, kem.publicKey, now - 10n, now + 10n) };
};
const [a, b] = [side(), side()];
lp.identityVerifyBundle(a.id, a.signed, now);
assert.equal(code(() => lp.identityVerifyBundle(a.id, a.signed, now + 11n)), 11);
assert.equal(code(() => lp.identityVerifyBundle(b.id, a.signed, now)), 9);
assert.equal(lp.identityFingerprint(a.id).length, 48);
assert.match(lp.identitySafetyNumber(a.id, b.id), /^[0-9]{60}$/);
assert.equal(lp.identitySafetyNumber(a.id, b.id), lp.identitySafetyNumber(b.id, a.id));
assert.notDeepEqual(Buffer.from(lp.identityFingerprint(a.id)), Buffer.from(lp.identityFingerprint(b.id)));

// A secret is an object. Its bytes leave the library only through an export.
assert.ok(a.secret instanceof lp.Secret);
const exported = a.secret.export();
const reloaded = lp.Secret.fromBytes(lp.SecretKind.Kem, exported);
assert.deepEqual(Buffer.from(exported), Buffer.alloc(exported.length));
assert.equal(code(() => lp.Secret.fromBytes(4, Buffer.alloc(32))), 2);
assert.equal(code(() => lp.identitySignBundle(reloaded, lp.kemKeypair().publicKey, now - 10n, now + 10n)), 5);

const parties = (own, peer) => ({ ownSigned: own.signed, ownId: own.id, peerId: peer.id, peerSigned: peer.signed });
assert.equal(code(() => lp.AkeState.start(3, a.secret, parties(a, b), now)), 2);
// The two sides must name the same purpose.
const mixed = lp.AkeState.start(lp.Purpose.Peer, a.secret, parties(a, b), now);
assert.equal(code(() => mixed.finish(lp.AkeState.respond(lp.Purpose.Server, b.secret, parties(b, a), mixed.message, now).message)), 7);

const aState = lp.AkeState.start(lp.Purpose.Peer, reloaded, parties(a, b), now);
const bState = lp.AkeState.respond(lp.Purpose.Peer, b.secret, parties(b, a), aState.message, now);
// A call for the other role leaves the state as it was.
assert.equal(code(() => bState.finish(bState.message)), 3);
const finished = aState.finish(bState.message);
const bPair = bState.confirm(finished.confirmMessage);
assert.ok(finished.pairKey instanceof lp.Secret);
assert.deepEqual(Buffer.from(finished.pairKey.export()), Buffer.from(bPair.pairKey.export()));
assert.equal(finished.pairId.length, 16);
assert.deepEqual(Buffer.from(finished.pairId), Buffer.from(bPair.pairId));
assert.equal(code(() => aState.finish(bState.message)), 3);

const end = now + 86400n;
// A side length outside the range of its parameter is refused, and so is a chain that has ended. Both
// leave the pair key in its object.
assert.equal(code(() => lp.petChains(finished.pairKey, finished.pairId, 2 ** 32 + 1000, end, 60, now)), 2);
assert.equal(code(() => lp.petChains(finished.pairKey, finished.pairId, 1000, now, 60, now)), 2);
const [aChain] = lp.petChains(finished.pairKey, finished.pairId, 1000, end, 60, now);
const [bChain] = lp.petChains(bPair.pairKey, bPair.pairId, 1000, end, 60, now);
// The pair key is gone from its object.
assert.equal(code(() => finished.pairKey.export()), 3);
const serverKey = lp.Secret.fromBytes(lp.SecretKind.Key, Buffer.alloc(32, 5));
const here = [48.2082, 16.3738];
const elsewhere = [48.3, 16.5];
assert.equal(code(() => bChain.responderMsg(a.secret, 0, ...here, now)), 5);
let state = new Uint8Array();
aChain.advance(1n);
bChain.advance(1n);
assert.equal(code(() => bChain.responderMsg(serverKey, 256, ...here, now)), 2);
// Each run leaves both chains at the next counter, so no further step is needed. B waits the minimum
// interval between two messages in the same grid.
let t = now;
for (const [position, expected] of [[here, true], [elsewhere, false]]) {
    t += 60n;
    state = lp.petServerStore(state, bChain.responderMsg(serverKey, 0, ...here, t), 1000n);
    const answer = lp.petServerEval(serverKey, state, aChain.initiatorMsg(0, ...position, t), 1600n, 600);
    state = answer.state;
    assert.equal(aChain.finish(0, answer.message), expected);
}
assert.equal(code(() => bChain.responderMsg(serverKey, 0, ...here, t + 59n)), 13);
assert.equal(code(() => bChain.responderMsg(serverKey, 0, ...here, end + 1n)), 11);
// Two stores and two answers. A message from B that is too old gets no answer.
assert.equal(lp.petServerRevision(state), 4n);
assert.equal(lp.petServerRevision(new Uint8Array()), 0n);
state = lp.petServerStore(state, bChain.responderMsg(serverKey, 0, ...here, t + 60n), 1000n);
const late = aChain.initiatorMsg(0, ...here, t);
assert.equal(code(() => lp.petServerEval(serverKey, state, late, 1601n, 600)), 11);
assert.equal(code(() => aChain.initiatorMsg(0, ...here, t)), 8);
assert.equal(code(() => aChain.advance(2n)), 8);
const restored = lp.Chain.fromBytes(aChain.export());
assert.equal(code(() => restored.initiatorMsg(0, ...here, t)), 8);
restored.advance(4n);
aChain.advance(4n);
assert.deepEqual(Buffer.from(restored.initiatorMsg(0, ...here, t)), Buffer.from(aChain.initiatorMsg(0, ...here, t)));
assert.equal(code(() => lp.releaseVerify(new Uint8Array(4), Uint8Array.of(1, 1, 0x0a), a.id)), 3);

console.log('ok');
