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
const sticky = lp.gridSnapSticky(10000, vienna, 48.2082, 16.3738, 200, 0n, 1700000000n, 600);
assert.deepEqual([sticky.cellRef, sticky.slot], [vienna, 1700000000n / 600n]);

// Layer 2
const config = { maxSpeedMS: 70, lockoutS: 3600, maxCellsPerHour: 6, maxQueryCellsPerTarget: 3, queryWindowS: 86400, maxAccountsPerOrigin: 2, sybilWindowS: 86400 };
const first = lp.limitsCheckMove(config, new Uint8Array(), vienna, 1700000000n);
assert.equal(first.decision, lp.Decision.Allow);
assert.equal(lp.limitsCheckMove(config, first.state, graz, 1700000060n).decision, lp.Decision.Deny);
assert.equal(code(() => lp.limitsCheckMove({ ...config, lockoutS: 0 }, new Uint8Array(), vienna, 0n)), 2);
assert.equal(lp.limitsCheckQuery(config, first.state, new Uint8Array(16), vienna, 1700000100n).decision, lp.Decision.Allow);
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
assert.notDeepEqual(Buffer.from(lp.identityFingerprint(a.id)), Buffer.from(lp.identityFingerprint(b.id)));

const parties = (own, peer) => ({ ownSecret: own.secret, ownSigned: own.signed, ownId: own.id, peerId: peer.id, peerSigned: peer.signed });
const aState = lp.AkeState.start(parties(a, b), now);
const bState = lp.AkeState.respond(parties(b, a), aState.message, now);
const finished = aState.finish(bState.message);
const bPair = bState.confirm(finished.confirmMessage);
const bKey = bPair.pairKey;
assert.deepEqual(Buffer.from(finished.pairKey), Buffer.from(bKey));
assert.equal(finished.pairId.length, 16);
assert.deepEqual(Buffer.from(finished.pairId), Buffer.from(bPair.pairId));
assert.equal(code(() => aState.finish(bState.message)), 3);

const aKey = finished.pairKey;
const [aChain] = lp.petChains(aKey, finished.pairId);
const [bChain] = lp.petChains(bKey, bPair.pairId);
assert.deepEqual(Buffer.from(aKey), Buffer.alloc(32));
const serverKey = new Uint8Array(32).fill(5);
const here = lp.petCell(0, 1000, 48.2082, 16.3738);
const elsewhere = lp.petCell(0, 1000, 48.3, 16.5);
let state = new Uint8Array();
for (const [counter, cell, expected] of [[1n, here, true], [2n, elsewhere, false]]) {
    aChain.advance(counter);
    bChain.advance(counter);
    state = lp.petServerStore(state, bChain.responderMsg(serverKey, 0, here));
    const answer = lp.petServerEval(serverKey, state, aChain.initiatorMsg(0, cell));
    state = answer.state;
    assert.equal(aChain.finish(0, answer.message), expected);
}
assert.equal(code(() => aChain.initiatorMsg(0, here)), 8);
assert.equal(code(() => aChain.advance(2n)), 8);
const restored = lp.Chain.fromBytes(aChain.export());
assert.equal(code(() => restored.initiatorMsg(0, here)), 8);
restored.advance(3n);
aChain.advance(3n);
assert.deepEqual(Buffer.from(restored.initiatorMsg(0, here)), Buffer.from(aChain.initiatorMsg(0, here)));
assert.equal(code(() => lp.releaseVerify(new Uint8Array(4), Uint8Array.of(1, 1, 0x0a), a.id)), 3);

console.log('ok');
