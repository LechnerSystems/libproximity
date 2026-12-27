// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Smoke test for both JavaScript packages, which share one API:
//   node bindings/js-smoke.cjs <path to the built Node.js or wasm package>
const assert = require('node:assert/strict');
const { createHmac } = require('node:crypto');
const fs = require('node:fs');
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

// The version of the C ABI, in both packages.
assert.equal(lp.abiVersion(), 2);

// Layer 1
const vienna = lp.gridSnap(48.2082, 16.3738);
const graz = lp.gridSnap(47.0707, 15.4395, 10000);
assert.equal(vienna, '33UXP04');
assert.equal(lp.bandsBetween([10000, 25000, 50000, 100000], vienna, graz), 4);
assert.equal(code(() => lp.gridSnap(91, 0)), 1);
const center = lp.cellCenter(vienna);
assert.ok(Math.abs(center.lat - 48.249511414) < 1e-8 && Math.abs(center.lng - 16.414441404) < 1e-8);
const corners = lp.cellCorners(vienna);
assert.equal(corners.length, 4);
assert.ok(corners[0].lat < center.lat && corners[0].lng < center.lng);
assert.ok(corners[2].lat > center.lat && corners[2].lng > center.lng);
const snapped = lp.gridSnapCenter(48.2082, 16.3738);
assert.deepEqual([snapped.cellRef, snapped.lat, snapped.lng], [vienna, center.lat, center.lng]);
assert.equal(lp.gridSnapCenter(48.2082, 16.3738, 1000).cellRef.length, 9);
assert.equal(code(() => lp.gridSnapCenter(91, 0)), 1);
assert.equal(code(() => lp.cellCenter('Vienna')), 3);
assert.equal(code(() => lp.cellCorners('Vienna')), 3);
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
// Squares next to a zone boundary or a grid line, computed outside the library. Here the last digit of the sin, cos
// and atan2 of this platform, or of the ones in the WebAssembly module, could decide.
const boundaries = JSON.parse(fs.readFileSync(path.join(__dirname, '../test-vectors/v2/boundaries.json'), 'utf8'));
for (const { position, precision_m: precision, reference, kind } of boundaries.grid) {
    assert.equal(lp.gridSnap(Number(position.lat), Number(position.lng), precision), reference, `${kind} ${position.lat} ${position.lng}`);
}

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
// Within the cold start a new account gets degraded answers.
assert.equal(lp.limitsCheckQuery({ ...config, coldStartS: 3600 }, first.state, new Uint8Array(16), 1700000100n).decision, lp.Decision.Degrade);
assert.equal(code(() => lp.limitsCheckQuery({ ...config, coldStartS: -1 }, first.state, new Uint8Array(16), 1700000100n)), 2);

// Layer 3 is in the Node.js package only. The browser package is built without it.
if (typeof lp.identityGenerate !== 'function') {
    // The browser package reads the config as an object, not a typed struct: a threshold that is not a
    // number is refused and does not read as 0 (which would turn the cold start off).
    // The same holds for plain numeric parameters: null does not read as 0 and "10000" not as 10000.
    assert.equal(code(() => lp.gridSnap(48.2082, 16.3738, '10000')), 2);
    assert.equal(code(() => lp.gridSnap(null, 16.3738)), 2);
    // An optional parameter left out, as undefined or null, takes the default.
    assert.equal(lp.gridSnap(48.2082, 16.3738, null), vienna);
    assert.equal(lp.gridSnap(48.2082, 16.3738, undefined), vienna);
    assert.equal(code(() => lp.gridSnapSticky(10000, new Uint8Array(), 48.2082, 16.3738, null, 1700000000n, 600)), 2);
    assert.equal(code(() => lp.gridSnapSticky(10000, new Uint8Array(), 48.2082, 16.3738, 200, 1700000000n, '600')), 2);
    assert.equal(code(() => lp.bandsBetween([10000, '25000'], vienna, graz)), 2);
    assert.equal(code(() => lp.bandsBetween('10000', vienna, graz)), 2);
    for (const bad of ['3600', null, true, {}, NaN]) {
        assert.equal(code(() => lp.limitsCheckQuery({ ...config, coldStartS: bad }, first.state, new Uint8Array(16), 1700000100n)), 2);
        assert.equal(code(() => lp.limitsCheckMove({ ...config, maxSpeedMS: bad }, new Uint8Array(), sticky.bytes, 0n)), 2);
    }
    assert.equal(lp.petChains, undefined);
    console.log('ok (layers 1 and 2)');
    process.exit(0);
}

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
const [aPrint, bPrint] = [lp.identityFingerprint(a.id), lp.identityFingerprint(b.id)];
assert.equal(aPrint.length, 48);
assert.notDeepEqual(Buffer.from(aPrint), Buffer.from(bPrint));
assert.match(lp.identitySafetyNumber(a.id, b.id), /^[0-9]{60}$/);
const aDigits = lp.identityOwnDigits(a.id);
assert.match(aDigits, /^[0-9]{30}$/);
assert.deepEqual(Buffer.from(lp.identityCheckPin(null, b.id)), Buffer.from(bPrint));
assert.equal(code(() => lp.identityCheckPin(aPrint, b.id)), 14);

// A secret is an object. Its bytes leave the library only through an export.
assert.ok(a.secret instanceof lp.Secret);
const exported = a.secret.export();
const reloaded = lp.Secret.fromBytes(lp.SecretKind.Kem, exported);
assert.deepEqual(Buffer.from(exported), Buffer.alloc(exported.length));
assert.equal(code(() => lp.Secret.fromBytes(6, Buffer.alloc(32))), 2);
assert.equal(code(() => lp.identitySignBundle(reloaded, lp.kemKeypair().publicKey, now - 10n, now + 10n)), 5);

const parties = (own, peer, check, proof) => ({ ownSigned: own.signed, ownId: own.id, peer: { check, identityKey: peer.id, proof }, peerSigned: peer.signed });
assert.equal(code(() => lp.AkeState.start(3, a.secret, parties(a, b, lp.PeerCheck.Unverified), now)), 2);
assert.equal(code(() => lp.AkeState.start(lp.Purpose.Peer, a.secret, parties(a, b, lp.PeerCheck.Qr, aPrint), now)), 14);
// A kind that is not a whole number of its range is refused, not cut down to a variant.
for (const check of [2.9, 2 ** 32 + 2, 258, 0, 5, -1]) {
    assert.equal(code(() => lp.AkeState.start(lp.Purpose.Peer, a.secret, parties(a, b, check, bPrint), now)), 2);
}
// The two sides must name the same purpose.
const mixed = lp.AkeState.start(lp.Purpose.Peer, a.secret, parties(a, b, lp.PeerCheck.Unverified), now);
assert.equal(code(() => mixed.finish(lp.AkeState.respond(lp.Purpose.Server, b.secret, parties(b, a, lp.PeerCheck.Unverified), mixed.message, now).message)), 7);

// A scans B's QR code, B types A's digits.
const aState = lp.AkeState.start(lp.Purpose.Peer, reloaded, parties(a, b, lp.PeerCheck.Qr, bPrint), now);
const bState = lp.AkeState.respond(lp.Purpose.Peer, b.secret, parties(b, a, lp.PeerCheck.Digits, Buffer.from(aDigits)), aState.message, now);
// A call for the other role leaves the state as it was.
assert.equal(code(() => bState.finish(bState.message)), 3);
const finished = aState.finish(bState.message);
const bPair = bState.confirm(finished.confirmMessage);
assert.ok(finished.pairKey instanceof lp.Secret);
assert.equal(finished.pairId.length, 16);
assert.deepEqual(Buffer.from(finished.pairId), Buffer.from(bPair.pairId));
assert.equal(code(() => aState.finish(bState.message)), 3);

// Server keys. A real one comes from a key exchange of purpose Server; fixed bytes stand in for it here.
// A real k_C comes from a key exchange of purpose Server and names the identity it authenticated.
const serverKey = (fill, peer) => lp.petServerKeyNew(lp.Secret.fromBytes(lp.SecretKind.ServerExchangeKey, Buffer.concat([Buffer.from([4, 0x19, 2, 0, 1]), Buffer.alloc(32, fill), Buffer.from(peer)])), Number(now / 86400n));
const [aSrv, bSrv] = [serverKey(1, aPrint), serverKey(2, bPrint)];
assert.equal(aSrv.serverKeyDay(), Number(now / 86400n));
assert.deepEqual(Buffer.from(aSrv.serverKeyPeer()), Buffer.from(aPrint));
assert.equal(code(() => aSrv.advanceServerKey(now, 3601)), 2);

// Both register the pair. The server binds it once both identities sent the same registration.
const fromA = lp.petRegistration(aSrv, a.id, b.id, aState.message, bState.message);
const fromB = lp.petRegistration(bSrv, a.id, b.id, aState.message, bState.message);
assert.deepEqual(Buffer.from(lp.petRegistrationPairId(fromA)), Buffer.from(finished.pairId));
assert.equal(lp.petServerRegister(aSrv, fromA, now, null, false), null);
assert.equal(code(() => lp.petServerRegister(aSrv, fromB, now, null, false)), 15);
const binding = lp.petServerRegister(bSrv, fromB, now, { message: fromA, senderFingerprint: aPrint }, false);
assert.deepEqual(Buffer.from(binding.initiator), Buffer.from(aPrint));
assert.deepEqual(Buffer.from(binding.responder), Buffer.from(bPrint));
// A pair key from an existing channel: A drew it, so A is the initiator, and the claim names A first.
const channelKey = lp.Secret.fromChannel(Buffer.alloc(32, 9), true);
const claim = lp.petClaim(aSrv, a.id, b.id, channelKey, Buffer.alloc(16, 3));
assert.deepEqual(Buffer.from(lp.petClaimPairId(claim)), Buffer.alloc(16, 3));
// The server binds the claim once both identities sent it.
const claimB = lp.petClaim(bSrv, a.id, b.id, channelKey, Buffer.alloc(16, 3));
assert.equal(lp.petServerClaim(aSrv, claim, now, null, false), null);
const claimed = lp.petServerClaim(bSrv, claimB, now, { message: claim, senderFingerprint: aPrint }, false);
assert.deepEqual(Buffer.from(claimed.pairId), Buffer.alloc(16, 3));
assert.deepEqual(Buffer.from(claimed.initiator), Buffer.from(aPrint));
assert.deepEqual(Buffer.from(claimed.responder), Buffer.from(bPrint));

// A started the exchange, so B responds in direction 1 and A asks in it. Each side gets the chain in which it
// responds first.
const end = now + 86400n;
const pet = { sideM: 4000, radiusM: 1000, marginM: 500, slotS: 60, canaries: 0, notAfterUnixS: end, minIntervalS: 300, allowUnverified: false };
pet.canaries = lp.petMaxCandidates(pet);
// A setting outside the range of its parameter is refused, and so is a chain that has ended. Both leave the
// pair key in its object.
assert.equal(code(() => lp.petChains(finished.pairKey, finished.pairId, { ...pet, sideM: 2 ** 32 + 4000 }, now)), 2);
assert.equal(code(() => lp.petChains(finished.pairKey, finished.pairId, { ...pet, notAfterUnixS: now }, now)), 2);
const [, aChain] = lp.petChains(finished.pairKey, finished.pairId, pet, now);
const [bChain] = lp.petChains(bPair.pairKey, bPair.pairId, pet, now);
assert.equal(code(() => finished.pairKey.export()), 3);
const status = aChain.status();
assert.equal(status.direction, 1);
assert.equal(status.entries, 2 * pet.canaries);
assert.ok(status.peerVerified && !status.tampered);
const here = { lat: 48.2082, lng: 16.3738 };
const near = { lat: 48.2100, lng: 16.3770 };
const farAway = { lat: 47.0707, lng: 15.4395 };
assert.equal(code(() => bChain.responderBatch(a.secret, here, now)), 5);
let state = new Uint8Array();
bChain.advance(1n);
// A chain keeps its role: B's responding chain does not ask.
assert.equal(code(() => bChain.initiatorBatch(bSrv, here, now)), 2);
let t = now;
for (const [position, expected] of [[near, true], [farAway, false]]) {
    t += 300n;
    const fromB = bChain.responderBatch(bSrv, here, t);
    const forged = Buffer.from(fromB);
    forged[forged.length - 1] ^= 1;
    assert.equal(code(() => lp.petServerStore(bSrv, state, forged, t)), 15);
    state = lp.petServerStore(bSrv, state, fromB, t);
    for (const counter of lp.petServerPending(state)) {
        aChain.advance(counter);
        const answer = lp.petServerEval(aSrv, state, aChain.initiatorBatch(aSrv, position, t), t, 600);
        state = answer.state;
        assert.equal(aChain.finish(answer.batch), expected);
    }
}
assert.equal(code(() => bChain.responderBatch(bSrv, here, t + 59n)), 13);
assert.equal(code(() => bChain.responderBatch(bSrv, here, end + 1n)), 11);
assert.equal(lp.petServerRevision(state), 4n);
assert.equal(lp.petServerRevision(new Uint8Array()), 0n);

// A server that changes every entry of its answer is caught by the canaries.
state = lp.petServerStore(bSrv, state, bChain.responderBatch(bSrv, null, t + 300n), t + 300n);
aChain.advance(3n);
const changed = Buffer.from(lp.petServerEval(aSrv, state, aChain.initiatorBatch(aSrv, here, t + 300n), t + 300n, 600).batch);
for (let i = 28 + 4; i < changed.length; i += 5) changed[i] ^= 1;
const restored = lp.Chain.fromBytes(aChain.export());
assert.equal(code(() => aChain.finish(changed)), 16);
assert.ok(aChain.status().tampered);
assert.equal(code(() => aChain.advance(4n)), 16);
assert.equal(code(() => restored.finish(changed)), 16);
assert.equal(code(() => lp.releaseVerify(new Uint8Array(4), Uint8Array.of(2, 1, 0x0a), a.id)), 3);

// The id of a signed bundle leaves out the signatures.
assert.equal(lp.identityBundleId(a.signed).length, 48);
assert.notEqual(code(() => lp.identityBundleId(a.signed.subarray(1))), 0);

// The client runs both directions on a fixed schedule. Two clients from a key of another channel: x drew it, so x
// responds in direction 0 and asks in direction 1.
const open = { ...pet, allowUnverified: true };
const newClient = (drew, srv) => {
    const [respond, ask] = lp.petChains(lp.Secret.fromChannel(Buffer.alloc(32, 5), drew), Buffer.alloc(16), open, now);
    assert.equal(code(() => lp.Client.create(respond, respond, srv)), 3);
    assert.equal(code(() => lp.Client.create(ask, respond, srv)), 2);
    return lp.Client.create(respond, ask, srv);
};
const [x, y] = [newClient(true, aSrv), newClient(false, bSrv)];
const slot = (i) => (now / 300n + 1n + i) * 300n + 7n;
const states = [new Uint8Array(), new Uint8Array()];
const results = [];
for (const i of [0n, 1n]) {
    const [fromX, fromY] = [x.tick(here, slot(i)), y.tick(near, slot(i))];
    assert.equal(fromX.responder.length, fromY.responder.length);
    assert.equal(fromX.candidatesDropped, false);
    states[0] = lp.petServerStore(aSrv, states[0], fromX.responder, slot(i));
    states[1] = lp.petServerStore(bSrv, states[1], fromY.responder, slot(i));
    // The first slot has no batch of the peer to ask about.
    if (i > 0n) {
        const answer = lp.petServerEval(aSrv, states[1], fromX.initiator, slot(i) + 1n, 600);
        states[1] = answer.state;
        results.push(x.process(answer.batch));
    }
}
assert.deepEqual(results, [true]);
assert.equal(code(() => x.tick(null, slot(1n) + 1n)), 13);
assert.equal(x.nextTickUnixS(), slot(2n) - 7n);
assert.equal(x.tampered(), false);
const storedClient = x.export();
assert.equal(storedClient.length, 309);
const restoredClient = lp.Client.fromBytes(storedClient);
assert.deepEqual(Buffer.from(restoredClient.export()), Buffer.from(storedClient));
// A renewal keeps the schedule and uses up the old client.
const renewed = restoredClient.renew(lp.Secret.fromChannel(Buffer.alloc(32, 6), true), Buffer.alloc(16), open, slot(1n) + 9n);
assert.equal(renewed.nextTickUnixS(), slot(2n) - 7n);
renewed.tick(null, slot(2n));
assert.equal(code(() => restoredClient.tick(null, slot(2n))), 11);

// Cells and candidate sets next to a boundary (test-vectors/v2/boundaries.json). The export of the responding chain
// holds B's cell. A's batch holds the candidates under the masks of the run, HMAC-SHA-256 with the chain key.
const edgeChains = (sideM, radiusM, marginM, drew) => {
    const settings = { ...open, sideM, radiusM, marginM, canaries: 7 };
    const chains = lp.petChains(lp.Secret.fromChannel(Buffer.alloc(32, 5), drew), Buffer.alloc(16), settings, now);
    chains.forEach((chain) => chain.advance(1n));
    return chains;
};
const at = (position) => ({ lat: Number(position.lat), lng: Number(position.lng) });
for (const { position, side_m: sideM, cell, kind } of boundaries.cells) {
    const [respond] = edgeChains(sideM, 1000, 100, true);
    respond.responderBatch(bSrv, at(position), now);
    assert.equal(Buffer.from(respond.export()).readUInt32BE(57), cell, `${kind} ${sideM} ${position.lat} ${position.lng}`);
}
for (const { position, side_m: sideM, radius_m: radiusM, margin_m: marginM, cells, kind } of boundaries.candidates) {
    const [, ask] = edgeChains(sideM, radiusM, marginM, false);
    const chainKey = Buffer.from(ask.export()).subarray(-32);
    const batch = Buffer.from(ask.initiatorBatch(aSrv, at(position), now));
    const found = [];
    for (let i = 0; i < batch[31]; i++) {
        const h = createHmac('sha256', chainKey).update('libproximity/v5/pet').update(batch.subarray(2, 27)).update(Buffer.of(i)).digest();
        const p = 2n ** 32n + 15n;
        const value = (BigInt(batch.readUIntBE(32 + 5 * i, 5)) + p - BigInt(`0x${h.toString('hex', 0, 16)}`) % p) % p;
        // Padding and canaries lie above every cell number.
        if (value < 180n << 24n) found.push(Number(value));
    }
    assert.deepEqual(found.sort((x, y) => x - y), cells, `${kind} ${sideM} ${position.lat} ${position.lng}`);
}

console.log('ok');

