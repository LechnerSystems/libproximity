// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

using LibProximity;

static void Expect(bool condition, string what)
{
    if (!condition)
    {
        throw new InvalidOperationException($"failed: {what}");
    }
}

static ErrorCode? Code(Action action)
{
    try
    {
        action();
        return null;
    }
    catch (LibProximityException exception)
    {
        return exception.Code;
    }
}

// Layer 1: the example of the whitepaper.
var grid = Grid.Default();
var a = grid.Snap(48.2082, 16.3738);
var b = grid.Snap(47.0707, 15.4395);
var bands = new Bands(10000, 25000, 50000, 100000);
Expect(a.Reference == "33UXP04", "cell reference");
Expect(bands.Between(a, a) == new Band(0, 10000), "same cell");
Expect(bands.Between(a, b) == new Band(4, null), "beyond the largest limit");
Expect(Code(() => Grid.Mgrs(500)) == ErrorCode.InvalidConfig, "grid size");
Expect(Code(() => grid.Snap(91, 0)) == ErrorCode.InvalidCoordinate, "latitude");
Expect(Code(() => new Bands().Between(a, b)) == ErrorCode.InvalidConfig, "no limits");
Expect(Code(() => new Bands(25000, 10000).Between(a, b)) == ErrorCode.InvalidConfig, "descending limits");
// A reference with a NUL byte is refused. The C string would end there and name another cell.
Expect(Code(() => bands.Between(new Cell("33UXP04\0junk"), b)) == ErrorCode.Malformed, "NUL in a reference");
var stickyA = Grid.Mgrs(10000).SnapSticky([], 48.2082, 16.3738, 200, 1_700_000_000, 600);
var stickyB = Grid.Mgrs(10000).SnapSticky([], 47.0707, 15.4395, 200, 1_700_000_060, 600);
Expect(stickyA.Cell == a, "sticky cell");
// In the same slot the cell stays, even far away.
Expect(Grid.Mgrs(10000).SnapSticky(stickyA.Bytes, 47.0707, 15.4395, 200, 1_700_000_060, 600).Cell == a, "sticky slot");
Expect(Code(() => grid.SnapSticky("33UXP04"u8, 48.2, 16.3, 200, 0, 600)) == ErrorCode.UnsupportedVersion, "bare reference as previous cell");

// Layer 2
var config = new LimitConfig(70, 3600, 6, 3, 86_400, 2, 86_400);
Expect(Limits.CheckQuery(config, [], new byte[16], 0).Decision == Decision.Deny, "query without position");
var first = Limits.CheckMove(config, [], stickyA.Bytes, 1_700_000_000);
Expect(first.Decision == Decision.Allow, "first move");
Expect(Limits.CheckMove(config, first.State, stickyB.Bytes, 1_700_000_060).Decision == Decision.Deny, "spoofed move");
Expect(Limits.CheckQuery(config, first.State, new byte[16], 1_700_000_100).Decision == Decision.Allow, "query");
Expect(Code(() => Limits.CheckQuery(config, [], new byte[15], 0)) == ErrorCode.Malformed, "target length");
Expect(Code(() => Limits.CheckMove(config, [], "33UXP04"u8, 0)) == ErrorCode.UnsupportedVersion, "bare reference");
Expect(Code(() => Limits.CheckMove(config with { LockoutS = 0 }, [], stickyA.Bytes, 0)) == ErrorCode.InvalidConfig, "missing threshold");
Expect(!Limits.CheckSybil(config, [], new byte[16], 1_700_000_000).Signal, "sybil signal");

// Layer 3
const ulong now = 1_700_000_000;
static (byte[] Id, Secret Secret, byte[] Signed) Side()
{
    var identity = Identity.Generate();
    var kem = Kem.Keypair();
    using var identitySecret = identity.SecretKey;
    return (identity.PublicKey, kem.SecretKey, Identity.SignBundle(identitySecret, kem.PublicKey, now - 10, now + 10));
}
var (alice, bob) = (Side(), Side());
using var aliceSecret = alice.Secret;
using var bobSecret = bob.Secret;
Identity.VerifyBundle(alice.Id, alice.Signed, now);
Expect(Code(() => Identity.VerifyBundle(alice.Id, alice.Signed, now + 11)) == ErrorCode.Expired, "expired bundle");
Expect(Code(() => Identity.VerifyBundle(bob.Id, alice.Signed, now)) == ErrorCode.SignatureInvalid, "wrong identity");
Expect(Identity.Fingerprint(alice.Id).Length == 48 && !Identity.Fingerprint(alice.Id).AsSpan().SequenceEqual(Identity.Fingerprint(bob.Id)), "fingerprint");
Expect(Identity.SafetyNumber(alice.Id, bob.Id).Length == 60 && Identity.SafetyNumber(alice.Id, bob.Id) == Identity.SafetyNumber(bob.Id, alice.Id), "safety number");

// A secret is an object. Its bytes leave the library only through an export.
var exported = aliceSecret.Export();
using var reloaded = Secret.FromBytes(SecretKind.Kem, exported);
Expect(exported.All(value => value == 0), "imported bytes erased");
Expect(Code(() => Secret.FromBytes((SecretKind)257, new byte[32])) == ErrorCode.InvalidConfig, "secret kind");
Expect(Code(() => Identity.SignBundle(reloaded, alice.Signed, now - 10, now + 10)) == ErrorCode.InvalidKey, "wrong kind of secret");

AkeParties Parties(Purpose purpose, Secret secret, (byte[] Id, Secret Secret, byte[] Signed) own, (byte[] Id, Secret Secret, byte[] Signed) peer) =>
    new(purpose, secret, own.Signed, own.Id, peer.Id, peer.Signed);
Expect(Code(() => AkeState.Start(Parties((Purpose)3, aliceSecret, alice, bob), now)) == ErrorCode.InvalidConfig, "purpose");
// The two sides must name the same purpose.
using (var mixed = AkeState.Start(Parties(Purpose.Peer, aliceSecret, alice, bob), now))
using (var other = AkeState.Respond(Parties(Purpose.Server, bobSecret, bob, alice), mixed.Message, now))
{
    Expect(Code(() => mixed.Finish(other.Message)) == ErrorCode.ConfirmationFailed, "mixed purposes");
}

using var aliceState = AkeState.Start(Parties(Purpose.Peer, reloaded, alice, bob), now);
using var bobState = AkeState.Respond(Parties(Purpose.Peer, bobSecret, bob, alice), aliceState.Message, now);
// A call for the other role leaves the state as it was.
Expect(Code(() => bobState.Finish(bobState.Message)) == ErrorCode.Malformed, "wrong role");
var finished = aliceState.Finish(bobState.Message);
var bobPair = bobState.Confirm(finished.ConfirmMessage);
using var aliceKey = finished.PairKey;
using var bobKey = bobPair.PairKey;
Expect(aliceKey.Export().AsSpan().SequenceEqual(bobKey.Export()), "pair key");
Expect(finished.PairId.AsSpan().SequenceEqual(bobPair.PairId) && finished.PairId.Any(value => value != 0), "pair id");
Expect(Code(() => aliceState.Finish(bobState.Message)) == ErrorCode.Malformed, "used state");

Expect(Code(() => Pet.Chains(aliceKey, finished.PairId, 1000, now, 60, now)) == ErrorCode.InvalidConfig, "chain without time to run");
var (aliceChain, aliceOther) = Pet.Chains(aliceKey, finished.PairId, 1000, now + 86_400, 60, now);
var (bobChain, bobOther) = Pet.Chains(bobKey, bobPair.PairId, 1000, now + 86_400, 60, now);
using (aliceChain) using (aliceOther) using (bobChain) using (bobOther)
{
    Expect(Code(() => aliceKey.Export()) == ErrorCode.Malformed, "pair key gone from its object");
    using var serverKey = Secret.FromBytes(SecretKind.Key, Enumerable.Repeat((byte)5, 32).ToArray());
    Expect(Code(() => bobChain.ResponderMsg(bobSecret, 0, 48.2082, 16.3738, now)) == ErrorCode.InvalidKey, "server key kind");
    (double Lat, double Lng) here = (48.2082, 16.3738), elsewhere = (48.3, 16.5);
    byte[] state = [];
    aliceChain.Advance(1);
    bobChain.Advance(1);
    // Each run leaves both chains at the next counter, so no further step is needed. B waits the minimum
    // interval between two messages in the same grid.
    var t = now;
    foreach (var (position, expected) in new[] { (here, true), (elsewhere, false) })
    {
        t += 60;
        state = Pet.ServerStore(state, bobChain.ResponderMsg(serverKey, 0, here.Lat, here.Lng, t), 1000);
        var answer = Pet.ServerEval(serverKey, state, aliceChain.InitiatorMsg(0, position.Lat, position.Lng, t), 1600, 600);
        state = answer.State;
        Expect(aliceChain.Finish(0, answer.Message) == expected, $"equality test, same cell {expected}");
    }
    Expect(Code(() => bobChain.ResponderMsg(serverKey, 0, here.Lat, here.Lng, t + 59)) == ErrorCode.TooSoon, "minimum interval");
    Expect(Code(() => bobChain.ResponderMsg(serverKey, 0, here.Lat, here.Lng, now + 86_401)) == ErrorCode.Expired, "end of the chain");
    Expect(Pet.ServerRevision(state) == 4 && Pet.ServerRevision([]) == 0, "revision counts the changes");
    state = Pet.ServerStore(state, bobChain.ResponderMsg(serverKey, 0, here.Lat, here.Lng, t + 60), 1000);
    var late = aliceChain.InitiatorMsg(0, here.Lat, here.Lng, t);
    Expect(Code(() => Pet.ServerEval(serverKey, state, late, 1601, 600)) == ErrorCode.Expired, "an old message from B gets no answer");
    Expect(Code(() => aliceChain.InitiatorMsg(0, here.Lat, here.Lng, t)) == ErrorCode.StaleCounter, "one message per counter");
    Expect(Code(() => aliceChain.Advance(2)) == ErrorCode.StaleCounter, "stale counter");
    using var restored = Chain.FromBytes(aliceChain.Export());
    Expect(Code(() => restored.InitiatorMsg(0, here.Lat, here.Lng, t)) == ErrorCode.StaleCounter, "restored chain keeps the used counter");
    restored.Advance(4);
    aliceChain.Advance(4);
    Expect(restored.InitiatorMsg(0, here.Lat, here.Lng, t).AsSpan().SequenceEqual(aliceChain.InitiatorMsg(0, here.Lat, here.Lng, t)), "restored chain");
}
Expect(Code(() => Release.Verify(new byte[4], [1, 1, 0x0A], alice.Id)) == ErrorCode.Malformed, "release signature");

Console.WriteLine("ok");
