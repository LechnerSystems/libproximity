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

// The ABI version check runs before the first call into the library.
static bool AbiChecked() =>
    (bool)typeof(Abi).GetField("Checked", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!
        .GetValue(null)!;
Expect(!AbiChecked(), "no ABI check before the first call");

// Layer 1: the example of the whitepaper.
var grid = Grid.Default();
var a = grid.Snap(48.2082, 16.3738);
Expect(AbiChecked(), "ABI check before the first call");
var b = grid.Snap(47.0707, 15.4395);
var bands = new Bands(10000, 25000, 50000, 100000);
Expect(a.Reference == "33UXP04", "cell reference");
Expect(bands.Between(a, a) == new Band(0, 10000), "same cell");
Expect(bands.Between(a, b) == new Band(4, null), "beyond the largest limit");
var center = a.Center();
Expect(Math.Abs(center.Lat - 48.249511414) < 1e-8 && Math.Abs(center.Lng - 16.414441404) < 1e-8, "cell centre");
var corners = a.Corners();
Expect(corners.Length == 4 && corners[0].Lat < center.Lat && corners[0].Lng < center.Lng
    && corners[2].Lat > center.Lat && corners[2].Lng > center.Lng, "cell corners");
Expect(grid.SnapCenter(48.2082, 16.3738) == new CellCenter(a, center), "cell with its centre");
Expect(Code(() => new Cell("Vienna").Center()) == ErrorCode.Malformed, "centre of a bad reference");
Expect(Code(() => new Cell("Vienna").Corners()) == ErrorCode.Malformed, "corners of a bad reference");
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
// Within the cold start a new account gets degraded answers.
Expect(Limits.CheckQuery(config with { ColdStartS = 3600 }, first.State, new byte[16], 1_700_000_100).Decision == Decision.Degrade, "cold start");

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
var (alicePrint, bobPrint) = (Identity.Fingerprint(alice.Id), Identity.Fingerprint(bob.Id));
Expect(alicePrint.Length == 48 && !alicePrint.AsSpan().SequenceEqual(bobPrint), "fingerprint");
Expect(Identity.SafetyNumber(alice.Id, bob.Id).Length == 60 && Identity.SafetyNumber(alice.Id, bob.Id) == Identity.SafetyNumber(bob.Id, alice.Id), "safety number");
var aliceDigits = Identity.OwnDigits(alice.Id);
Expect(aliceDigits.Length == 30 && aliceDigits.All(char.IsAsciiDigit), "own digits");
Expect(Identity.CheckPin(null, bob.Id).AsSpan().SequenceEqual(bobPrint), "first pin");
Expect(Code(() => Identity.CheckPin(alicePrint, bob.Id)) == ErrorCode.KeyChanged, "changed key");

// A secret is an object. Its bytes leave the library only through an export.
var exported = aliceSecret.Export();
using var reloaded = Secret.FromBytes(SecretKind.Kem, exported);
Expect(exported.All(value => value == 0), "imported bytes erased");
Expect(Code(() => Secret.FromBytes((SecretKind)257, new byte[32])) == ErrorCode.InvalidConfig, "secret kind");
Expect(Code(() => Identity.SignBundle(reloaded, alice.Signed, now - 10, now + 10)) == ErrorCode.InvalidKey, "wrong kind of secret");

AkeParties Parties(Purpose purpose, Secret secret, (byte[] Id, Secret Secret, byte[] Signed) own, Peer peer, byte[] peerSigned) =>
    new(purpose, secret, own.Signed, own.Id, peer, peerSigned);
Expect(Code(() => AkeState.Start(Parties((Purpose)3, aliceSecret, alice, Peer.Unverified(bob.Id), bob.Signed), now)) == ErrorCode.InvalidConfig, "purpose");
Expect(Code(() => AkeState.Start(Parties(Purpose.Peer, aliceSecret, alice, Peer.VerifiedByQr(bob.Id, alicePrint), bob.Signed), now)) == ErrorCode.KeyChanged, "wrong QR code");
// A pinned fingerprint is checked like a scanned one.
Expect(Code(() => AkeState.Start(Parties(Purpose.Peer, aliceSecret, alice, Peer.VerifiedByPin(bob.Id, alicePrint), bob.Signed), now)) == ErrorCode.KeyChanged, "wrong pin");
using (AkeState.Start(Parties(Purpose.Peer, aliceSecret, alice, Peer.VerifiedByPin(bob.Id, bobPrint), bob.Signed), now))
{
}
// The two sides must name the same purpose.
using (var mixed = AkeState.Start(Parties(Purpose.Peer, aliceSecret, alice, Peer.Unverified(bob.Id), bob.Signed), now))
using (var other = AkeState.Respond(Parties(Purpose.Server, bobSecret, bob, Peer.Unverified(alice.Id), alice.Signed), mixed.Message, now))
{
    Expect(Code(() => mixed.Finish(other.Message)) == ErrorCode.ConfirmationFailed, "mixed purposes");
}

// Alice scans Bob's QR code, Bob types Alice's digits.
using var aliceState = AkeState.Start(Parties(Purpose.Peer, reloaded, alice, Peer.VerifiedByQr(bob.Id, bobPrint), bob.Signed), now);
using var bobState = AkeState.Respond(Parties(Purpose.Peer, bobSecret, bob, Peer.VerifiedByDigits(alice.Id, aliceDigits), alice.Signed), aliceState.Message, now);
// A call for the other role leaves the state as it was.
Expect(Code(() => bobState.Finish(bobState.Message)) == ErrorCode.Malformed, "wrong role");
var finished = aliceState.Finish(bobState.Message);
var bobPair = bobState.Confirm(finished.ConfirmMessage);
using var aliceKey = finished.PairKey;
using var bobKey = bobPair.PairKey;
Expect(finished.PairId.AsSpan().SequenceEqual(bobPair.PairId) && finished.PairId.Any(value => value != 0), "pair id");
Expect(Code(() => aliceState.Finish(bobState.Message)) == ErrorCode.Malformed, "used state");

// Server keys. A real one comes from a key exchange of purpose Server, which names the identity it authenticated;
// fixed bytes stand in for it here.
static Secret ServerKey(byte fill, byte[] peer)
{
    using var kC = Secret.FromBytes(SecretKind.ServerExchangeKey, new byte[] { 4, 0x19, 2, 0, 1 }.Concat(Enumerable.Repeat(fill, 32)).Concat(peer).ToArray());
    return Pet.NewServerKey(kC, (uint)(now / 86_400));
}
using var aliceServerKey = ServerKey(1, alicePrint);
using var bobServerKey = ServerKey(2, bobPrint);
Expect(Pet.ServerKeyPeer(aliceServerKey).AsSpan().SequenceEqual(alicePrint), "server key peer");
Expect(Pet.ServerKeyDay(aliceServerKey) == now / 86_400, "server key day");
Expect(Code(() => Pet.AdvanceServerKey(aliceServerKey, now, 3601)) == ErrorCode.InvalidConfig, "grace too long");
// One object as both keys takes its lock twice on the same thread.
Expect(Code(() => Pet.Claim(aliceServerKey, [1], [2], aliceServerKey, new byte[16])) != null, "same key twice");

// Both register the pair. The server binds it once both identities sent the same registration.
var fromAlice = Pet.Registration(aliceServerKey, alice.Id, bob.Id, aliceState.Message, bobState.Message);
var fromBob = Pet.Registration(bobServerKey, alice.Id, bob.Id, aliceState.Message, bobState.Message);
Expect(Pet.RegistrationPairId(fromAlice).AsSpan().SequenceEqual(finished.PairId), "registration pair id");
Expect(Pet.ServerRegister(aliceServerKey, fromAlice, now, null, false) == null, "first registration");
Expect(Code(() => Pet.ServerRegister(aliceServerKey, fromBob, now, null, false)) == ErrorCode.AuthFailed, "registration with another account's key");
var binding = Pet.ServerRegister(bobServerKey, fromBob, now, new EarlierRequest(fromAlice, alicePrint), false);
Expect(binding is { } bound && bound.PairId.AsSpan().SequenceEqual(finished.PairId) && bound.Initiator.AsSpan().SequenceEqual(alicePrint) && bound.Responder.AsSpan().SequenceEqual(bobPrint), "binding");
// A pair key from an existing channel: Alice drew it, so she is the initiator, and the claim names her first.
using var channelKey = Secret.FromChannel(new byte[32], true);
var claim = Pet.Claim(aliceServerKey, alice.Id, bob.Id, channelKey, new byte[16]);
Expect(Pet.ClaimPairId(claim).All(value => value == 0) && Pet.ServerClaim(aliceServerKey, claim, now, null, false) == null, "claim");

// Alice started the exchange, so Bob responds in direction 1 and Alice asks in it. Each side gets the chain in
// which it responds first.
var petConfig = new PetConfig(4000, 1000, 500, 60, 0, now + 86_400, 300, false);
petConfig = petConfig with { Canaries = Pet.MaxCandidates(petConfig) };
Expect(Code(() => Pet.Chains(aliceKey, finished.PairId, petConfig with { NotAfterUnixS = now }, now)) == ErrorCode.InvalidConfig, "chain without time to run");
var (aliceOther, aliceChain) = Pet.Chains(aliceKey, finished.PairId, petConfig, now);
var (bobChain, bobOther) = Pet.Chains(bobKey, bobPair.PairId, petConfig, now);
using (aliceChain) using (aliceOther) using (bobChain) using (bobOther)
{
    Expect(Code(() => aliceKey.Export()) == ErrorCode.Malformed, "pair key gone from its object");
    var status = aliceChain.Status();
    Expect(status.Direction == 1 && status.Entries == 2 * petConfig.Canaries && status.PeerVerified && !status.Tampered, "chain status");
    Expect(Code(() => bobChain.ResponderBatch(bobSecret, (48.2082, 16.3738), now)) == ErrorCode.InvalidKey, "server key kind");
    (double Lat, double Lng) here = (48.2082, 16.3738), near = (48.2100, 16.3770), graz = (47.0707, 15.4395);
    byte[] state = [];
    bobChain.Advance(1);
    Expect(Code(() => bobChain.InitiatorBatch(bobServerKey, here, now)) == ErrorCode.InvalidConfig, "a chain keeps its role");
    var t = now;
    foreach (var (position, expected) in new[] { (near, true), (graz, false) })
    {
        t += 300;
        var fromB = bobChain.ResponderBatch(bobServerKey, here, t);
        var forged = (byte[])fromB.Clone();
        forged[^1] ^= 1;
        Expect(Code(() => Pet.ServerStore(bobServerKey, state, forged, t)) == ErrorCode.AuthFailed, "forged tag");
        state = Pet.ServerStore(bobServerKey, state, fromB, t);
        foreach (var counter in Pet.ServerPending(state))
        {
            aliceChain.Advance(counter);
            var answer = Pet.ServerEval(aliceServerKey, state, aliceChain.InitiatorBatch(aliceServerKey, position, t), t, 600);
            state = answer.State;
            Expect(aliceChain.Finish(answer.Batch) == expected, $"equality test, close {expected}");
        }
    }
    Expect(Code(() => bobChain.ResponderBatch(bobServerKey, here, t + 59)) == ErrorCode.TooSoon, "minimum interval");
    Expect(Code(() => bobChain.ResponderBatch(bobServerKey, here, now + 86_401)) == ErrorCode.Expired, "end of the chain");
    Expect(Pet.ServerRevision(state) == 4 && Pet.ServerRevision([]) == 0, "revision counts the changes");

    // A server that changes every entry of its answer is caught by the canaries.
    state = Pet.ServerStore(bobServerKey, state, bobChain.ResponderBatch(bobServerKey, null, t + 300), t + 300);
    aliceChain.Advance(3);
    var changed = Pet.ServerEval(aliceServerKey, state, aliceChain.InitiatorBatch(aliceServerKey, here, t + 300), t + 300, 600).Batch;
    for (var i = 28 + 4; i < changed.Length; i += 5)
    {
        changed[i] ^= 1;
    }
    using var restored = Chain.FromBytes(aliceChain.Export());
    Expect(Code(() => aliceChain.Finish(changed)) == ErrorCode.RunTampered, "tampered run");
    Expect(aliceChain.Status().Tampered && Code(() => aliceChain.Advance(4)) == ErrorCode.RunTampered, "tampered chain");
    Expect(Code(() => restored.Finish(changed)) == ErrorCode.RunTampered, "restored chain sees the same");
}
Expect(Code(() => Release.Verify(new byte[4], [2, 1, 0x0A], alice.Id)) == ErrorCode.Malformed, "release signature");

// The client runs both directions on a fixed schedule. Two clients from a key of another channel.
Expect(Abi.LibraryVersion() == Abi.Version, "ABI version");
var bundleId = Identity.BundleId(alice.Signed);
Expect(bundleId.Length == 48 && Code(() => Identity.BundleId(alice.Signed.AsSpan(1))) != null, "bundle id");
var channelConfig = petConfig with { AllowUnverified = true };
Client NewClient(bool drewKey, Secret serverKey)
{
    using var key = Secret.FromChannel(Enumerable.Repeat((byte)5, 32).ToArray(), drewKey);
    var (respond, ask) = Pet.Chains(key, new byte[16], channelConfig, now);
    using (respond) using (ask)
    {
        Expect(Code(() => Client.Create(ask, respond, serverKey)) == ErrorCode.InvalidConfig, "swapped chains");
        Expect(Code(() => Client.Create(respond, respond, serverKey)) == ErrorCode.Malformed, "one chain twice");
        return Client.Create(respond, ask, serverKey);
    }
}
using (var x = NewClient(true, aliceServerKey))
using (var y = NewClient(false, bobServerKey))
{
    // x drew the key: it responds in direction 0 and asks in direction 1.
    ulong Slot(ulong i) => (now / 300 + 1 + i) * 300 + 7;
    byte[][] states = [[], []];
    var results = new List<bool>();
    for (ulong i = 0; i < 2; i++)
    {
        var (fromX, fromY) = (x.Tick((48.2082, 16.3738), Slot(i)), y.Tick((48.2100, 16.3770), Slot(i)));
        Expect(fromX.Responder.Length == fromY.Responder.Length && !fromX.CandidatesDropped, "fixed sizes");
        states[0] = Pet.ServerStore(aliceServerKey, states[0], fromX.Responder, Slot(i));
        states[1] = Pet.ServerStore(bobServerKey, states[1], fromY.Responder, Slot(i));
        // The first slot has no batch of the peer to ask about.
        if (i > 0)
        {
            var answer = Pet.ServerEval(aliceServerKey, states[1], fromX.Initiator, Slot(i) + 1, 600);
            states[1] = answer.State;
            results.Add(x.Process(answer.Batch));
        }
    }
    Expect(results.SequenceEqual([true]), "client match");
    Expect(Code(() => x.Tick(null, Slot(1) + 1)) == ErrorCode.TooSoon, "one tick per slot");
    Expect(x.NextTickUnixS() == Slot(2) - 7 && !x.Tampered(), "client status");
    var stored = x.Export();
    using var restoredClient = Client.FromBytes(stored);
    Expect(restoredClient.Export().AsSpan().SequenceEqual(stored), "client export");
    using var newKey = Secret.FromChannel(Enumerable.Repeat((byte)6, 32).ToArray(), true);
    using var renewed = restoredClient.Renew(newKey, new byte[16], channelConfig, Slot(1) + 9);
    Expect(renewed.NextTickUnixS() == Slot(2) - 7, "renewal keeps the schedule");
    renewed.Tick(null, Slot(2));
    Expect(Code(() => restoredClient.Tick(null, Slot(2))) == ErrorCode.Expired, "renewal uses up the old client");
}

Console.WriteLine("ok");
