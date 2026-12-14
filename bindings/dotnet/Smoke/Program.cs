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
Expect(Grid.Mgrs(10000).SnapSticky(a, 0, 48.2082, 16.3738, 200, 1_700_000_000, 600) == (a, 1_700_000_000UL / 600), "sticky cell");

// Layer 2
var config = new LimitConfig(70, 3600, 6, 3, 86_400, 2, 86_400);
var first = Limits.CheckMove(config, [], a, 1_700_000_000);
Expect(first.Decision == Decision.Allow, "first move");
Expect(Limits.CheckMove(config, first.State, b, 1_700_000_060).Decision == Decision.Deny, "spoofed move");
Expect(Limits.CheckQuery(config, first.State, new byte[16], a, 1_700_000_100).Decision == Decision.Allow, "query");
Expect(Code(() => Limits.CheckQuery(config, [], new byte[15], a, 0)) == ErrorCode.Malformed, "target length");
Expect(Code(() => Limits.CheckMove(config with { LockoutS = 0 }, [], a, 0)) == ErrorCode.InvalidConfig, "missing threshold");
Expect(!Limits.CheckSybil(config, [], new byte[16], 1_700_000_000).Signal, "sybil signal");

// Layer 3
const ulong now = 1_700_000_000;
static (byte[] Id, byte[] Secret, byte[] Signed) Side()
{
    var identity = Identity.Generate();
    var kem = Kem.Keypair();
    return (identity.PublicKey, kem.SecretKey, Identity.SignBundle(identity.SecretKey, kem.PublicKey, now - 10, now + 10));
}
var (alice, bob) = (Side(), Side());
Identity.VerifyBundle(alice.Id, alice.Signed, now);
Expect(Code(() => Identity.VerifyBundle(alice.Id, alice.Signed, now + 11)) == ErrorCode.Expired, "expired bundle");
Expect(Code(() => Identity.VerifyBundle(bob.Id, alice.Signed, now)) == ErrorCode.SignatureInvalid, "wrong identity");
Expect(Identity.Fingerprint(alice.Id).Length == 48 && !Identity.Fingerprint(alice.Id).AsSpan().SequenceEqual(Identity.Fingerprint(bob.Id)), "fingerprint");

using var aliceState = AkeState.Start(new AkeParties(alice.Secret, alice.Signed, alice.Id, bob.Id, bob.Signed), now);
using var bobState = AkeState.Respond(new AkeParties(bob.Secret, bob.Signed, bob.Id, alice.Id, alice.Signed), aliceState.Message, now);
var finished = aliceState.Finish(bobState.Message);
var bobPair = bobState.Confirm(finished.ConfirmMessage);
Expect(finished.PairKey.AsSpan().SequenceEqual(bobPair.PairKey), "pair key");
Expect(finished.PairId.AsSpan().SequenceEqual(bobPair.PairId) && finished.PairId.Any(value => value != 0), "pair id");
Expect(Code(() => aliceState.Finish(bobState.Message)) == ErrorCode.Malformed, "used state");

var (aliceChain, aliceOther) = Pet.Chains(finished.PairKey, finished.PairId);
var (bobChain, bobOther) = Pet.Chains(bobPair.PairKey, bobPair.PairId);
using (aliceChain) using (aliceOther) using (bobChain) using (bobOther)
{
    Expect(finished.PairKey.All(value => value == 0), "pair key erased");
    var serverKey = Enumerable.Repeat((byte)5, 32).ToArray();
    var here = Pet.Cell(0, 1000, 48.2082, 16.3738);
    var elsewhere = Pet.Cell(0, 1000, 48.3, 16.5);
    byte[] state = [];
    foreach (var (counter, cell, expected) in new[] { (1UL, here, true), (2UL, elsewhere, false) })
    {
        aliceChain.Advance(counter);
        bobChain.Advance(counter);
        state = Pet.ServerStore(state, bobChain.ResponderMsg(serverKey, 0, here));
        var answer = Pet.ServerEval(serverKey, state, aliceChain.InitiatorMsg(0, cell));
        state = answer.State;
        Expect(aliceChain.Finish(0, answer.Message) == expected, $"equality test {counter}");
    }
    Expect(Code(() => aliceChain.InitiatorMsg(0, here)) == ErrorCode.StaleCounter, "one message per counter");
    Expect(Code(() => aliceChain.Advance(2)) == ErrorCode.StaleCounter, "stale counter");
    using var restored = Chain.FromBytes(aliceChain.Export());
    Expect(Code(() => restored.InitiatorMsg(0, here)) == ErrorCode.StaleCounter, "restored chain keeps the used counter");
    restored.Advance(3);
    aliceChain.Advance(3);
    Expect(restored.InitiatorMsg(0, here).AsSpan().SequenceEqual(aliceChain.InitiatorMsg(0, here)), "restored chain");
}
Expect(Code(() => Release.Verify(new byte[4], [1, 1, 0x0A], alice.Id)) == ErrorCode.Malformed, "release signature");

Console.WriteLine("ok");
