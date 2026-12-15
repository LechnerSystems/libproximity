// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

using System;
using System.Threading;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace LibProximity;

/// <summary>The error model of libproximity. The values are the codes of the C ABI.</summary>
public enum ErrorCode
{
    InvalidCoordinate = 1,
    InvalidConfig = 2,
    Malformed = 3,
    UnsupportedVersion = 4,
    InvalidKey = 5,
    RandomFailure = 6,
    ConfirmationFailed = 7,
    StaleCounter = 8,
    SignatureInvalid = 9,
    UnsupportedSuite = 10,
    Expired = 11,
    Internal = 12,
    TooSoon = 13,
}

/// <summary>A call into libproximity failed.</summary>
public sealed class LibProximityException(ErrorCode code) : Exception($"libproximity: {code} ({(int)code})")
{
    /// <summary>The code from the error model.</summary>
    public ErrorCode Code { get; } = code;
}

/// <summary>A cell of the grid. The reference, for example <c>33UXP04</c>, is the only thing the app stores.</summary>
public readonly record struct Cell(string Reference);

/// <summary>A cell from <see cref="Grid.SnapSticky"/> with its time slot. Store <see cref="Bytes"/>, pass them as the
/// previous cell of the next position and to <see cref="Limits.CheckMove"/>.</summary>
public readonly record struct StickyCell(byte[] Bytes, Cell Cell);

/// <summary>A distance band. <see cref="UpperLimitM"/> is null beyond the largest limit.</summary>
public readonly record struct Band(byte Index, uint? UpperLimitM);

/// <summary>The fixed MGRS grid of layer 1.</summary>
public sealed class Grid
{
    private readonly uint _precisionM;

    private Grid(uint precisionM) => _precisionM = precisionM;

    /// <summary>The grid of 10 km squares.</summary>
    public static Grid Default() => new(10_000);

    /// <summary>The grid of 1 km or 10 km squares.</summary>
    /// <exception cref="LibProximityException"><see cref="ErrorCode.InvalidConfig"/> for any other size.</exception>
    public static Grid Mgrs(uint precisionM)
    {
        var grid = new Grid(precisionM);
        // The C ABI checks the size together with a position. The equator at the prime meridian is always valid.
        grid.Snap(0, 0);
        return grid;
    }

    /// <summary>Snaps a position to its cell.</summary>
    public unsafe Cell Snap(double lat, double lng)
    {
        lp_buffer cell;
        Native.Check(NativeMethods.lp_grid_snap(_precisionM, lat, lng, &cell));
        return new Cell(Native.TakeText(cell));
    }

    /// <summary>Snaps a position, but changes the cell only in a new time slot and beyond the margin.
    /// <paramref name="previous"/> is the stored <see cref="StickyCell.Bytes"/>, empty for the first position.</summary>
    public unsafe StickyCell SnapSticky(ReadOnlySpan<byte> previous, double lat, double lng, uint marginM, ulong atUnixS, uint intervalS)
    {
        lp_buffer sticky;
        lp_buffer cell;
        fixed (byte* previousPointer = previous)
        {
            Native.Check(NativeMethods.lp_grid_snap_sticky(_precisionM, previousPointer, (nuint)previous.Length, lat, lng, marginM, atUnixS, intervalS, &sticky, &cell));
        }
        return new StickyCell(Native.Take(sticky), new Cell(Native.TakeText(cell)));
    }
}

/// <summary>Distance bands. The app chooses the limits, there are no default values.</summary>
public sealed class Bands(params uint[] upperLimitsM)
{
    private readonly uint[] _upperLimitsM = [.. upperLimitsM];

    /// <summary>The band between two cells.</summary>
    /// <exception cref="LibProximityException"><see cref="ErrorCode.InvalidConfig"/> if the limits are empty or not
    /// ascending, the lowest limit is below the cell size, or the cells differ in size.</exception>
    public unsafe Band Between(Cell a, Cell b)
    {
        byte index;
        // An empty array pins to a null pointer, which the library would report as Malformed.
        uint none = 0;
        fixed (uint* pinned = _upperLimitsM)
        fixed (byte* referenceA = Native.Text(a), referenceB = Native.Text(b))
        {
            uint* limits = pinned == null ? &none : pinned;
            Native.Check(NativeMethods.lp_bands_between(limits, (nuint)_upperLimitsM.Length, referenceA, referenceB, &index));
        }
        return new Band(index, index < _upperLimitsM.Length ? _upperLimitsM[index] : null);
    }
}

/// <summary>Thresholds of the limits. There are no default values: every field must be larger than 0.</summary>
public readonly record struct LimitConfig(
    uint MaxSpeedMS,
    uint LockoutS,
    uint MaxCellsPerHour,
    uint MaxQueryCellsPerTarget,
    uint QueryWindowS,
    uint MaxAccountsPerOrigin,
    uint SybilWindowS);

/// <summary>What the application should do with a request.</summary>
public enum Decision : byte
{
    Allow = 0,
    Degrade = 1,
    Deny = 2,
}

/// <summary>The decision and the new state, which the application stores in place of the old one.</summary>
public readonly record struct LimitResult(Decision Decision, byte[] State);

/// <summary>The signal and the new state, which the application stores per target and device or network.</summary>
public readonly record struct SybilResult(bool Signal, byte[] State);

/// <summary>The limits of layer 2. They keep no state: the application stores it. An empty state is a new one.</summary>
public static class Limits
{
    /// <summary>Checks a new own position: the <see cref="StickyCell.Bytes"/> of <see cref="Grid.SnapSticky"/>. A bare
    /// cell reference is refused.</summary>
    public static unsafe LimitResult CheckMove(LimitConfig config, ReadOnlySpan<byte> state, ReadOnlySpan<byte> to, long atUnixS)
    {
        var raw = Raw(config);
        byte decision;
        lp_buffer next;
        fixed (byte* statePointer = state, toPointer = to)
        {
            Native.Check(NativeMethods.lp_limits_check_move(&raw, statePointer, (nuint)state.Length, toPointer, (nuint)to.Length, atUnixS, &decision, &next));
        }
        return new LimitResult((Decision)decision, Native.Take(next));
    }

    /// <summary>Checks a query for a target (16 bytes) from the cell that <see cref="CheckMove"/> accepted last.
    /// Without one the decision is <see cref="Decision.Deny"/>.</summary>
    public static unsafe LimitResult CheckQuery(LimitConfig config, ReadOnlySpan<byte> state, ReadOnlySpan<byte> target, long atUnixS)
    {
        Native.RequireLength(target, 16);
        var raw = Raw(config);
        byte decision;
        lp_buffer next;
        fixed (byte* statePointer = state, targetPointer = target)
        {
            Native.Check(NativeMethods.lp_limits_check_query(&raw, statePointer, (nuint)state.Length, targetPointer, atUnixS, &decision, &next));
        }
        return new LimitResult((Decision)decision, Native.Take(next));
    }

    /// <summary>Counts the accounts (16 bytes each) of one device or network that query the same target.</summary>
    public static unsafe SybilResult CheckSybil(LimitConfig config, ReadOnlySpan<byte> state, ReadOnlySpan<byte> account, long atUnixS)
    {
        Native.RequireLength(account, 16);
        var raw = Raw(config);
        bool signal;
        lp_buffer next;
        fixed (byte* statePointer = state, accountPointer = account)
        {
            Native.Check(NativeMethods.lp_limits_check_sybil(&raw, statePointer, (nuint)state.Length, accountPointer, atUnixS, &signal, &next));
        }
        return new SybilResult(signal, Native.Take(next));
    }

    private static lp_limit_config Raw(LimitConfig config) => new()
    {
        max_speed_m_s = config.MaxSpeedMS,
        lockout_s = config.LockoutS,
        max_cells_per_hour = config.MaxCellsPerHour,
        max_query_cells_per_target = config.MaxQueryCellsPerTarget,
        query_window_s = config.QueryWindowS,
        max_accounts_per_origin = config.MaxAccountsPerOrigin,
        sybil_window_s = config.SybilWindowS,
    };
}

/// <summary>Kind of a secret for <see cref="Secret.FromBytes"/>.</summary>
public enum SecretKind
{
    /// <summary>The secret of an identity key.</summary>
    Identity = 1,

    /// <summary>The secret of a KEM key pair.</summary>
    Kem = 2,

    /// <summary>A pair key or a server key, 32 bytes.</summary>
    Key = 3,
}

/// <summary>What a key exchange is for. Both sides must name the same purpose.</summary>
public enum Purpose
{
    /// <summary>Two parties agree on a pair key.</summary>
    Peer = 1,

    /// <summary>A client and the server agree on the server key of the equality test.</summary>
    Server = 2,
}

/// <summary>A secret key in the memory of the library. Its bytes leave the library only through <see cref="Export"/>.</summary>
public sealed unsafe class Secret : IDisposable
{
    private readonly NativeHandle _handle;

    internal Secret(lp_secret* secret) =>
        _handle = new NativeHandle((nint)secret, static pointer => NativeMethods.lp_secret_free((lp_secret*)pointer));

    /// <summary>Loads an exported secret and overwrites <paramref name="bytes"/> with zeros.</summary>
    public static Secret FromBytes(SecretKind kind, Span<byte> bytes)
    {
        lp_secret* secret;
        int code;
        try
        {
            var kindByte = Native.Byte((int)kind);
            fixed (byte* pointer = bytes)
            {
                code = NativeMethods.lp_secret_import(kindByte, pointer, (nuint)bytes.Length, &secret);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
        Native.Check(code);
        return new Secret(secret);
    }

    /// <summary>The bytes of the secret, to keep it across restarts. Store them like a key.</summary>
    public byte[] Export()
    {
        lp_buffer exported;
        using var lease = Lease();
        Native.Check(NativeMethods.lp_secret_export((lp_secret*)lease.Pointer, &exported));
        return Native.Take(exported);
    }

    internal HandleLease Lease() => _handle.Lease();

    /// <summary>Erases and frees the secret.</summary>
    public void Dispose() => _handle.Dispose();
}

/// <summary>A public key in the message format v1 and its secret. Dispose the secret when it is no longer needed.</summary>
public readonly record struct KeyPair(byte[] PublicKey, Secret SecretKey);

/// <summary>Identity keys: ECDSA P-384 and ML-DSA-87, only for the hybrid signature.</summary>
public static class Identity
{
    /// <summary>Generates an identity key.</summary>
    public static unsafe KeyPair Generate()
    {
        lp_buffer publicKey;
        lp_secret* secretKey;
        Native.Check(NativeMethods.lp_identity_generate(&publicKey, &secretKey));
        return new KeyPair(Native.Take(publicKey), new Secret(secretKey));
    }

    /// <summary>Signs a public KEM bundle with a validity period.</summary>
    public static unsafe byte[] SignBundle(Secret identitySecret, ReadOnlySpan<byte> bundle, ulong notBeforeUnixS, ulong notAfterUnixS)
    {
        ArgumentNullException.ThrowIfNull(identitySecret);
        lp_buffer signed;
        using var secret = identitySecret.Lease();
        fixed (byte* bundlePointer = bundle)
        {
            Native.Check(NativeMethods.lp_identity_sign_bundle((lp_secret*)secret.Pointer, bundlePointer, (nuint)bundle.Length, notBeforeUnixS, notAfterUnixS, &signed));
        }
        return Native.Take(signed);
    }

    /// <summary>Verifies both signatures, the validity period and the keys of a signed bundle.</summary>
    public static unsafe void VerifyBundle(ReadOnlySpan<byte> identityKey, ReadOnlySpan<byte> signedBundle, ulong nowUnixS)
    {
        fixed (byte* keyPointer = identityKey, signedPointer = signedBundle)
        {
            Native.Check(NativeMethods.lp_identity_verify_bundle(keyPointer, (nuint)identityKey.Length, signedPointer, (nuint)signedBundle.Length, nowUnixS));
        }
    }

    /// <summary>SHA-384 of the identity key, 48 bytes. Two people compare it over a channel the server does not control.</summary>
    public static unsafe byte[] Fingerprint(ReadOnlySpan<byte> identityKey)
    {
        var fingerprint = new byte[48];
        fixed (byte* keyPointer = identityKey, fingerprintPointer = fingerprint)
        {
            Native.Check(NativeMethods.lp_identity_fingerprint(keyPointer, (nuint)identityKey.Length, fingerprintPointer));
        }
        return fingerprint;
    }

    /// <summary>Safety number of two identity keys: 60 digits, the same whichever key is <paramref name="own"/>.
    /// Two people compare it at a distance to detect a swapped key.</summary>
    public static unsafe string SafetyNumber(ReadOnlySpan<byte> own, ReadOnlySpan<byte> peer)
    {
        lp_buffer number;
        fixed (byte* ownPointer = own, peerPointer = peer)
        {
            Native.Check(NativeMethods.lp_identity_safety_number(ownPointer, (nuint)own.Length, peerPointer, (nuint)peer.Length, &number));
        }
        return Native.TakeText(number);
    }
}

/// <summary>KEM keys: ECDH P-384 and ML-KEM-1024.</summary>
public static class Kem
{
    /// <summary>Generates a KEM key pair.</summary>
    public static unsafe KeyPair Keypair()
    {
        lp_buffer publicKey;
        lp_secret* secretKey;
        Native.Check(NativeMethods.lp_kem_keypair(&publicKey, &secretKey));
        return new KeyPair(Native.Take(publicKey), new Secret(secretKey));
    }
}

/// <summary>The purpose of the exchange, the own KEM secret, signed bundle and identity key, then the identity key
/// and signed bundle of the peer.</summary>
public readonly record struct AkeParties(Purpose Purpose, Secret OwnSecret, byte[] OwnSigned, byte[] OwnId, byte[] PeerId, byte[] PeerSigned);

/// <summary>The agreed key, the identifier of the pair (16 bytes) and the confirmation message for the other side.
/// The key is the pair key, or the server key after an exchange with the server.</summary>
public readonly record struct AkeResult(Secret PairKey, byte[] PairId, byte[] ConfirmMessage);

/// <summary>The agreed key and the identifier of the pair (16 bytes), which <see cref="Pet.Chains"/> takes.</summary>
public readonly record struct Pair(Secret PairKey, byte[] PairId);

/// <summary>A running authenticated key exchange. Contains secret values.</summary>
public sealed unsafe class AkeState : IDisposable
{
    private readonly NativeHandle _handle;

    private AkeState(lp_ake_state* state, byte[] message)
    {
        _handle = new NativeHandle((nint)state, static pointer => NativeMethods.lp_ake_state_free((lp_ake_state*)pointer));
        Message = message;
    }

    /// <summary>The message this side sends.</summary>
    public byte[] Message { get; }

    /// <summary>A, step 2. Send <see cref="Message"/> to B.</summary>
    public static AkeState Start(AkeParties parties, ulong nowUnixS)
    {
        ArgumentNullException.ThrowIfNull(parties.OwnSecret);
        var purpose = Native.Byte((int)parties.Purpose);
        lp_ake_state* state;
        lp_buffer message;
        using var secret = parties.OwnSecret.Lease();
        fixed (byte* ownSigned = parties.OwnSigned, ownId = parties.OwnId, peerId = parties.PeerId, peerSigned = parties.PeerSigned)
        {
            Native.Check(NativeMethods.lp_ake_start(
                purpose, (lp_secret*)secret.Pointer, ownSigned, Native.Length(parties.OwnSigned), ownId, Native.Length(parties.OwnId),
                peerId, Native.Length(parties.PeerId), peerSigned, Native.Length(parties.PeerSigned), nowUnixS, &state, &message));
        }
        return new AkeState(state, Native.Take(message));
    }

    /// <summary>B, step 3. Send <see cref="Message"/> to A.</summary>
    public static AkeState Respond(AkeParties parties, ReadOnlySpan<byte> initMessage, ulong nowUnixS)
    {
        ArgumentNullException.ThrowIfNull(parties.OwnSecret);
        var purpose = Native.Byte((int)parties.Purpose);
        lp_ake_state* state;
        lp_buffer message;
        using var secret = parties.OwnSecret.Lease();
        fixed (byte* ownSigned = parties.OwnSigned, ownId = parties.OwnId, peerId = parties.PeerId, peerSigned = parties.PeerSigned, init = initMessage)
        {
            Native.Check(NativeMethods.lp_ake_respond(
                purpose, (lp_secret*)secret.Pointer, ownSigned, Native.Length(parties.OwnSigned), ownId, Native.Length(parties.OwnId),
                peerId, Native.Length(parties.PeerId), peerSigned, Native.Length(parties.PeerSigned), init, (nuint)initMessage.Length, nowUnixS, &state, &message));
        }
        return new AkeState(state, Native.Take(message));
    }

    /// <summary>A, step 4. A message that fits the state uses the state up, also when its confirmation is wrong.</summary>
    public AkeResult Finish(ReadOnlySpan<byte> respMessage)
    {
        var pairId = new byte[16];
        lp_secret* key;
        lp_buffer confirm;
        using var lease = _handle.Lease();
        fixed (byte* resp = respMessage, pairPointer = pairId)
        {
            Native.Check(NativeMethods.lp_ake_finish((lp_ake_state*)lease.Pointer, resp, (nuint)respMessage.Length, &key, pairPointer, &confirm));
        }
        return new AkeResult(new Secret(key), pairId, Native.Take(confirm));
    }

    /// <summary>B, step 5: returns the agreed key and the identifier of the pair. Uses the state up as
    /// <see cref="Finish"/> does.</summary>
    public Pair Confirm(ReadOnlySpan<byte> confirmMessage)
    {
        var pairId = new byte[16];
        lp_secret* key;
        using var lease = _handle.Lease();
        fixed (byte* confirm = confirmMessage, pairPointer = pairId)
        {
            Native.Check(NativeMethods.lp_ake_confirm((lp_ake_state*)lease.Pointer, confirm, (nuint)confirmMessage.Length, &key, pairPointer));
        }
        return new Pair(new Secret(key), pairId);
    }

    /// <summary>Erases and frees the state.</summary>
    public void Dispose() => _handle.Dispose();
}

/// <summary>The answer of the server for A and the new state of the server.</summary>
public readonly record struct ServerAnswer(byte[] Message, byte[] State);

/// <summary>The private equality test of layer 3.</summary>
public static unsafe class Pet
{
    /// <summary>Starts one chain per direction and takes the pair key out of <paramref name="pairKey"/>, which is
    /// used up. <paramref name="pairId"/> has 16 bytes and comes from the key exchange. Both sides use the same
    /// <paramref name="sideM"/>, at least 1000. The chains give no message after <paramref name="notAfterUnixS"/>,
    /// which lies after <paramref name="nowUnixS"/> and at most 30 days later. B sends at most one message per grid
    /// every <paramref name="minIntervalS"/> seconds, not 0. On an error the pair key stays in its object.</summary>
    public static (Chain Direction0, Chain Direction1) Chains(Secret pairKey, ReadOnlySpan<byte> pairId, uint sideM, ulong notAfterUnixS, uint minIntervalS, ulong nowUnixS)
    {
        ArgumentNullException.ThrowIfNull(pairKey);
        Native.RequireLength(pairId, 16);
        lp_chain* direction0, direction1;
        using var key = pairKey.Lease();
        fixed (byte* pair = pairId)
        {
            Native.Check(NativeMethods.lp_pet_chains((lp_secret*)key.Pointer, pair, sideM, notAfterUnixS, minIntervalS, nowUnixS, &direction0, &direction1));
        }
        return (new Chain(direction0), new Chain(direction1));
    }

    /// <summary>Server: keeps a message from B and returns the new state. The state is empty before the first message. <paramref name="atUnixS"/> is the server's clock.</summary>
    public static byte[] ServerStore(ReadOnlySpan<byte> state, ReadOnlySpan<byte> responderMessage, ulong atUnixS)
    {
        lp_buffer next;
        fixed (byte* statePointer = state, message = responderMessage)
        {
            Native.Check(NativeMethods.lp_pet_server_store(statePointer, (nuint)state.Length, message, (nuint)responderMessage.Length, atUnixS, &next));
        }
        return Native.Take(next);
    }

    /// <summary>
    /// Server: answers a message from A. A message from B that arrived more than <paramref name="maxAgeS"/> seconds
    /// before <paramref name="atUnixS"/> fails with <c>Expired</c>. Save the new state before the answer goes out,
    /// and only if the stored state still has the revision of <paramref name="state"/> (<see cref="ServerRevision"/>).
    /// </summary>
    public static ServerAnswer ServerEval(Secret serverKey, ReadOnlySpan<byte> state, ReadOnlySpan<byte> initiatorMessage, ulong atUnixS, uint maxAgeS)
    {
        ArgumentNullException.ThrowIfNull(serverKey);
        lp_buffer answer, next;
        using var key = serverKey.Lease();
        fixed (byte* statePointer = state, message = initiatorMessage)
        {
            Native.Check(NativeMethods.lp_pet_server_eval((lp_secret*)key.Pointer, statePointer, (nuint)state.Length, message, (nuint)initiatorMessage.Length, atUnixS, maxAgeS, &answer, &next));
        }
        return new ServerAnswer(Native.Take(answer), Native.Take(next));
    }

    /// <summary>Server: number of changes of a state so far, 0 for an empty one. Store a new state only if the stored one still has the revision the call started from.</summary>
    public static ulong ServerRevision(ReadOnlySpan<byte> state)
    {
        ulong revision;
        fixed (byte* statePointer = state)
        {
            Native.Check(NativeMethods.lp_pet_server_revision(statePointer, (nuint)state.Length, &revision));
        }
        return revision;
    }
}

/// <summary>Chain key of one direction.</summary>
public sealed unsafe class Chain : IDisposable
{
    private readonly NativeHandle _handle;

    internal Chain(lp_chain* chain) =>
        _handle = new NativeHandle((nint)chain, static pointer => NativeMethods.lp_pet_chain_free((lp_chain*)pointer));

    /// <summary>Reads an exported chain.</summary>
    public static Chain FromBytes(ReadOnlySpan<byte> bytes)
    {
        lp_chain* chain;
        fixed (byte* pointer = bytes)
        {
            Native.Check(NativeMethods.lp_pet_chain_import(pointer, (nuint)bytes.Length, &chain));
        }
        return new Chain(chain);
    }

    /// <summary>Exports the chain so a device can keep it across restarts. Store the bytes like a key.</summary>
    public byte[] Export()
    {
        lp_buffer exported;
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_chain_export((lp_chain*)lease.Pointer, &exported));
        return Native.Take(exported);
    }

    /// <summary>Advances the chain to a larger counter and erases the old chain keys. A step to the current counter
    /// does nothing as long as that counter has not given its message.</summary>
    public void Advance(ulong toCounter)
    {
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_chain_advance((lp_chain*)lease.Pointer, toCounter));
    }

    /// <summary>B: masks the own position, the chain computes its cell. <paramref name="nowUnixS"/> is the clock of
    /// this device. The call moves the chain to the next counter and erases the chain key of this run, so the
    /// message cannot be created again: keep it until it is sent. Throws <see cref="ErrorCode.Expired"/> after the
    /// end of the chain and <see cref="ErrorCode.TooSoon"/> within the minimum interval of the grid. On an error the
    /// chain stays as it was.</summary>
    public byte[] ResponderMsg(Secret serverKey, byte grid, double lat, double lng, ulong nowUnixS)
    {
        ArgumentNullException.ThrowIfNull(serverKey);
        lp_buffer message;
        using var lease = _handle.Lease();
        using var key = serverKey.Lease();
        Native.Check(NativeMethods.lp_pet_responder_msg((lp_chain*)lease.Pointer, (lp_secret*)key.Pointer, grid, lat, lng, nowUnixS, &message));
        return Native.Take(message);
    }

    /// <summary>A: masks the own position, the chain computes its cell. A counter gives one message: a second call
    /// at the same counter throws <see cref="ErrorCode.StaleCounter"/>. The chain stays at this counter until
    /// <see cref="Finish"/> has read the answer. Throws <see cref="ErrorCode.Expired"/> after the end of the
    /// chain.</summary>
    public byte[] InitiatorMsg(byte grid, double lat, double lng, ulong nowUnixS)
    {
        lp_buffer message;
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_initiator_msg((lp_chain*)lease.Pointer, grid, lat, lng, nowUnixS, &message));
        return Native.Take(message);
    }

    /// <summary>A: true when both sides are in the same cell of this grid. A result moves the chain to the next
    /// counter and erases the chain key of this run.</summary>
    public bool Finish(byte grid, ReadOnlySpan<byte> serverMessage)
    {
        bool equal;
        using var lease = _handle.Lease();
        fixed (byte* message = serverMessage)
        {
            Native.Check(NativeMethods.lp_pet_finish((lp_chain*)lease.Pointer, grid, message, (nuint)serverMessage.Length, &equal));
        }
        return equal;
    }

    /// <summary>Erases and frees the chain key.</summary>
    public void Dispose() => _handle.Dispose();
}

/// <summary>Release signatures.</summary>
public static class Release
{
    /// <summary>Verifies the signature file of a release over its checksum file.</summary>
    public static unsafe void Verify(ReadOnlySpan<byte> checksums, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> releaseKey)
    {
        fixed (byte* checksumsPointer = checksums, signaturePointer = signature, keyPointer = releaseKey)
        {
            Native.Check(NativeMethods.lp_release_verify(checksumsPointer, (nuint)checksums.Length, signaturePointer, (nuint)signature.Length, keyPointer, (nuint)releaseKey.Length));
        }
    }
}

/// <summary>Owns a pointer of the library and frees it exactly once, also when a call is still running.</summary>
internal sealed class NativeHandle(nint pointer, Action<nint> free) : SafeHandle(pointer, ownsHandle: true)
{
    private readonly Lock _calls = new();

    public override bool IsInvalid => handle == 0;

    /// <summary>Keeps the pointer alive and other threads out until the lease is disposed.</summary>
    public HandleLease Lease() => new(this, _calls);

    protected override bool ReleaseHandle()
    {
        free(handle);
        return true;
    }
}

internal readonly ref struct HandleLease
{
    private readonly SafeHandle _handle;
    private readonly Lock _calls;

    public HandleLease(SafeHandle handle, Lock calls)
    {
        calls.Enter();
        var added = false;
        try
        {
            handle.DangerousAddRef(ref added);
        }
        catch
        {
            calls.Exit();
            throw;
        }
        (_handle, _calls) = (handle, calls);
    }

    public nint Pointer => _handle.DangerousGetHandle();

    public void Dispose()
    {
        _handle.DangerousRelease();
        _calls.Exit();
    }
}

internal static unsafe class Native
{
    public static void Check(int code)
    {
        if (code != 0)
        {
            throw new LibProximityException((ErrorCode)code);
        }
    }

    /// <summary>Copies a buffer of the library and returns it to the library, which erases it.</summary>
    public static byte[] Take(lp_buffer buffer)
    {
        var copy = new ReadOnlySpan<byte>(buffer.ptr, checked((int)buffer.len)).ToArray();
        NativeMethods.lp_buffer_free(buffer);
        return copy;
    }

    /// <summary>A cell reference in a buffer ends with a NUL byte that the length counts.</summary>
    public static string TakeText(lp_buffer buffer)
    {
        var bytes = Take(buffer);
        return Encoding.UTF8.GetString(bytes, 0, bytes.Length - 1);
    }

    /// <summary>The reference of a cell as a C string. A NUL byte inside the reference would end the C string
    /// early, so the library would read another reference than the one the app passed.</summary>
    public static byte[] Text(Cell cell)
    {
        ArgumentNullException.ThrowIfNull(cell.Reference);
        if (cell.Reference.Contains('\0'))
        {
            throw new LibProximityException(ErrorCode.Malformed);
        }
        var bytes = new byte[Encoding.UTF8.GetByteCount(cell.Reference) + 1];
        Encoding.UTF8.GetBytes(cell.Reference, bytes);
        return bytes;
    }

    /// <summary>The library reads exactly this many bytes from the pointer, so a shorter span must not reach it.</summary>
    public static void RequireLength(ReadOnlySpan<byte> bytes, int length)
    {
        if (bytes.Length != length)
        {
            throw new LibProximityException(ErrorCode.Malformed);
        }
    }

    public static nuint Length(byte[]? bytes) => (nuint)(bytes?.Length ?? 0);

    /// <summary>An enum value as the byte the library takes. A cast alone would wrap a value beyond the range.</summary>
    public static byte Byte(int value) =>
        value is >= 0 and <= byte.MaxValue ? (byte)value : throw new LibProximityException(ErrorCode.InvalidConfig);
}
