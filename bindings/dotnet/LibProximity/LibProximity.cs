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
    KeyChanged = 14,
    AuthFailed = 15,
    RunTampered = 16,
}

/// <summary>A call into libproximity failed.</summary>
public sealed class LibProximityException(ErrorCode code) : Exception($"libproximity: {code} ({(int)code})")
{
    /// <summary>The code from the error model.</summary>
    public ErrorCode Code { get; } = code;
}

/// <summary>A cell of the grid. The reference, for example <c>33UXP04</c>, is the only thing the app stores.</summary>
public readonly record struct Cell(string Reference)
{
    /// <summary>The centre of the cell, for example for a pin on a map. It is the same for everyone in the cell and
    /// not the position of a person, who can be up to 2.5 cell sizes away at a zone boundary. Show it as
    /// approximate.</summary>
    /// <exception cref="LibProximityException"><see cref="ErrorCode.Malformed"/> for a reference that is not a cell.</exception>
    public unsafe LatLng Center()
    {
        double lat;
        double lng;
        fixed (byte* reference = Native.Text(this))
        {
            Native.Check(NativeMethods.lp_cell_center(reference, &lat, &lng));
        }
        return new LatLng(lat, lng);
    }

    /// <summary>The corners of the square of the cell: south-west, south-east, north-east, north-west. At a zone
    /// boundary a position of the cell can lie outside of the square.</summary>
    /// <exception cref="LibProximityException"><see cref="ErrorCode.Malformed"/> for a reference that is not a cell.</exception>
    public unsafe LatLng[] Corners()
    {
        double* c = stackalloc double[8];
        fixed (byte* reference = Native.Text(this))
        {
            Native.Check(NativeMethods.lp_cell_corners(reference, c));
        }
        return [new(c[0], c[1]), new(c[2], c[3]), new(c[4], c[5]), new(c[6], c[7])];
    }
}

/// <summary>A point in degrees, WGS 84.</summary>
public readonly record struct LatLng(double Lat, double Lng);

/// <summary>A cell from <see cref="Grid.SnapCenter"/> with its centre, see <see cref="LibProximity.Cell.Center"/>.</summary>
public readonly record struct CellCenter(Cell Cell, LatLng Center);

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

    /// <summary>Snaps a position to its cell and also returns the centre of the cell.</summary>
    public unsafe CellCenter SnapCenter(double lat, double lng)
    {
        lp_buffer cell;
        double centerLat;
        double centerLng;
        Native.Check(NativeMethods.lp_grid_snap_center(_precisionM, lat, lng, &cell, &centerLat, &centerLng));
        return new CellCenter(new Cell(Native.TakeText(cell)), new LatLng(centerLat, centerLng));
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
        var (stickyBytes, cellBytes) = Native.Take(sticky, cell);
        return new StickyCell(stickyBytes, new Cell(Native.DecodeText(cellBytes)));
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

/// <summary>Thresholds of the limits. There are no default values: every field must be larger than 0, except the
/// optional <see cref="ColdStartS"/>. Within <see cref="ColdStartS"/> of the first accepted position a query is at
/// most degraded; 0 turns that off.</summary>
public readonly record struct LimitConfig(
    uint MaxSpeedMS,
    uint LockoutS,
    uint MaxCellsPerHour,
    uint MaxQueryCellsPerTarget,
    uint QueryWindowS,
    uint MaxAccountsPerOrigin,
    uint SybilWindowS,
    uint ColdStartS = 0);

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
        cold_start_s = config.ColdStartS,
    };
}

/// <summary>Kind of a secret for <see cref="Secret.FromBytes"/>.</summary>
public enum SecretKind
{
    /// <summary>The secret of an identity key.</summary>
    Identity = 1,

    /// <summary>The secret of a KEM key pair.</summary>
    Kem = 2,

    /// <summary>The pair key k_AB as its export, 37 bytes. Raw 32 bytes are no export and fail, as a rule with
    /// <see cref="ErrorCode.UnsupportedVersion"/>; a key from another channel comes through
    /// <see cref="Secret.FromChannel"/>.</summary>
    Key = 3,

    /// <summary>The daily server key of the equality test, from <see cref="Pet.NewServerKey"/>.</summary>
    ServerKey = 4,

    /// <summary>The key k_C from a key exchange of purpose Server as its export, 85 bytes. Only
    /// <see cref="Pet.NewServerKey"/> takes it.</summary>
    ServerExchangeKey = 5,
}

/// <summary>What a key exchange is for. Both sides must name the same purpose.</summary>
public enum Purpose
{
    /// <summary>Two parties agree on a pair key.</summary>
    Peer = 1,

    /// <summary>A client and the server agree on the key behind the server key of the equality test.</summary>
    Server = 2,
}

/// <summary>How the identity key of the peer of a key exchange was checked.</summary>
public enum PeerCheck
{
    /// <summary>Not at all: the key as the server delivered it.</summary>
    Unverified = 1,

    /// <summary>By the fingerprint scanned from the peer's QR code.</summary>
    Qr = 2,

    /// <summary>By the 30-digit block typed from the peer's screen.</summary>
    Digits = 3,

    /// <summary>By the fingerprint pinned after an earlier verified exchange with the peer.</summary>
    Pin = 4,
}

/// <summary>The peer of a key exchange: its identity key and how it was checked. The agreed key and the chains made
/// from it are verified only if the peer is. Create it with <see cref="Unverified"/>, <see cref="VerifiedByQr"/> or
/// <see cref="VerifiedByDigits"/>; a proof that does not match the key throws <see cref="ErrorCode.KeyChanged"/> at
/// the start of the exchange.</summary>
public readonly record struct Peer(PeerCheck Check, byte[] IdentityKey, byte[] Proof)
{
    /// <summary>The key as the server delivered it.</summary>
    public static Peer Unverified(byte[] identityKey) => new(PeerCheck.Unverified, identityKey, []);

    /// <summary>The key checked against the 48-byte fingerprint scanned from the peer's QR code.</summary>
    public static Peer VerifiedByQr(byte[] identityKey, byte[] scannedFingerprint) => new(PeerCheck.Qr, identityKey, scannedFingerprint);

    /// <summary>The key checked against the 30 digits typed from the peer's screen (<see cref="Identity.OwnDigits"/>
    /// there). Spaces are ignored.</summary>
    public static Peer VerifiedByDigits(byte[] identityKey, string typed) => new(PeerCheck.Digits, identityKey, Encoding.UTF8.GetBytes(typed));

    /// <summary>The key checked against the fingerprint pinned after an earlier exchange with this peer that was
    /// itself verified, for the new key exchange when the chains end. Never pass a pin of an unverified
    /// exchange.</summary>
    public static Peer VerifiedByPin(byte[] identityKey, byte[] pinnedFingerprint) => new(PeerCheck.Pin, identityKey, pinnedFingerprint);
}

/// <summary>A secret key in the memory of the library. Its bytes leave the library only through <see cref="Export"/>.</summary>
public sealed unsafe class Secret : IDisposable
{
    private readonly NativeHandle _handle;

    internal Secret(lp_secret* secret) =>
        _handle = Native.Own((nint)secret, static pointer => NativeMethods.lp_secret_free((lp_secret*)pointer));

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

    /// <summary>The pair key from an existing end-to-end encrypted channel: 32 bytes that one side drew and sent
    /// there. <paramref name="drewKey"/> is true on that side, which takes the role of the initiator. Overwrites
    /// <paramref name="bytes"/> with zeros.</summary>
    public static Secret FromChannel(Span<byte> bytes, bool drewKey)
    {
        lp_secret* secret;
        try
        {
            Native.RequireLength(bytes, 32);
            fixed (byte* pointer = bytes)
            {
                Native.Check(NativeMethods.lp_secret_from_channel(pointer, Native.Flag(drewKey), &secret));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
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

    /// <summary>The native pointer, only to order the locks of two secrets.</summary>
    internal nint Address => _handle.DangerousGetHandle();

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
        return Native.TakeKeyPair(publicKey, secretKey);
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

    /// <summary>The id of a signed bundle, 48 bytes: SHA-384 of the signed key without its two signatures. It names
    /// the key, for example in a revocation list. Checks no signature.</summary>
    public static unsafe byte[] BundleId(ReadOnlySpan<byte> signedBundle)
    {
        var id = new byte[48];
        fixed (byte* signedPointer = signedBundle, output = id)
        {
            Native.Check(NativeMethods.lp_identity_bundle_id(signedPointer, (nuint)signedBundle.Length, output));
        }
        return id;
    }

    /// <summary>SHA-384 of the identity key, 48 bytes: the content of the QR code that the peer scans.</summary>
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
    /// For display only: it never makes a peer verified.</summary>
    public static unsafe string SafetyNumber(ReadOnlySpan<byte> own, ReadOnlySpan<byte> peer)
    {
        lp_buffer number;
        fixed (byte* ownPointer = own, peerPointer = peer)
        {
            Native.Check(NativeMethods.lp_identity_safety_number(ownPointer, (nuint)own.Length, peerPointer, (nuint)peer.Length, &number));
        }
        return Native.TakeText(number);
    }

    /// <summary>The 30-digit block of the own identity key, for display on the own screen. The peer types it into
    /// <see cref="Peer.VerifiedByDigits"/>.</summary>
    public static unsafe string OwnDigits(ReadOnlySpan<byte> ownIdentityKey)
    {
        lp_buffer digits;
        fixed (byte* own = ownIdentityKey)
        {
            Native.Check(NativeMethods.lp_identity_own_digits(own, (nuint)ownIdentityKey.Length, &digits));
        }
        return Native.TakeText(digits);
    }

    /// <summary>Checks a peer's identity key against the fingerprint pinned at an earlier exchange and returns the
    /// fingerprint to store. Without a pin (<paramref name="pinned"/> null) the key is pinned now.</summary>
    /// <exception cref="LibProximityException"><see cref="ErrorCode.KeyChanged"/> if the key differs from the pin.</exception>
    public static unsafe byte[] CheckPin(byte[]? pinned, ReadOnlySpan<byte> peerIdentityKey)
    {
        if (pinned != null)
        {
            Native.RequireLength(pinned, 48);
        }
        var fingerprint = new byte[48];
        fixed (byte* pin = pinned, peer = peerIdentityKey, output = fingerprint)
        {
            Native.Check(NativeMethods.lp_identity_check_pin(Native.Flag(pinned != null), pin, peer, (nuint)peerIdentityKey.Length, output));
        }
        return fingerprint;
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
        return Native.TakeKeyPair(publicKey, secretKey);
    }
}

/// <summary>The purpose of the exchange, the own KEM secret, signed bundle and identity key, then the peer and its
/// signed bundle.</summary>
public readonly record struct AkeParties(Purpose Purpose, Secret OwnSecret, byte[] OwnSigned, byte[] OwnId, Peer Peer, byte[] PeerSigned);

/// <summary>The agreed key, the identifier of the pair (16 bytes) and the confirmation message for the other side.
/// The key is the pair key, or the server key after an exchange with the server.</summary>
public readonly record struct AkeResult(Secret PairKey, byte[] PairId, byte[] ConfirmMessage);

/// <summary>The agreed key and the identifier of the pair (16 bytes), which <see cref="Pet.Chains"/> takes.</summary>
public readonly record struct AkePair(Secret PairKey, byte[] PairId);

/// <summary>A running authenticated key exchange. Contains secret values.</summary>
public sealed unsafe class AkeState : IDisposable
{
    private readonly NativeHandle _handle;

    // The handle owns the state before the message is copied, so a failing copy does not leak the state.
    private AkeState(lp_ake_state* state, lp_buffer message)
    {
        try
        {
            _handle = Native.Own((nint)state, static pointer => NativeMethods.lp_ake_state_free((lp_ake_state*)pointer));
        }
        catch
        {
            NativeMethods.lp_buffer_free(message);
            throw;
        }
        try
        {
            Message = Native.Take(message);
        }
        catch
        {
            _handle.Dispose();
            throw;
        }
    }

    /// <summary>The message this side sends.</summary>
    public byte[] Message { get; }

    /// <summary>A, step 2. Send <see cref="Message"/> to B.</summary>
    public static AkeState Start(AkeParties parties, ulong nowUnixS)
    {
        ArgumentNullException.ThrowIfNull(parties.OwnSecret);
        var purpose = Native.Byte((int)parties.Purpose);
        var check = Native.Byte((int)parties.Peer.Check);
        lp_ake_state* state;
        lp_buffer message;
        using var secret = parties.OwnSecret.Lease();
        fixed (byte* ownSigned = parties.OwnSigned, ownId = parties.OwnId, peerId = parties.Peer.IdentityKey, proof = parties.Peer.Proof, peerSigned = parties.PeerSigned)
        {
            Native.Check(NativeMethods.lp_ake_start(
                purpose, (lp_secret*)secret.Pointer, ownSigned, Native.Length(parties.OwnSigned), ownId, Native.Length(parties.OwnId),
                check, peerId, Native.Length(parties.Peer.IdentityKey), proof, Native.Length(parties.Peer.Proof),
                peerSigned, Native.Length(parties.PeerSigned), nowUnixS, &state, &message));
        }
        return new AkeState(state, message);
    }

    /// <summary>B, step 3. Send <see cref="Message"/> to A.</summary>
    public static AkeState Respond(AkeParties parties, ReadOnlySpan<byte> initMessage, ulong nowUnixS)
    {
        ArgumentNullException.ThrowIfNull(parties.OwnSecret);
        var purpose = Native.Byte((int)parties.Purpose);
        var check = Native.Byte((int)parties.Peer.Check);
        lp_ake_state* state;
        lp_buffer message;
        using var secret = parties.OwnSecret.Lease();
        fixed (byte* ownSigned = parties.OwnSigned, ownId = parties.OwnId, peerId = parties.Peer.IdentityKey, proof = parties.Peer.Proof, peerSigned = parties.PeerSigned, init = initMessage)
        {
            Native.Check(NativeMethods.lp_ake_respond(
                purpose, (lp_secret*)secret.Pointer, ownSigned, Native.Length(parties.OwnSigned), ownId, Native.Length(parties.OwnId),
                check, peerId, Native.Length(parties.Peer.IdentityKey), proof, Native.Length(parties.Peer.Proof),
                peerSigned, Native.Length(parties.PeerSigned), init, (nuint)initMessage.Length, nowUnixS, &state, &message));
        }
        return new AkeState(state, message);
    }

    /// <summary>A, steps 4 to 6. A message that fits the state uses the state up, also when its confirmation is wrong.</summary>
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
        var (confirmMessage, pairKey) = Native.TakeWithSecret(confirm, key);
        return new AkeResult(pairKey, pairId, confirmMessage);
    }

    /// <summary>B, end of step 6: returns the agreed key and the identifier of the pair. Uses the state up as
    /// <see cref="Finish"/> does.</summary>
    public AkePair Confirm(ReadOnlySpan<byte> confirmMessage)
    {
        var pairId = new byte[16];
        lp_secret* key;
        using var lease = _handle.Lease();
        fixed (byte* confirm = confirmMessage, pairPointer = pairId)
        {
            Native.Check(NativeMethods.lp_ake_confirm((lp_ake_state*)lease.Pointer, confirm, (nuint)confirmMessage.Length, &key, pairPointer));
        }
        return new AkePair(new Secret(key), pairId);
    }

    /// <summary>Erases and frees the state.</summary>
    public void Dispose() => _handle.Dispose();
}

/// <summary>The answer of the server for A and the new state of the server.</summary>
public readonly record struct ServerAnswer(byte[] Batch, byte[] State);

/// <summary>Settings of the chains of a pair. There are no default values. Every field must be the same on both
/// sides. <see cref="Canaries"/> equal to
/// <see cref="Pet.MaxCandidates"/> is recommended. The chains give no batch after <see cref="NotAfterUnixS"/>, at most
/// 30 days after the start, and B sends at most one batch every <see cref="MinIntervalS"/> seconds, a whole multiple of <see cref="SlotS"/>.
/// <see cref="AllowUnverified"/> lets chains start from a key whose peer was not verified; it is local and need not match.
/// Use one <see cref="SideM"/> for every pair of the application: peers who see a person in cells of different sizes
/// can intersect them.</summary>
public readonly record struct PetConfig(uint SideM, uint RadiusM, uint MarginM, uint SlotS, byte Canaries, ulong NotAfterUnixS, uint MinIntervalS, bool AllowUnverified)
{
    internal lp_pet_config Raw() => new()
    {
        side_m = SideM,
        radius_m = RadiusM,
        margin_m = MarginM,
        slot_s = SlotS,
        canaries = Canaries,
        not_after_unix_s = NotAfterUnixS,
        min_interval_s = MinIntervalS,
        allow_unverified = (byte)(AllowUnverified ? 1 : 0),
    };
}

/// <summary>A pair bound to two identities, given by the 48-byte fingerprints of their identity keys. In direction 0
/// the initiator of the key exchange responds, in direction 1 the responder.</summary>
public readonly record struct PairBinding(byte[] PairId, byte[] Initiator, byte[] Responder);

/// <summary>An earlier registration or claim that the server stored, with the 48-byte fingerprint of its sender
/// (<see cref="Pet.ServerKeyPeer"/> of the account that sent it).</summary>
public readonly record struct EarlierRequest(byte[] Message, byte[] SenderFingerprint);

/// <summary>What a chain reports about itself. <see cref="Entries"/> is <c>K + C</c>. <see cref="PeerVerified"/>: the
/// key exchange ran with a verified peer. <see cref="Tampered"/>: a canary failed, every later call throws
/// <see cref="ErrorCode.RunTampered"/>, and the parties need a new key exchange.</summary>
public readonly record struct ChainStatus(ulong Counter, byte Direction, ulong NotAfterUnixS, byte Entries, bool PeerVerified, bool Tampered);

/// <summary>The private equality test of layer 3.</summary>
public static unsafe class Pet
{
    /// <summary>Starts the daily server key from the key of an exchange of purpose <see cref="Purpose.Server"/> and
    /// takes that key out of <paramref name="kC"/>, which is used up. <paramref name="day0"/> is the UTC day of the
    /// exchange, the same on client and server. On an error <paramref name="kC"/> keeps the key.</summary>
    public static Secret NewServerKey(Secret kC, uint day0)
    {
        ArgumentNullException.ThrowIfNull(kC);
        lp_secret* key;
        using (var lease = kC.Lease())
        {
            Native.Check(NativeMethods.lp_pet_server_key_new((lp_secret*)lease.Pointer, day0, &key));
        }
        return new Secret(key);
    }

    /// <summary>Moves the server key to the UTC day of <paramref name="nowUnixS"/>. <paramref name="graceS"/> is the time
    /// after midnight for which the key of the previous day stays, at most 3600; a client passes 0.</summary>
    public static void AdvanceServerKey(Secret serverKey, ulong nowUnixS, uint graceS)
    {
        ArgumentNullException.ThrowIfNull(serverKey);
        using var lease = serverKey.Lease();
        Native.Check(NativeMethods.lp_pet_server_key_advance((lp_secret*)lease.Pointer, nowUnixS, graceS));
    }

    /// <summary>The 48-byte fingerprint of the identity key the key exchange of purpose <c>Server</c> authenticated on the
    /// other side: on the server the client's. The server stores the account under it, and <see cref="ServerRegister"/>
    /// and <see cref="ServerClaim"/> take the sender from it.</summary>
    public static byte[] ServerKeyPeer(Secret serverKey)
    {
        ArgumentNullException.ThrowIfNull(serverKey);
        var fingerprint = new byte[48];
        using var lease = serverKey.Lease();
        fixed (byte* output = fingerprint)
        {
            Native.Check(NativeMethods.lp_pet_server_key_peer((lp_secret*)lease.Pointer, output));
        }
        return fingerprint;
    }

    /// <summary>UTC day of the current server key.</summary>
    public static uint ServerKeyDay(Secret serverKey)
    {
        ArgumentNullException.ThrowIfNull(serverKey);
        uint day;
        using var lease = serverKey.Lease();
        Native.Check(NativeMethods.lp_pet_server_key_day((lp_secret*)lease.Pointer, &day));
        return day;
    }

    /// <summary><c>K</c>, the largest number of candidate cells of the settings.</summary>
    public static byte MaxCandidates(PetConfig config)
    {
        var raw = config.Raw();
        byte k;
        Native.Check(NativeMethods.lp_pet_max_candidates(&raw, &k));
        return k;
    }

    /// <summary>Starts the chain in which this side responds and the one in which it asks, and takes the pair key
    /// out of <paramref name="pairKey"/>, which is used up. The role comes from the key, and each chain keeps it: the
    /// asking chain gives no responder batch, the responding one no initiator batch and no <see cref="Chain.Finish"/>,
    /// with <see cref="ErrorCode.InvalidConfig"/>. <paramref name="pairId"/> has
    /// 16 bytes and comes from the key exchange. <paramref name="previous"/> is the old responding chain after a new
    /// key exchange of the pair: the new one keeps its sticky cell and the time of its last batch, and the old one is
    /// used up and throws <see cref="ErrorCode.Expired"/> from then on. A verified <paramref name="previous"/> with an
    /// unverified <paramref name="pairKey"/> throws <see cref="ErrorCode.InvalidConfig"/>, also with
    /// <see cref="PetConfig.AllowUnverified"/>. On an error the pair key stays in its object and
    /// <paramref name="previous"/> stays as it was.</summary>
    public static (Chain Respond, Chain Ask) Chains(Secret pairKey, ReadOnlySpan<byte> pairId, PetConfig config, ulong nowUnixS, Chain? previous = null)
    {
        ArgumentNullException.ThrowIfNull(pairKey);
        Native.RequireLength(pairId, 16);
        var raw = config.Raw();
        lp_chain* respond, ask;
        using var key = pairKey.Lease();
        fixed (byte* pair = pairId)
        {
            if (previous is null)
            {
                Native.Check(NativeMethods.lp_pet_chains((lp_secret*)key.Pointer, pair, &raw, nowUnixS, null, &respond, &ask));
            }
            else
            {
                using var old = previous.Lease();
                Native.Check(NativeMethods.lp_pet_chains((lp_secret*)key.Pointer, pair, &raw, nowUnixS, (lp_chain*)old.Pointer, &respond, &ask));
            }
        }
        Chain responderChain;
        try
        {
            responderChain = new Chain(respond);
        }
        catch
        {
            NativeMethods.lp_pet_chain_free(ask);
            throw;
        }
        try
        {
            return (responderChain, new Chain(ask));
        }
        catch
        {
            responderChain.Dispose();
            throw;
        }
    }

    /// <summary>Server: keeps a batch from B and returns the new state. <paramref name="bKey"/> is the server key of
    /// the account that holds B's role, advanced to <paramref name="atUnixS"/>, the server's clock. The state is empty
    /// before the first batch. Throws <see cref="ErrorCode.AuthFailed"/> for a wrong tag.</summary>
    public static byte[] ServerStore(Secret bKey, ReadOnlySpan<byte> state, ReadOnlySpan<byte> responderBatch, ulong atUnixS)
    {
        ArgumentNullException.ThrowIfNull(bKey);
        lp_buffer next;
        using var key = bKey.Lease();
        fixed (byte* statePointer = state, batch = responderBatch)
        {
            Native.Check(NativeMethods.lp_pet_server_store((lp_secret*)key.Pointer, statePointer, (nuint)state.Length, batch, (nuint)responderBatch.Length, atUnixS, &next));
        }
        return Native.Take(next);
    }

    /// <summary>
    /// Server: answers a batch from A. <paramref name="aKey"/> is the server key of A's account. A batch from B that arrived more than <paramref name="maxAgeS"/> seconds before
    /// <paramref name="atUnixS"/> throws <see cref="ErrorCode.Expired"/>. Save the new state before the answer goes out,
    /// and only if the stored state still has the revision of <paramref name="state"/> (<see cref="ServerRevision"/>).
    /// </summary>
    public static ServerAnswer ServerEval(Secret aKey, ReadOnlySpan<byte> state, ReadOnlySpan<byte> initiatorBatch, ulong atUnixS, uint maxAgeS)
    {
        ArgumentNullException.ThrowIfNull(aKey);
        lp_buffer answer, next;
        using var key = aKey.Lease();
        fixed (byte* statePointer = state, batch = initiatorBatch)
        {
            Native.Check(NativeMethods.lp_pet_server_eval((lp_secret*)key.Pointer, statePointer, (nuint)state.Length, batch, (nuint)initiatorBatch.Length, atUnixS, maxAgeS, &answer, &next));
        }
        var (batchBytes, stateBytes) = Native.Take(answer, next);
        return new ServerAnswer(batchBytes, stateBytes);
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

    /// <summary>Server: the counters of the batches from B that A can still answer. The server tells A these.</summary>
    public static ulong[] ServerPending(ReadOnlySpan<byte> state)
    {
        lp_buffer counters;
        fixed (byte* statePointer = state)
        {
            Native.Check(NativeMethods.lp_pet_server_pending(statePointer, (nuint)state.Length, &counters));
        }
        var bytes = Native.Take(counters);
        var result = new ulong[bytes.Length / 8];
        for (var i = 0; i < result.Length; i++)
        {
            result[i] = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(bytes.AsSpan(8 * i));
        }
        return result;
    }

    /// <summary>Client: the registration after a key exchange of purpose <see cref="Purpose.Peer"/>.
    /// <paramref name="initiatorId"/> sent <paramref name="initMessage"/>, <paramref name="responderId"/> sent
    /// <paramref name="respMessage"/>. <paramref name="serverKey"/> is this client's server key of today.</summary>
    public static byte[] Registration(Secret serverKey, ReadOnlySpan<byte> initiatorId, ReadOnlySpan<byte> responderId, ReadOnlySpan<byte> initMessage, ReadOnlySpan<byte> respMessage)
    {
        ArgumentNullException.ThrowIfNull(serverKey);
        lp_buffer registration;
        using var key = serverKey.Lease();
        fixed (byte* initiator = initiatorId, responder = responderId, init = initMessage, resp = respMessage)
        {
            Native.Check(NativeMethods.lp_pet_registration((lp_secret*)key.Pointer, initiator, (nuint)initiatorId.Length, responder, (nuint)responderId.Length,
                init, (nuint)initMessage.Length, resp, (nuint)respMessage.Length, &registration));
        }
        return Native.Take(registration);
    }

    /// <summary>Client: the claim of a pair whose key came over an existing channel. <paramref name="ownId"/> is this
    /// client's identity key, <paramref name="peerId"/> the other side's; the role of <paramref name="pairKey"/>,
    /// which stays in its object, puts them in order.</summary>
    public static byte[] Claim(Secret serverKey, ReadOnlySpan<byte> ownId, ReadOnlySpan<byte> peerId, Secret pairKey, ReadOnlySpan<byte> pairId)
    {
        ArgumentNullException.ThrowIfNull(serverKey);
        ArgumentNullException.ThrowIfNull(pairKey);
        Native.RequireLength(pairId, 16);
        lp_buffer claim;
        // Locks in address order, so two calls with the keys in opposite order cannot block each other. The lock is
        // reentrant, so one object as both keys works too.
        var (first, second) = serverKey.Address <= pairKey.Address ? (serverKey, pairKey) : (pairKey, serverKey);
        using var firstLease = first.Lease();
        using var secondLease = second.Lease();
        var (server, pairPointer) = ReferenceEquals(first, serverKey) ? (firstLease.Pointer, secondLease.Pointer) : (secondLease.Pointer, firstLease.Pointer);
        fixed (byte* own = ownId, peer = peerId, pair = pairId)
        {
            Native.Check(NativeMethods.lp_pet_claim((lp_secret*)server, own, (nuint)ownId.Length, peer, (nuint)peerId.Length, (lp_secret*)pairPointer, pair, &claim));
        }
        return Native.Take(claim);
    }

    /// <summary>Server: the <c>pair_id</c> under which to store a registration and look up an earlier one.</summary>
    public static byte[] RegistrationPairId(ReadOnlySpan<byte> registration)
    {
        var pairId = new byte[16];
        fixed (byte* message = registration, output = pairId)
        {
            Native.Check(NativeMethods.lp_pet_registration_pair_id(message, (nuint)registration.Length, output));
        }
        return pairId;
    }

    /// <summary>Server: the <c>pair_id</c> a claim names.</summary>
    public static byte[] ClaimPairId(ReadOnlySpan<byte> claim)
    {
        var pairId = new byte[16];
        fixed (byte* message = claim, output = pairId)
        {
            Native.Check(NativeMethods.lp_pet_claim_pair_id(message, (nuint)claim.Length, output));
        }
        return pairId;
    }

    /// <summary>
    /// Server: handles a registration from the account whose server key is <paramref name="serverKey"/>. The sender is
    /// the identity that account's key exchange with the server authenticated (<see cref="ServerKeyPeer"/>). Without
    /// <paramref name="earlier"/> it returns null: store the registration and the sender's fingerprint under
    /// <see cref="RegistrationPairId"/>. With the stored registration of that pair it
    /// returns the binding once two different named identities sent the same content. Throws
    /// <see cref="ErrorCode.AuthFailed"/> for a wrong tag, a sender the registration does not name, or a pair that
    /// <paramref name="alreadyBound"/> says is bound.
    /// </summary>
    public static PairBinding? ServerRegister(Secret serverKey, ReadOnlySpan<byte> registration, ulong atUnixS, EarlierRequest? earlier, bool alreadyBound) =>
        Bind(true, serverKey, registration, atUnixS, earlier, alreadyBound);

    /// <summary>Server: <see cref="ServerRegister"/> for a claim.</summary>
    public static PairBinding? ServerClaim(Secret serverKey, ReadOnlySpan<byte> claim, ulong atUnixS, EarlierRequest? earlier, bool alreadyBound) =>
        Bind(false, serverKey, claim, atUnixS, earlier, alreadyBound);

    private static PairBinding? Bind(bool registration, Secret serverKey, ReadOnlySpan<byte> request, ulong atUnixS, EarlierRequest? earlier, bool alreadyBound)
    {
        ArgumentNullException.ThrowIfNull(serverKey);
        if (earlier is { } stored)
        {
            Native.RequireLength(stored.SenderFingerprint, 48);
        }
        var (pairId, initiator, responder) = (new byte[16], new byte[48], new byte[48]);
        bool bound;
        using var key = serverKey.Lease();
        fixed (byte* message = request, earlierMessage = earlier?.Message, earlierSender = earlier?.SenderFingerprint,
            pairOut = pairId, initiatorOut = initiator, responderOut = responder)
        {
            var earlierLength = Native.Length(earlier?.Message);
            Native.Check(registration
                ? NativeMethods.lp_pet_server_register((lp_secret*)key.Pointer, message, (nuint)request.Length, atUnixS,
                    Native.Flag(earlier != null), earlierMessage, earlierLength, earlierSender, Native.Flag(alreadyBound), &bound, pairOut, initiatorOut, responderOut)
                : NativeMethods.lp_pet_server_claim((lp_secret*)key.Pointer, message, (nuint)request.Length, atUnixS,
                    Native.Flag(earlier != null), earlierMessage, earlierLength, earlierSender, Native.Flag(alreadyBound), &bound, pairOut, initiatorOut, responderOut));
        }
        return bound ? new PairBinding(pairId, initiator, responder) : null;
    }
}

/// <summary>Chain key of one direction.</summary>
public sealed unsafe class Chain : IDisposable
{
    private readonly NativeHandle _handle;

    internal Chain(lp_chain* chain) =>
        _handle = Native.Own((nint)chain, static pointer => NativeMethods.lp_pet_chain_free((lp_chain*)pointer));

    internal HandleLease Lease() => _handle.Lease();

    /// <summary>The native pointer, only to order the locks of two chains.</summary>
    internal nint Address => _handle.DangerousGetHandle();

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

    /// <summary>Exports the chain so a device can keep it across restarts. It holds B's last cell: store the bytes
    /// like a key, on the device only.</summary>
    public byte[] Export()
    {
        lp_buffer exported;
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_chain_export((lp_chain*)lease.Pointer, &exported));
        return Native.Take(exported);
    }

    /// <summary>Advances the chain to a larger counter and erases the old chain keys. A step to the current counter
    /// does nothing as long as that counter has not given its batch.</summary>
    public void Advance(ulong toCounter)
    {
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_chain_advance((lp_chain*)lease.Pointer, toCounter));
    }

    /// <summary>What the chain reports about itself.</summary>
    public ChainStatus Status()
    {
        ulong counter, notAfter;
        byte direction, entries;
        bool verified, tampered;
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_chain_status((lp_chain*)lease.Pointer, &counter, &direction, &notAfter, &entries, &verified, &tampered));
        return new ChainStatus(counter, direction, notAfter, entries, verified, tampered);
    }

    /// <summary>B: masks the own sticky cell of <paramref name="position"/>, or without a position a value that
    /// matches nothing. <paramref name="serverKey"/> is B's server key of today. Upload on a fixed schedule, never
    /// because the position changed. The call moves the chain to the next counter, so the batch cannot be created
    /// again: keep it until it is sent. Throws <see cref="ErrorCode.Expired"/> after the end of the chain and
    /// <see cref="ErrorCode.TooSoon"/> within the minimum interval. On an error the chain stays as it was.</summary>
    public byte[] ResponderBatch(Secret serverKey, (double Lat, double Lng)? position, ulong nowUnixS) =>
        Batch(serverKey, position, nowUnixS, responder: true);

    /// <summary>A: masks every cell near <paramref name="position"/>, or without a position padding only. Advance the
    /// chain to B's counter first. A counter gives one batch: a second call throws
    /// <see cref="ErrorCode.StaleCounter"/>.</summary>
    public byte[] InitiatorBatch(Secret serverKey, (double Lat, double Lng)? position, ulong nowUnixS) =>
        Batch(serverKey, position, nowUnixS, responder: false);

    private byte[] Batch(Secret serverKey, (double Lat, double Lng)? position, ulong nowUnixS, bool responder)
    {
        ArgumentNullException.ThrowIfNull(serverKey);
        var (lat, lng) = position ?? (0, 0);
        lp_buffer batch;
        using var lease = _handle.Lease();
        using var key = serverKey.Lease();
        Native.Check(responder
            ? NativeMethods.lp_pet_responder_batch((lp_chain*)lease.Pointer, (lp_secret*)key.Pointer, Native.Flag(position.HasValue), lat, lng, nowUnixS, &batch)
            : NativeMethods.lp_pet_initiator_batch((lp_chain*)lease.Pointer, (lp_secret*)key.Pointer, Native.Flag(position.HasValue), lat, lng, nowUnixS, &batch));
        return Native.Take(batch);
    }

    /// <summary>A: true if one of A's candidate cells equals B's cell. A result moves the chain to the next counter.
    /// Throws <see cref="ErrorCode.RunTampered"/> if a canary failed; the chain then refuses every call, store its
    /// export too.</summary>
    public bool Finish(ReadOnlySpan<byte> serverBatch)
    {
        bool close;
        using var lease = _handle.Lease();
        fixed (byte* batch = serverBatch)
        {
            Native.Check(NativeMethods.lp_pet_finish((lp_chain*)lease.Pointer, batch, (nuint)serverBatch.Length, &close));
        }
        return close;
    }

    /// <summary>Erases and frees the chain key.</summary>
    public void Dispose() => _handle.Dispose();
}

/// <summary>The two batches of one slot of a <see cref="Client"/>. Send both, every slot.
/// <see cref="CandidatesDropped"/> is true if the position had more candidate cells than <c>K</c>: the asking batch
/// then cannot match, but is sent all the same.</summary>
public readonly record struct Outgoing(byte[] Responder, byte[] Initiator, bool CandidatesDropped);

/// <summary>Both directions of one pair on a fixed schedule. Slots are <c>MinIntervalS</c> long and aligned to Unix
/// time; every slot gives one batch in which the device responds and one in which it asks, of fixed sizes, with or
/// without a position and whatever the last result was. Use it instead of the batch methods of <see cref="Chain"/>.</summary>
public sealed unsafe class Client : IDisposable
{
    private readonly NativeHandle _handle;

    private Client(NativeHandle handle) => _handle = handle;

    /// <summary>Wraps a client of the library and frees it if the wrapper cannot be created.</summary>
    private static Client Wrap(lp_client* client)
    {
        var handle = Native.Own((nint)client, static pointer => NativeMethods.lp_pet_client_free((lp_client*)pointer));
        try
        {
            return new Client(handle);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>Takes the two chains of <see cref="Pet.Chains"/> and a copy of the server key, which stays usable.
    /// On success both chains are used up; dispose them all the same. Throws <see cref="ErrorCode.InvalidConfig"/>
    /// for chains of different pairs or settings or swapped chains, which then stay as they were.</summary>
    public static Client Create(Chain respond, Chain ask, Secret serverKey)
    {
        ArgumentNullException.ThrowIfNull(respond);
        ArgumentNullException.ThrowIfNull(ask);
        ArgumentNullException.ThrowIfNull(serverKey);
        lp_client* client;
        // Locks the chains in address order, so two calls with them in opposite order cannot block each other. The
        // lock is reentrant, so one chain as both reaches the library, which refuses it.
        var (first, second) = respond.Address <= ask.Address ? (respond, ask) : (ask, respond);
        using (var firstLease = first.Lease())
        using (var secondLease = second.Lease())
        using (var key = serverKey.Lease())
        {
            var (respondPointer, askPointer) = ReferenceEquals(first, respond)
                ? (firstLease.Pointer, secondLease.Pointer)
                : (secondLease.Pointer, firstLease.Pointer);
            Native.Check(NativeMethods.lp_pet_client_new((lp_chain*)respondPointer, (lp_chain*)askPointer, (lp_secret*)key.Pointer, &client));
        }
        return Wrap(client);
    }

    /// <summary>Reads an exported client.</summary>
    public static Client FromBytes(ReadOnlySpan<byte> bytes)
    {
        lp_client* client;
        fixed (byte* pointer = bytes)
        {
            Native.Check(NativeMethods.lp_pet_client_import(pointer, (nuint)bytes.Length, &client));
        }
        return Wrap(client);
    }

    /// <summary>Both chains and the server key, 309 or 349 bytes. It holds keys and the last cell: store it like a
    /// key, on the device only and excluded from backups.</summary>
    public byte[] Export()
    {
        lp_buffer exported;
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_client_export((lp_client*)lease.Pointer, &exported));
        return Native.Take(exported);
    }

    /// <summary>The batches of the slot of <paramref name="nowUnixS"/>, with or without a position. All or nothing:
    /// on an error the client stays as it was. Store <see cref="Export"/> before the batches are sent. Throws
    /// <see cref="ErrorCode.TooSoon"/> before <see cref="NextTickUnixS"/>, <see cref="ErrorCode.Expired"/> after the
    /// end of the chains or a renewal, <see cref="ErrorCode.RunTampered"/> once a canary failed.</summary>
    public Outgoing Tick((double Lat, double Lng)? position, ulong nowUnixS)
    {
        var (lat, lng) = position ?? (0, 0);
        lp_buffer responder, initiator;
        bool dropped;
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_client_tick((lp_client*)lease.Pointer, Native.Flag(position.HasValue), lat, lng, nowUnixS, &responder, &initiator, &dropped));
        var (responderBytes, initiatorBytes) = Native.Take(responder, initiator);
        return new Outgoing(responderBytes, initiatorBytes, dropped);
    }

    /// <summary>Reads the server's answer to the own asking batch: true if the two are close. Keep the result on the
    /// device; nothing the server or the network can see may depend on it. Throws <see cref="ErrorCode.RunTampered"/>
    /// if a canary failed.</summary>
    public bool Process(ReadOnlySpan<byte> serverBatch)
    {
        bool close;
        using var lease = _handle.Lease();
        fixed (byte* batch = serverBatch)
        {
            Native.Check(NativeMethods.lp_pet_client_process((lp_client*)lease.Pointer, batch, (nuint)serverBatch.Length, &close));
        }
        return close;
    }

    /// <summary>Earliest Unix time of the next <see cref="Tick"/>.</summary>
    public ulong NextTickUnixS()
    {
        ulong next;
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_client_next_tick((lp_client*)lease.Pointer, &next));
        return next;
    }

    /// <summary>True once a canary failed. The pair then needs a new key exchange.</summary>
    public bool Tampered()
    {
        bool tampered;
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_client_tampered((lp_client*)lease.Pointer, &tampered));
        return tampered;
    }

    /// <summary>The client after a new key exchange. Takes the pair key out of <paramref name="pairKey"/>; the new
    /// client keeps the sticky cell and the time of the last batch. With a shorter minimum interval its first tick
    /// waits for the end of the old slot. On success this client is used up and throws
    /// <see cref="ErrorCode.Expired"/>; dispose it and delete its stored export. An unverified key after a
    /// verified one throws <see cref="ErrorCode.InvalidConfig"/>. On an error it and the pair key stay as they were.</summary>
    public Client Renew(Secret pairKey, ReadOnlySpan<byte> pairId, PetConfig config, ulong nowUnixS)
    {
        ArgumentNullException.ThrowIfNull(pairKey);
        Native.RequireLength(pairId, 16);
        var raw = config.Raw();
        lp_client* renewed;
        using (var lease = _handle.Lease())
        using (var key = pairKey.Lease())
        {
            fixed (byte* pair = pairId)
            {
                Native.Check(NativeMethods.lp_pet_client_renew((lp_client*)lease.Pointer, (lp_secret*)key.Pointer, pair, &raw, nowUnixS, &renewed));
            }
        }
        return Wrap(renewed);
    }

    /// <summary>Erases and frees the client.</summary>
    public void Dispose() => _handle.Dispose();
}

/// <summary>The version of the C ABI.</summary>
public static unsafe class Abi
{
    /// <summary>The version of the C ABI this wrapper was built for. If the library reports another, or has no
    /// <c>lp_abi_version</c>, every call into it throws a <see cref="TypeInitializationException"/> whose inner
    /// exception carries <see cref="ErrorCode.UnsupportedVersion"/>.</summary>
    public const uint Version = 2;

    /// <summary>Set once the loaded library passed the version check, which runs before the first call into it. The
    /// smoke test reads it to show that the check ran.</summary>
    internal static bool Checked;

    /// <summary>The version the loaded library reports.</summary>
    public static uint LibraryVersion()
    {
        uint version;
        Native.Check(NativeMethods.lp_abi_version(&version));
        return version;
    }
}

internal static unsafe partial class NativeMethods
{
    // An explicit static constructor makes the type initialization precise: the runtime runs it before the first
    // call of any method of the class, the P/Invoke methods included. A library of another C ABI would read the
    // arguments wrongly.
    static NativeMethods()
    {
        uint version;
        int code;
        try
        {
            code = lp_abi_version(&version);
        }
        catch (EntryPointNotFoundException)
        {
            // A library from before the version function.
            throw new LibProximityException(ErrorCode.UnsupportedVersion);
        }
        if (code != 0 || version != Abi.Version)
        {
            throw new LibProximityException(ErrorCode.UnsupportedVersion);
        }
        Abi.Checked = true;
    }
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
    /// <summary>A flag of the C ABI: 1 for true, 0 for false.</summary>
    public static byte Flag(bool value) => value ? (byte)1 : (byte)0;

    public static void Check(int code)
    {
        if (code != 0)
        {
            throw new LibProximityException((ErrorCode)code);
        }
    }

    /// <summary>Copies a buffer of the library and returns it to the library, which erases it. The buffer is freed
    /// also when the copy fails, for example for lack of memory.</summary>
    public static byte[] Take(lp_buffer buffer)
    {
        try
        {
            return new ReadOnlySpan<byte>(buffer.ptr, checked((int)buffer.len)).ToArray();
        }
        finally
        {
            NativeMethods.lp_buffer_free(buffer);
        }
    }

    /// <summary>Takes two buffers of one call. The second is freed even if the copy of the first fails.</summary>
    public static (byte[] First, byte[] Second) Take(lp_buffer first, lp_buffer second)
    {
        byte[] firstCopy;
        try
        {
            firstCopy = Take(first);
        }
        catch
        {
            NativeMethods.lp_buffer_free(second);
            throw;
        }
        return (firstCopy, Take(second));
    }

    /// <summary>A cell reference in a buffer ends with a NUL byte that the length counts.</summary>
    public static string TakeText(lp_buffer buffer) => DecodeText(Take(buffer));

    /// <summary>The reference of a cell from the bytes of a buffer, without the NUL byte.</summary>
    public static string DecodeText(byte[] bytes) => Encoding.UTF8.GetString(bytes, 0, bytes.Length - 1);

    /// <summary>Wraps the pointer into a handle that frees it, also when the handle cannot be created.</summary>
    public static NativeHandle Own(nint pointer, Action<nint> free)
    {
        try
        {
            return new NativeHandle(pointer, free);
        }
        catch
        {
            free(pointer);
            throw;
        }
    }

    public static KeyPair TakeKeyPair(lp_buffer publicKey, lp_secret* secretKey)
    {
        var (bytes, secret) = TakeWithSecret(publicKey, secretKey);
        return new KeyPair(bytes, secret);
    }

    /// <summary>Takes a buffer and a secret of one call. Both are freed if either step fails.</summary>
    public static (byte[] Bytes, Secret Secret) TakeWithSecret(lp_buffer buffer, lp_secret* secretKey)
    {
        Secret secret;
        try
        {
            secret = new Secret(secretKey);
        }
        catch
        {
            NativeMethods.lp_buffer_free(buffer);
            throw;
        }
        try
        {
            return (Take(buffer), secret);
        }
        catch
        {
            secret.Dispose();
            throw;
        }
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
