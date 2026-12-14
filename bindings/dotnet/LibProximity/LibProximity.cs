using System;
using System.Threading;
using System.Runtime.InteropServices;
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
}

/// <summary>A call into libproximity failed.</summary>
public sealed class LibProximityException(ErrorCode code) : Exception($"libproximity: {code} ({(int)code})")
{
    /// <summary>The code from the error model.</summary>
    public ErrorCode Code { get; } = code;
}

/// <summary>A cell of the grid. The reference, for example <c>33UXP04</c>, is the only thing the app stores.</summary>
public readonly record struct Cell(string Reference);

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

    /// <summary>Snaps a position, but changes the cell only in a new time slot and beyond the margin.</summary>
    public unsafe (Cell Cell, ulong Slot) SnapSticky(Cell previous, ulong previousSlot, double lat, double lng, uint marginM, ulong atUnixS, uint intervalS)
    {
        lp_buffer cell;
        ulong slot;
        fixed (byte* reference = Native.Text(previous))
        {
            Native.Check(NativeMethods.lp_grid_snap_sticky(_precisionM, reference, lat, lng, marginM, previousSlot, atUnixS, intervalS, &cell, &slot));
        }
        return (new Cell(Native.TakeText(cell)), slot);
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
    /// <summary>Checks a new own position.</summary>
    public static unsafe LimitResult CheckMove(LimitConfig config, ReadOnlySpan<byte> state, Cell to, long atUnixS)
    {
        var raw = Raw(config);
        byte decision;
        lp_buffer next;
        fixed (byte* statePointer = state, reference = Native.Text(to))
        {
            Native.Check(NativeMethods.lp_limits_check_move(&raw, statePointer, (nuint)state.Length, reference, atUnixS, &decision, &next));
        }
        return new LimitResult((Decision)decision, Native.Take(next));
    }

    /// <summary>Checks a query for a target (16 bytes) from the own cell.</summary>
    public static unsafe LimitResult CheckQuery(LimitConfig config, ReadOnlySpan<byte> state, ReadOnlySpan<byte> target, Cell from, long atUnixS)
    {
        Native.RequireLength(target, 16);
        var raw = Raw(config);
        byte decision;
        lp_buffer next;
        fixed (byte* statePointer = state, targetPointer = target, reference = Native.Text(from))
        {
            Native.Check(NativeMethods.lp_limits_check_query(&raw, statePointer, (nuint)state.Length, targetPointer, reference, atUnixS, &decision, &next));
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

/// <summary>A public key and its secret, both in the message format v1. Store the secret like a key.</summary>
public readonly record struct KeyPair(byte[] PublicKey, byte[] SecretKey);

/// <summary>Identity keys: ECDSA P-384 and ML-DSA-87, only for the hybrid signature.</summary>
public static class Identity
{
    /// <summary>Generates an identity key.</summary>
    public static unsafe KeyPair Generate()
    {
        lp_buffer publicKey, secretKey;
        Native.Check(NativeMethods.lp_identity_generate(&publicKey, &secretKey));
        return new KeyPair(Native.Take(publicKey), Native.Take(secretKey));
    }

    /// <summary>Signs a public KEM bundle with a validity period.</summary>
    public static unsafe byte[] SignBundle(ReadOnlySpan<byte> identitySecret, ReadOnlySpan<byte> bundle, ulong notBeforeUnixS, ulong notAfterUnixS)
    {
        lp_buffer signed;
        fixed (byte* secretPointer = identitySecret, bundlePointer = bundle)
        {
            Native.Check(NativeMethods.lp_identity_sign_bundle(secretPointer, (nuint)identitySecret.Length, bundlePointer, (nuint)bundle.Length, notBeforeUnixS, notAfterUnixS, &signed));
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
}

/// <summary>KEM keys: ECDH P-384 and ML-KEM-1024.</summary>
public static class Kem
{
    /// <summary>Generates a KEM key pair.</summary>
    public static unsafe KeyPair Keypair()
    {
        lp_buffer publicKey, secretKey;
        Native.Check(NativeMethods.lp_kem_keypair(&publicKey, &secretKey));
        return new KeyPair(Native.Take(publicKey), Native.Take(secretKey));
    }
}

/// <summary>The own secret bundle, signed bundle and identity key, then the identity key and signed bundle of the peer.</summary>
public readonly record struct AkeParties(byte[] OwnSecret, byte[] OwnSigned, byte[] OwnId, byte[] PeerId, byte[] PeerSigned);

/// <summary>The pair key (32 bytes), the identifier of the pair (16 bytes) and the confirmation message for the other side.</summary>
public readonly record struct AkeResult(byte[] PairKey, byte[] PairId, byte[] ConfirmMessage);

/// <summary>The pair key (32 bytes) and the identifier of the pair (16 bytes), which <see cref="Pet.Chains"/> takes.</summary>
public readonly record struct Pair(byte[] PairKey, byte[] PairId);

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
        lp_ake_state* state;
        lp_buffer message;
        fixed (byte* ownSecret = parties.OwnSecret, ownSigned = parties.OwnSigned, ownId = parties.OwnId, peerId = parties.PeerId, peerSigned = parties.PeerSigned)
        {
            Native.Check(NativeMethods.lp_ake_start(
                ownSecret, Native.Length(parties.OwnSecret), ownSigned, Native.Length(parties.OwnSigned), ownId, Native.Length(parties.OwnId),
                peerId, Native.Length(parties.PeerId), peerSigned, Native.Length(parties.PeerSigned), nowUnixS, &state, &message));
        }
        return new AkeState(state, Native.Take(message));
    }

    /// <summary>B, step 3. Send <see cref="Message"/> to A.</summary>
    public static AkeState Respond(AkeParties parties, ReadOnlySpan<byte> initMessage, ulong nowUnixS)
    {
        lp_ake_state* state;
        lp_buffer message;
        fixed (byte* ownSecret = parties.OwnSecret, ownSigned = parties.OwnSigned, ownId = parties.OwnId, peerId = parties.PeerId, peerSigned = parties.PeerSigned, init = initMessage)
        {
            Native.Check(NativeMethods.lp_ake_respond(
                ownSecret, Native.Length(parties.OwnSecret), ownSigned, Native.Length(parties.OwnSigned), ownId, Native.Length(parties.OwnId),
                peerId, Native.Length(parties.PeerId), peerSigned, Native.Length(parties.PeerSigned), init, (nuint)initMessage.Length, nowUnixS, &state, &message));
        }
        return new AkeState(state, Native.Take(message));
    }

    /// <summary>A, step 4. The state is used up.</summary>
    public AkeResult Finish(ReadOnlySpan<byte> respMessage)
    {
        var (key, pairId) = (new byte[32], new byte[16]);
        lp_buffer confirm;
        using var lease = _handle.Lease();
        fixed (byte* resp = respMessage, keyPointer = key, pairPointer = pairId)
        {
            Native.Check(NativeMethods.lp_ake_finish((lp_ake_state*)lease.Pointer, resp, (nuint)respMessage.Length, keyPointer, pairPointer, &confirm));
        }
        return new AkeResult(key, pairId, Native.Take(confirm));
    }

    /// <summary>B, step 5: returns the pair key and the identifier of the pair. The state is used up.</summary>
    public Pair Confirm(ReadOnlySpan<byte> confirmMessage)
    {
        var (key, pairId) = (new byte[32], new byte[16]);
        using var lease = _handle.Lease();
        fixed (byte* confirm = confirmMessage, keyPointer = key, pairPointer = pairId)
        {
            Native.Check(NativeMethods.lp_ake_confirm((lp_ake_state*)lease.Pointer, confirm, (nuint)confirmMessage.Length, keyPointer, pairPointer));
        }
        return new Pair(key, pairId);
    }

    /// <summary>Erases and frees the state.</summary>
    public void Dispose() => _handle.Dispose();
}

/// <summary>The answer of the server for A and the new state of the server.</summary>
public readonly record struct ServerAnswer(byte[] Message, byte[] State);

/// <summary>The private equality test of layer 3.</summary>
public static unsafe class Pet
{
    /// <summary>The number of the hexagonal cell of a position. <paramref name="grid"/> is 0 to 2, the side length at least 1000 m.</summary>
    public static uint Cell(byte grid, uint sideM, double lat, double lng)
    {
        uint cell;
        Native.Check(NativeMethods.lp_pet_cell(grid, sideM, lat, lng, &cell));
        return cell;
    }

    /// <summary>Starts one chain per direction from the pair key (32 bytes), which is overwritten with zeros.
    /// <paramref name="pairId"/> has 16 bytes and comes from the key exchange.</summary>
    public static (Chain Direction0, Chain Direction1) Chains(Span<byte> pairKey, ReadOnlySpan<byte> pairId)
    {
        Native.RequireLength(pairKey, 32);
        Native.RequireLength(pairId, 16);
        lp_chain* direction0, direction1;
        fixed (byte* key = pairKey, pair = pairId)
        {
            Native.Check(NativeMethods.lp_pet_chains(key, pair, &direction0, &direction1));
        }
        return (new Chain(direction0), new Chain(direction1));
    }

    /// <summary>Server: keeps a message from B and returns the new state. The state is empty before the first message.</summary>
    public static byte[] ServerStore(ReadOnlySpan<byte> state, ReadOnlySpan<byte> responderMessage)
    {
        lp_buffer next;
        fixed (byte* statePointer = state, message = responderMessage)
        {
            Native.Check(NativeMethods.lp_pet_server_store(statePointer, (nuint)state.Length, message, (nuint)responderMessage.Length, &next));
        }
        return Native.Take(next);
    }

    /// <summary>Server: answers a message from A. Save the new state in the same indivisible step.
    /// <paramref name="serverKey"/> has 32 bytes.</summary>
    public static ServerAnswer ServerEval(ReadOnlySpan<byte> serverKey, ReadOnlySpan<byte> state, ReadOnlySpan<byte> initiatorMessage)
    {
        Native.RequireLength(serverKey, 32);
        lp_buffer answer, next;
        fixed (byte* key = serverKey, statePointer = state, message = initiatorMessage)
        {
            Native.Check(NativeMethods.lp_pet_server_eval(key, statePointer, (nuint)state.Length, message, (nuint)initiatorMessage.Length, &answer, &next));
        }
        return new ServerAnswer(Native.Take(answer), Native.Take(next));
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

    /// <summary>Advances the chain to a larger counter and erases the old chain key.</summary>
    public void Advance(ulong toCounter)
    {
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_chain_advance((lp_chain*)lease.Pointer, toCounter));
    }

    /// <summary>B: masks the own cell. <paramref name="serverKey"/> has 32 bytes. A counter gives one message:
    /// a second call at the same counter throws <see cref="ErrorCode.StaleCounter"/>.</summary>
    public byte[] ResponderMsg(ReadOnlySpan<byte> serverKey, byte grid, uint cell)
    {
        Native.RequireLength(serverKey, 32);
        lp_buffer message;
        using var lease = _handle.Lease();
        fixed (byte* key = serverKey)
        {
            Native.Check(NativeMethods.lp_pet_responder_msg((lp_chain*)lease.Pointer, key, grid, cell, &message));
        }
        return Native.Take(message);
    }

    /// <summary>A: masks the own cell. A counter gives one message, as in <see cref="ResponderMsg"/>.</summary>
    public byte[] InitiatorMsg(byte grid, uint cell)
    {
        lp_buffer message;
        using var lease = _handle.Lease();
        Native.Check(NativeMethods.lp_pet_initiator_msg((lp_chain*)lease.Pointer, grid, cell, &message));
        return Native.Take(message);
    }

    /// <summary>A: true when both sides are in the same cell of this grid.</summary>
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

    /// <summary>The reference of a cell as a C string.</summary>
    public static byte[] Text(Cell cell)
    {
        ArgumentNullException.ThrowIfNull(cell.Reference);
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
}
