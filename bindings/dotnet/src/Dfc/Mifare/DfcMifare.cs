namespace Dfc.Mifare;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using Dfc.Interop;

/// <summary>The kind of card to be, or to talk to.</summary>
public enum DfcMifareType : uint
{
    /// <summary>MIFARE Mini.</summary>
    Mini = Native.DFC_FFI_MIFARE_MINI,

    /// <summary>MIFARE Classic 1K.</summary>
    Classic1K = Native.DFC_FFI_MIFARE_CLASSIC_1K,

    /// <summary>MIFARE Classic 4K.</summary>
    Classic4K = Native.DFC_FFI_MIFARE_CLASSIC_4K,

    /// <summary>Original Ultralight.</summary>
    Ultralight = Native.DFC_FFI_MIFARE_ULTRALIGHT,

    /// <summary>Ultralight C.</summary>
    UltralightC = Native.DFC_FFI_MIFARE_ULTRALIGHT_C,

    /// <summary>Ultralight EV1.</summary>
    UltralightEv1 = Native.DFC_FFI_MIFARE_ULTRALIGHT_EV1,

    /// <summary>Ultralight AES.</summary>
    UltralightAes = Native.DFC_FFI_MIFARE_ULTRALIGHT_AES,

    /// <summary>MIFARE Plus.</summary>
    Plus = Native.DFC_FFI_MIFARE_PLUS,

    /// <summary>Ultimate Magic Card.</summary>
    Gen4 = Native.DFC_FFI_MIFARE_GEN4,
}

/// <summary>How a specimen differs from the usual silicon; <c>ffi/dfc_ffi_mifare.h</c> describes each.</summary>
[Flags]
public enum DfcMifareBehaviors : uint
{
    /// <summary>A genuine card.</summary>
    None = 0,

    /// <summary>Predictable nonces.</summary>
    WeakNonce = Native.DFC_FFI_MIFARE_WEAK_NONCE,

    /// <summary>A fixed nonce.</summary>
    StaticNonce = Native.DFC_FFI_MIFARE_STATIC_NONCE,

    /// <summary>A readable key B still opens.</summary>
    ReadableKeyBHasAccess = Native.DFC_FFI_MIFARE_READABLE_KEY_B_HAS_ACCESS,

    /// <summary>Challenges beyond the last sector.</summary>
    ChallengePastEnd = Native.DFC_FFI_MIFARE_CHALLENGE_PAST_END,

    /// <summary>Takes the modulation command.</summary>
    SetModType = Native.DFC_FFI_MIFARE_SET_MOD_TYPE,

    /// <summary>Answers a failed login.</summary>
    RefusesFailedLogin = Native.DFC_FFI_MIFARE_REFUSES_FAILED_LOGIN,

    /// <summary>Silent where NXP refuses.</summary>
    IgnoresUnknownCommands = Native.DFC_FFI_MIFARE_IGNORES_UNKNOWN_COMMANDS,

    /// <summary>A Plus with level 2.</summary>
    HasLevel2 = Native.DFC_FFI_MIFARE_HAS_LEVEL2,

    /// <summary>No signature command.</summary>
    RefusesReadSignature = Native.DFC_FFI_MIFARE_REFUSES_READ_SIGNATURE,

    /// <summary>A full counter takes zero.</summary>
    FullCounterTakesZero = Native.DFC_FFI_MIFARE_FULL_COUNTER_TAKES_ZERO,

    /// <summary>Refuses with 5 instead of 4.</summary>
    RefusesWith5 = Native.DFC_FFI_MIFARE_REFUSES_WITH_5,

    /// <summary>A Gen 1a magic card.</summary>
    Gen1ABackdoor = Native.DFC_FFI_MIFARE_GEN1A_BACKDOOR,

    /// <summary>Silent on damaged frames.</summary>
    SilentOnDamage = Native.DFC_FFI_MIFARE_SILENT_ON_DAMAGE,

    /// <summary>Has a backdoor key.</summary>
    HasBackdoorKey = Native.DFC_FFI_MIFARE_HAS_BACKDOOR_KEY,

    /// <summary>Has hidden sectors.</summary>
    HiddenSectors = Native.DFC_FFI_MIFARE_HIDDEN_SECTORS,

    /// <summary>Accepts related opcodes.</summary>
    LooseOpcodes = Native.DFC_FFI_MIFARE_LOOSE_OPCODES,

    /// <summary>Refuses in clear.</summary>
    RefusesInClear = Native.DFC_FFI_MIFARE_REFUSES_IN_CLEAR,

    /// <summary>The FM11RF32N variant.</summary>
    Fm11Rf32N = Native.DFC_FFI_MIFARE_FM11RF32N,

    /// <summary>SAK 0C at the first cascade level.</summary>
    SakInCascade = Native.DFC_FFI_MIFARE_SAK_IN_CASCADE,
}

/// <summary>One reader operation. <c>ffi/dfc_ffi_mifare.h</c> says what each one takes.</summary>
public enum DfcMifareOp : uint
{
    /// <summary>Look for a card.</summary>
    Select = Native.DFC_FFI_MIFARE_OP_SELECT,

    /// <summary>Halt the card.</summary>
    Halt = Native.DFC_FFI_MIFARE_OP_HALT,

    /// <summary>Read blocks or pages.</summary>
    Read = Native.DFC_FFI_MIFARE_OP_READ,

    /// <summary>Write a block or page.</summary>
    Write = Native.DFC_FFI_MIFARE_OP_WRITE,

    /// <summary>Authenticate with a key.</summary>
    Login = Native.DFC_FFI_MIFARE_OP_LOGIN,

    /// <summary>Add to a value or counter.</summary>
    Increment = Native.DFC_FFI_MIFARE_OP_INCREMENT,

    /// <summary>Take from a value.</summary>
    Decrement = Native.DFC_FFI_MIFARE_OP_DECREMENT,

    /// <summary>Load a value into the transfer buffer.</summary>
    Restore = Native.DFC_FFI_MIFARE_OP_RESTORE,

    /// <summary>Store the transfer buffer.</summary>
    Transfer = Native.DFC_FFI_MIFARE_OP_TRANSFER,

    /// <summary>Set Classic EV1 load modulation.</summary>
    Modulation = Native.DFC_FFI_MIFARE_OP_MODULATION,

    /// <summary>Gen 1a backdoor.</summary>
    Unlock = Native.DFC_FFI_MIFARE_OP_UNLOCK,

    /// <summary>Read a run of pages.</summary>
    FastRead = Native.DFC_FFI_MIFARE_OP_FAST_READ,

    /// <summary>Ultralight password login.</summary>
    Password = Native.DFC_FFI_MIFARE_OP_PASSWORD,

    /// <summary>Read the version.</summary>
    Version = Native.DFC_FFI_MIFARE_OP_VERSION,

    /// <summary>Read the originality signature.</summary>
    ReadSignature = Native.DFC_FFI_MIFARE_OP_READ_SIGNATURE,

    /// <summary>Read a counter.</summary>
    ReadCounter = Native.DFC_FFI_MIFARE_OP_READ_COUNTER,

    /// <summary>Check a counter's tearing flag.</summary>
    CheckTearing = Native.DFC_FFI_MIFARE_OP_CHECK_TEARING,

    /// <summary>Select a virtual card.</summary>
    SelectVirtualCard = Native.DFC_FFI_MIFARE_OP_SELECT_VIRTUAL_CARD,

    /// <summary>Write part of the signature.</summary>
    WriteSignature = Native.DFC_FFI_MIFARE_OP_WRITE_SIGNATURE,

    /// <summary>Lock or unlock the signature.</summary>
    LockSignature = Native.DFC_FFI_MIFARE_OP_LOCK_SIGNATURE,

    /// <summary>Start ISO-DEP on a Plus.</summary>
    Activate = Native.DFC_FFI_MIFARE_OP_ACTIVATE,

    /// <summary>End ISO-DEP.</summary>
    Deselect = Native.DFC_FFI_MIFARE_OP_DESELECT,

    /// <summary>Any other message over ISO-DEP.</summary>
    Message = Native.DFC_FFI_MIFARE_OP_MESSAGE,

    /// <summary>Write a Plus level 0 block.</summary>
    Personalize = Native.DFC_FFI_MIFARE_OP_PERSONALIZE,

    /// <summary>Commit a Plus personalization.</summary>
    Commit = Native.DFC_FFI_MIFARE_OP_COMMIT,

    /// <summary>Magic card settings.</summary>
    Settings = Native.DFC_FFI_MIFARE_OP_SETTINGS,
}

/// <summary>A frame as on air. A frame of zero bits is silence.</summary>
/// <param name="Data">The octets, <c>(Bits + 7) / 8</c> of them.</param>
/// <param name="Parity">
/// One bit for each whole octet, the first in the top bit. Null means that the radio already checked it, which only a
/// reader takes.
/// </param>
/// <param name="Bits">Data bits, without parity.</param>
public sealed record DfcMifareFrame(byte[] Data, byte[]? Parity, int Bits)
{
    /// <summary>Nothing on air.</summary>
    public static DfcMifareFrame Silence { get; } = new([], [], 0);

    // Native code reads as far as Bits says, so a shorter frame must not reach it.
    internal bool Fits() =>
        this.Bits >= 0
        && this.Data.Length >= (this.Bits + 7L) / 8
        && (this.Parity is null || this.Parity.Length >= ((this.Bits / 8) + 7L) / 8);

    // An empty array pins to null, which to native code means that there is no buffer at all.
    internal static byte[]? Addressable(byte[]? octets) => octets is { Length: 0 } ? new byte[1] : octets;

    internal static DfcMifareFrame Received(byte[] data, byte[] parity, nuint bits) =>
        new(data[..(((int)bits + 7) / 8)], parity[..((((int)bits / 8) + 7) / 8)], (int)bits);
}

/// <summary>What selection learns of a card.</summary>
/// <param name="Uid">4, 7 or 10 octets.</param>
/// <param name="Atqa">Two octets in transmission order.</param>
/// <param name="Sak">Select acknowledge.</param>
public sealed record DfcMifareIdentity(byte[] Uid, byte[] Atqa, byte Sak);

/// <summary>What a credential file holds, from its first octets.</summary>
/// <param name="IsText">Whether it is the text encoding.</param>
/// <param name="Version">Format version.</param>
/// <param name="CardType">The value that the credential format lists.</param>
public sealed record DfcCredentialFileInfo(bool IsText, byte Version, byte CardType);

/// <summary>What this library carries, and what a credential file holds.</summary>
public static unsafe class DfcMifare
{
    /// <summary>The types this library can act as. None from a build without MIFARE.</summary>
    public static IReadOnlyList<DfcMifareType> CardTypes
    {
        get
        {
            EnsureCompatible();
            return TypesIn(Native.dfc_ffi_mifare_types());
        }
    }

    /// <summary>The types this library can talk to.</summary>
    public static IReadOnlyList<DfcMifareType> ReaderTypes
    {
        get
        {
            EnsureCompatible();
            return TypesIn(Native.dfc_ffi_mifare_reader_types());
        }
    }

    /// <summary>Identifies a credential file, DESFire ones included, from its first octets.</summary>
    public static CSharpFunctionalExtensions.Result<DfcCredentialFileInfo, DfcError> Probe(ReadOnlySpan<byte> head)
    {
        EnsureCompatible();
        NativeFileInfo info = default;
        int status;
        fixed (byte* h = head)
        {
            status = Native.dfc_ffi_mifare_probe_file(h, (nuint)head.Length, &info);
        }

        // Unsupported still says what was read.
        if (status is not (0 or Native.DFC_FFI_MODEL_UNSUPPORTED))
        {
            return DfcError.FromStatus(status, "not a recognised credential file");
        }

        return new DfcCredentialFileInfo(info.IsText != 0, info.Version, info.CardType);
    }

    internal static void EnsureCompatible()
    {
        Native.EnsureCompatible();
        if (Native.dfc_ffi_mifare_abi_version() != Native.DFC_FFI_MIFARE_ABI_VERSION)
        {
            throw new InvalidOperationException("The native DFC library speaks another MIFARE interface version.");
        }
    }

    // Reads an output whose size a first call reports.
    internal static byte[] Output(Func<nint, nuint, nint, int> call)
    {
        nuint length = 0;
        var status = call(0, 0, (nint)(&length));
        if (status is not (0 or Native.BufferTooSmall))
        {
            throw new InvalidOperationException($"The native call failed with status {status}.");
        }

        var output = new byte[(int)length];
        if (output.Length != 0)
        {
            fixed (byte* o = output)
            {
                status = call((nint)o, (nuint)output.Length, (nint)(&length));
            }

            if (status != 0)
            {
                CryptographicOperations.ZeroMemory(output);
                throw new InvalidOperationException($"The native call failed with status {status}.");
            }
        }

        return output;
    }

    private static IReadOnlyList<DfcMifareType> TypesIn(uint bits) =>
        Enum.GetValues<DfcMifareType>().Where(type => ((bits >> (int)type) & 1) != 0).ToArray();
}
