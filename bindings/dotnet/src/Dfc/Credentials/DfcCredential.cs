namespace Dfc.Credentials;

using System;
using System.Collections.Generic;
using Dfc.Interop;

/// <summary>Card generation a credential describes.</summary>
public enum DfcGeneration
{
    /// <summary>DESFire EV1.</summary>
    Ev1 = 1,

    /// <summary>DESFire EV2.</summary>
    Ev2 = 2,

    /// <summary>DESFire EV3.</summary>
    Ev3 = 3,
}

/// <summary>Where a credential's UID came from.</summary>
public enum DfcUidProvenance
{
    /// <summary>Read from a card.</summary>
    Real = 0,

    /// <summary>Generated.</summary>
    Random = 1,

    /// <summary>Not recorded.</summary>
    Unknown = 2,
}

/// <summary>A native authentication command used by v4 and v5 credentials.</summary>
public enum DfcAuthenticationMode : byte
{
    /// <summary>D40 DES authentication.</summary>
    D40 = (byte)Native.DFC_FFI_AUTH_LEGACY,

    /// <summary>ISO authentication with DES, 2K3DES or 3K3DES.</summary>
    Iso = (byte)Native.DFC_FFI_AUTH_ISO,

    /// <summary>AES authentication.</summary>
    Aes = (byte)Native.DFC_FFI_AUTH_AES,
}

/// <summary>Authentication commands a card or application accepts.</summary>
[Flags]
public enum DfcAuthenticationCommands : byte
{
    /// <summary>No authentication command.</summary>
    None = 0,
    /// <summary>Native D40.</summary>
    D40 = 0x01,
    /// <summary>Native ISO.</summary>
    IsoNative = 0x02,
    /// <summary>Native AES.</summary>
    Aes = 0x04,
    /// <summary>EV2 First.</summary>
    Ev2First = 0x08,
    /// <summary>EV2 NonFirst.</summary>
    Ev2NonFirst = 0x10,
    /// <summary>Standard ISO 7816 mutual authentication.</summary>
    Iso7816 = 0x20,
}

/// <summary>Communication mode of a file: how its data travels under a session.</summary>
public enum DfcCommunicationMode : byte
{
    /// <summary>In the clear.</summary>
    Plain = (byte)Native.DFC_FFI_COMM_PLAIN,

    /// <summary>MACed.</summary>
    Mac = (byte)Native.DFC_FFI_COMM_MAC,

    /// <summary>Encrypted.</summary>
    Full = (byte)Native.DFC_FFI_COMM_ENCIPHERED,
}

/// <summary>One key slot.</summary>
/// <param name="Value">Key material, at the length the key type gives.</param>
/// <param name="Version">Key version.</param>
public sealed record DfcKey(byte[] Value, byte Version);

/// <summary>Chip-level description.</summary>
/// <param name="Generation">The generation the card answers as.</param>
/// <param name="Storage">User memory in octets.</param>
/// <param name="Uid">The UID: four, seven or ten octets.</param>
/// <param name="UidProvenance">Where the UID came from.</param>
public sealed record DfcCard(DfcGeneration Generation, uint Storage, byte[] Uid, DfcUidProvenance UidProvenance)
{
    /// <summary>Seven-octet hardware GetVersion override.</summary>
    public byte[]? HardwareVersion { get; init; }

    /// <summary>Seven-octet software GetVersion override.</summary>
    public byte[]? SoftwareVersion { get; init; }

    /// <summary>The 56-octet originality signature ReadSignature returns.</summary>
    public byte[]? StaticSignature { get; init; }

    /// <summary>The greatest modeled nonvolatile allocation, in octets.</summary>
    public uint NonvolatileMemoryHighWater { get; init; }

    /// <summary>Whether successful EV2 NonFirst resets the command counter.</summary>
    public bool Ev2NonFirstResetsCommandCounter { get; init; }

    /// <summary>The seven octets that end GetVersion: batch, week and year of production.</summary>
    public byte[]? ProductionData { get; init; }
}

/// <summary>Proximity-check parameters.</summary>
public sealed record DfcProximityConfiguration(byte[]? Key, byte Option, ushort PublishedResponseTime)
{
    /// <summary>The bit rate published by PrepareProximityCheck, when there is one.</summary>
    public byte? Bitrate { get; init; }
}

/// <summary>Virtual-card identity and selection keys.</summary>
public sealed record DfcVirtualCardConfiguration(
    byte[] InstallationId,
    byte Information,
    byte[] Capabilities,
    byte[] Uid,
    byte[] SelectMacKey,
    byte[] SelectEncryptionKey,
    bool AuthenticationMandatory,
    bool ProximityMandatory
);

/// <summary>Delegated-application management keys.</summary>
public sealed record DfcDamKeys(byte[] AuthenticationKey, byte[] MacKey, byte[] EncryptionKey);

/// <summary>The master application and card-wide settings.</summary>
/// <param name="KeySettings1">Key settings 1.</param>
/// <param name="KeySettings2">Key settings 2: key type and count.</param>
/// <param name="AuthenticationMode">The v4/v5 preferred native command.</param>
/// <param name="Keys">PICC keys, slot 0 first.</param>
/// <param name="Files">PICC-level files.</param>
public sealed record DfcPicc(
    byte KeySettings1,
    byte KeySettings2,
    DfcAuthenticationMode AuthenticationMode,
    IReadOnlyList<DfcKey> Keys,
    IReadOnlyList<DfcFile> Files
)
{
    /// <summary>Enabled authentication commands; null derives them from the key type and generation.</summary>
    public DfcAuthenticationCommands? SupportedAuthenticationCommands { get; init; }

    /// <summary>One enabled command preferred by clients; null leaves the choice to the client.</summary>
    public DfcAuthenticationCommands? PreferredAuthenticationCommand { get; init; }
    /// <summary>Whether anticollision presents a random UID.</summary>
    public bool RandomId { get; init; }

    /// <summary>Whether random IDs use the legacy 0x80 prefix.</summary>
    public bool RandomIdLegacy { get; init; }

    /// <summary>Whether FormatPICC is refused.</summary>
    public bool FormatDisabled { get; init; }

    /// <summary>A user ATS, when set.</summary>
    public byte[]? Ats { get; init; }

    /// <summary>A SAK override.</summary>
    public byte? Sak { get; init; }

    /// <summary>A two-octet ATQA override.</summary>
    public byte[]? Atqa { get; init; }

    /// <summary>The secure-messaging disable option.</summary>
    public byte? SmDisable { get; init; }

    /// <summary>Six-octet EV2 PICC capabilities.</summary>
    public byte[]? Ev2Capabilities { get; init; }

    /// <summary>Proximity check, when configured.</summary>
    public DfcProximityConfiguration? ProximityCheck { get; init; }

    /// <summary>Virtual card, when configured.</summary>
    public DfcVirtualCardConfiguration? VirtualCard { get; init; }

    /// <summary>
    /// Whether a card without a virtual card requires a proximity check. With one, the
    /// setting is <see cref="DfcVirtualCardConfiguration.ProximityMandatory"/>.
    /// </summary>
    public bool ProximityMandatory { get; init; }

    /// <summary>Delegated-application management keys, when present.</summary>
    public DfcDamKeys? DamKeys { get; init; }
}

/// <summary>One key set of an application that carries several.</summary>
public sealed record DfcKeySet(byte Version, byte Type, bool Initialized, IReadOnlyList<DfcKey> Keys);

/// <summary>The key sets of an application.</summary>
/// <param name="MaximumKeySize">Largest key any set may hold: 16 or 24.</param>
/// <param name="Settings">Key-set settings.</param>
/// <param name="Sets">Every set, set 0 active.</param>
public sealed record DfcKeySets(byte MaximumKeySize, byte Settings, IReadOnlyList<DfcKeySet> Sets);

/// <summary>Delegated-application state.</summary>
public sealed record DfcDelegation(ushort SlotNumber, byte SlotVersion, ushort QuotaLimit, ushort FreeBlocks);

/// <summary>One application.</summary>
/// <param name="Aid">The AID, most significant octet first, as the text encoding writes it.</param>
/// <param name="KeySettings1">Key settings 1.</param>
/// <param name="KeySettings2">Key settings 2: key type and count.</param>
/// <param name="AuthenticationMode">The v4/v5 preferred native command.</param>
/// <param name="Keys">Keys of the active set, slot 0 first.</param>
/// <param name="Files">The application's files.</param>
public sealed record DfcApplication(
    byte[] Aid,
    byte KeySettings1,
    byte KeySettings2,
    DfcAuthenticationMode AuthenticationMode,
    IReadOnlyList<DfcKey> Keys,
    IReadOnlyList<DfcFile> Files
)
{
    /// <summary>Enabled authentication commands; null derives them from the key type and generation.</summary>
    public DfcAuthenticationCommands? SupportedAuthenticationCommands { get; init; }

    /// <summary>One enabled command preferred by clients; null leaves the choice to the client.</summary>
    public DfcAuthenticationCommands? PreferredAuthenticationCommand { get; init; }

    /// <summary>Application secure messaging disable bits, when configured.</summary>
    public byte? SecureMessagingDisable { get; init; }

    /// <summary>Whether the application master key may delete this application.</summary>
    public bool DeleteWithApplicationMaster { get; init; }

    /// <summary>ISO file identifier.</summary>
    public ushort? IsoFileId { get; init; }

    /// <summary>ISO DF name.</summary>
    public byte[]? DfName { get; init; }

    /// <summary>Key sets, when the application carries more than one.</summary>
    public DfcKeySets? KeySets { get; init; }

    /// <summary>Ten-octet application capability data.</summary>
    public byte[]? CapabilityData { get; init; }

    /// <summary>Delegated-application state.</summary>
    public DfcDelegation? Delegation { get; init; }

    /// <summary>Whether formatting this delegated application is permanently disabled.</summary>
    public bool DelegatedFormatDisabled { get; init; }
}

/// <summary>Everything one credential file describes.</summary>
/// <param name="Card">Chip-level description.</param>
/// <param name="Picc">Master application and card-wide settings.</param>
/// <param name="Applications">Applications in the order the card lists them.</param>
public sealed record DfcCredential(DfcCard Card, DfcPicc Picc, IReadOnlyList<DfcApplication> Applications)
{
    /// <summary>
    /// Optional fields of the file that this model has no property for, as the library keeps them.
    /// A copy made with <c>with</c> carries them along, so saving it does not lose them.
    /// </summary>
    internal OptionalFields OptionalFields { get; init; } = OptionalFields.None;
}

/// <summary>Opaque octets compared by content, so that they do not make equal credentials differ.</summary>
internal readonly struct OptionalFields(byte[] octets) : IEquatable<OptionalFields>
{
    private readonly byte[]? octets = octets;

    internal static OptionalFields None => default;

    internal ReadOnlySpan<byte> Octets => octets;

    public bool Equals(OptionalFields other) => Octets.SequenceEqual(other.Octets);

    public override bool Equals(object? obj) => obj is OptionalFields other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(Octets);
        return hash.ToHashCode();
    }
}
