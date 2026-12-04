namespace Dfc;

using System;
using Dfc.Interop;

/// <summary>Code included in the loaded native library.</summary>
public enum DfcBuildRole : uint
{
    /// <summary>Card-side emulator and credential codecs.</summary>
    Target = 1,
    /// <summary>Reader-side client and credential codecs.</summary>
    Host = 2,
    /// <summary>Combined emulator and reader build.</summary>
    Simulator = 3,
}

/// <summary>Card-generation feature set selected for the native build.</summary>
public enum DfcBuildProfile : uint
{
    /// <summary>Small EV1-compatible feature set.</summary>
    MinimalEv1 = 1,
    /// <summary>Complete EV1-compatible feature set.</summary>
    FullEv1 = 2,
    /// <summary>Complete EV2-compatible feature set.</summary>
    FullEv2 = 3,
    /// <summary>Complete EV3-compatible feature set.</summary>
    FullEv3 = 4,
    /// <summary>Small EV3-compatible feature set.</summary>
    MinimalEv3 = 5,
}

/// <summary>Optional functionality compiled into the native library.</summary>
[Flags]
public enum DfcCapabilities : ulong
{
    /// <summary>No optional functionality.</summary>
    None = 0,
    /// <summary>EV1 behavior.</summary>
    GenerationEv1 = 1UL << 0,
    /// <summary>EV2 behavior.</summary>
    GenerationEv2 = 1UL << 1,
    /// <summary>EV3 behavior.</summary>
    GenerationEv3 = 1UL << 2,
    /// <summary>Two-kilobyte card models.</summary>
    Storage2K = 1UL << 3,
    /// <summary>Four-kilobyte card models.</summary>
    Storage4K = 1UL << 4,
    /// <summary>Eight-kilobyte card models.</summary>
    Storage8K = 1UL << 5,
    /// <summary>Sixteen-kilobyte card models.</summary>
    Storage16K = 1UL << 6,
    /// <summary>Thirty-two-kilobyte card models.</summary>
    Storage32K = 1UL << 7,
    /// <summary>EV2 secure messaging.</summary>
    Ev2SecureMessaging = 1UL << 8,
    /// <summary>ISO 7816 commands.</summary>
    Iso7816 = 1UL << 9,
    /// <summary>Transaction MAC files.</summary>
    TransactionMac = 1UL << 10,
    /// <summary>Secure Dynamic Messaging.</summary>
    SecureDynamicMessaging = 1UL << 11,
    /// <summary>Proximity checks.</summary>
    ProximityCheck = 1UL << 12,
    /// <summary>Virtual Card selection.</summary>
    VirtualCard = 1UL << 13,
    /// <summary>Multiple application key sets.</summary>
    KeySets = 1UL << 14,
    /// <summary>Delegated applications.</summary>
    DelegatedApplications = 1UL << 15,
    /// <summary>Transaction timers.</summary>
    TransactionTimer = 1UL << 16,
    /// <summary>Application capability data.</summary>
    ApplicationCapabilityData = 1UL << 17,
    /// <summary>Static card signatures.</summary>
    StaticSignature = 1UL << 18,
    /// <summary>D40 authentication.</summary>
    AuthD40 = 1UL << 19,
    /// <summary>ISO authentication.</summary>
    AuthIso = 1UL << 20,
    /// <summary>AES authentication.</summary>
    AuthAes = 1UL << 21,
    /// <summary>Virtual-card APIs.</summary>
    Emulator = 1UL << 22,
    /// <summary>Reader APIs.</summary>
    Reader = 1UL << 23,
    /// <summary>Binary credential decoding.</summary>
    DerDecoder = 1UL << 24,
    /// <summary>Binary credential encoding.</summary>
    DerEncoder = 1UL << 25,
    /// <summary>Text credential codec.</summary>
    TextCodec = 1UL << 26,
}

/// <summary>Feature and capacity report for the loaded native library.</summary>
/// <param name="AbiVersion">Native FFI ABI version.</param>
/// <param name="BuildRole">Code included in the build.</param>
/// <param name="BuildProfile">Card-generation feature set.</param>
/// <param name="Features">Enabled optional functionality.</param>
/// <param name="MaxApplications">Maximum applications in one credential.</param>
/// <param name="MaxFiles">Maximum files in one credential.</param>
/// <param name="MaxKeys">Maximum keys in one owner or key set.</param>
/// <param name="FilePoolSize">Credential file-data capacity in bytes.</param>
/// <param name="KeyPoolSize">Credential key-data capacity in bytes.</param>
public sealed record DfcCapabilityReport(
    uint AbiVersion,
    DfcBuildRole BuildRole,
    DfcBuildProfile BuildProfile,
    DfcCapabilities Features,
    uint MaxApplications,
    uint MaxFiles,
    uint MaxKeys,
    uint FilePoolSize,
    uint KeyPoolSize
);

/// <summary>Information about the loaded native DFC library.</summary>
public static class DfcLibrary
{
    /// <summary>Returns the native build's features and fixed capacities.</summary>
    public static unsafe DfcCapabilityReport GetCapabilities()
    {
        Native.EnsureCompatible();
        NativeCapabilities value;
        Native.dfc_ffi_capabilities(&value);
        var flags = DfcCapabilities.None;
        var first = &value.GenerationEv1;
        const int count = 27;
        for (var index = 0; index < count; index++)
        {
            if (first[index] != 0)
            {
                flags |= (DfcCapabilities)(1UL << index);
            }
        }
        return new DfcCapabilityReport(
            value.AbiVersion,
            (DfcBuildRole)value.BuildRole,
            (DfcBuildProfile)value.BuildProfile,
            flags,
            value.MaxApplications,
            value.MaxFiles,
            value.MaxKeys,
            value.FilePoolSize,
            value.KeyPoolSize
        );
    }
}
