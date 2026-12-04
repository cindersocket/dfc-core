package com.cindersocket.dfc;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * Feature and capacity report for the loaded native library.
 * @param abiVersion native FFI ABI version
 * @param buildRole code included in the build
 * @param buildProfile card-generation feature set
 * @param features enabled optional functionality
 * @param maxApplications maximum applications in one credential
 * @param maxFiles maximum files in one credential
 * @param maxKeys maximum keys in one owner or key set
 * @param filePoolSize credential file-data capacity in bytes
 * @param keyPoolSize credential key-data capacity in bytes
 */
public record DfcCapabilities(int abiVersion, BuildRole buildRole, BuildProfile buildProfile,
    Set<Feature> features, long maxApplications, long maxFiles, long maxKeys, long filePoolSize,
    long keyPoolSize) {
  /** Code included in the native build. */
  public enum BuildRole {
    /** Card-side emulator and credential codecs. */ TARGET,
    /** Reader-side client and credential codecs. */ HOST,
    /** Combined emulator and reader build. */ SIMULATOR
  }

  /** Card-generation feature set selected for the native build. */
  public enum BuildProfile {
    /** Small EV1-compatible feature set. */ MINIMAL_EV1,
    /** Complete EV1-compatible feature set. */ FULL_EV1,
    /** Complete EV2-compatible feature set. */ FULL_EV2,
    /** Complete EV3-compatible feature set. */ FULL_EV3,
    /** Small EV3-compatible feature set. */ MINIMAL_EV3
  }

  /** Optional native functionality. Declaration order matches the native capability flags. */
  public enum Feature {
    /** EV1 behavior. */ GENERATION_EV1,
    /** EV2 behavior. */ GENERATION_EV2,
    /** EV3 behavior. */ GENERATION_EV3,
    /** Two-kilobyte card models. */ STORAGE_2K,
    /** Four-kilobyte card models. */ STORAGE_4K,
    /** Eight-kilobyte card models. */ STORAGE_8K,
    /** Sixteen-kilobyte card models. */ STORAGE_16K,
    /** Thirty-two-kilobyte card models. */ STORAGE_32K,
    /** EV2 secure messaging. */ EV2_SECURE_MESSAGING,
    /** ISO 7816 commands. */ ISO_7816,
    /** Transaction MAC files. */ TRANSACTION_MAC,
    /** Secure Dynamic Messaging. */ SECURE_DYNAMIC_MESSAGING,
    /** Proximity checks. */ PROXIMITY_CHECK,
    /** Virtual Card selection. */ VIRTUAL_CARD,
    /** Multiple application key sets. */ KEY_SETS,
    /** Delegated applications. */ DELEGATED_APPLICATIONS,
    /** Transaction timers. */ TRANSACTION_TIMER,
    /** Application capability data. */ APPLICATION_CAPABILITY_DATA,
    /** Static card signatures. */ STATIC_SIGNATURE,
    /** D40 authentication. */ AUTH_D40,
    /** ISO authentication. */ AUTH_ISO,
    /** AES authentication. */ AUTH_AES,
    /** Virtual-card APIs. */ EMULATOR,
    /** Reader APIs. */ READER,
    /** Binary credential decoding. */ DER_DECODER,
    /** Binary credential encoding. */ DER_ENCODER,
    /** Text credential codec. */ TEXT_CODEC
  }

  /**
   * Makes the feature set immutable.
   * @param abiVersion native FFI ABI version
   * @param buildRole code included in the build
   * @param buildProfile card-generation feature set
   * @param features enabled optional functionality
   * @param maxApplications maximum applications in one credential
   * @param maxFiles maximum files in one credential
   * @param maxKeys maximum keys in one owner or key set
   * @param filePoolSize credential file-data capacity in bytes
   * @param keyPoolSize credential key-data capacity in bytes
   */
  public DfcCapabilities {
    features = features.isEmpty() ? Collections.emptySet()
                                  : Collections.unmodifiableSet(EnumSet.copyOf(features));
  }

  static DfcCapabilities decode(long[] values) {
    if (values == null || values.length != 9)
      throw new IllegalStateException("invalid native capability report");
    BuildRole role = switch ((int) values[1]) {
      case 1 -> BuildRole.TARGET;
      case 2 -> BuildRole.HOST;
      case 3 -> BuildRole.SIMULATOR;
      default -> throw new IllegalStateException("invalid native build role");
    };
    BuildProfile profile = switch ((int) values[2]) {
      case 1 -> BuildProfile.MINIMAL_EV1;
      case 2 -> BuildProfile.FULL_EV1;
      case 3 -> BuildProfile.FULL_EV2;
      case 4 -> BuildProfile.FULL_EV3;
      case 5 -> BuildProfile.MINIMAL_EV3;
      default -> throw new IllegalStateException("invalid native build profile");
    };
    EnumSet<Feature> features = EnumSet.noneOf(Feature.class);
    for (Feature feature : Feature.values()) {
      if ((values[3] & (1L << feature.ordinal())) != 0)
        features.add(feature);
    }
    return new DfcCapabilities(Math.toIntExact(values[0]), role, profile, features, values[4],
        values[5], values[6], values[7], values[8]);
  }
}
