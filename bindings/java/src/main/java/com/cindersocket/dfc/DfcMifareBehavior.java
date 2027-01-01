// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/** How a specimen differs from the usual silicon; {@code ffi/dfc_ffi_mifare.h} describes each. */
public enum DfcMifareBehavior {
  /** Predictable nonces. */ WEAK_NONCE(DfcMifareAbi.DFC_FFI_MIFARE_WEAK_NONCE),
  /** A fixed nonce. */ STATIC_NONCE(DfcMifareAbi.DFC_FFI_MIFARE_STATIC_NONCE),
  /** A readable key B still opens. */ READABLE_KEY_B_HAS_ACCESS(
      DfcMifareAbi.DFC_FFI_MIFARE_READABLE_KEY_B_HAS_ACCESS),
  /** Challenges beyond the last sector. */ CHALLENGE_PAST_END(
      DfcMifareAbi.DFC_FFI_MIFARE_CHALLENGE_PAST_END),
  /** Takes the modulation command. */ SET_MOD_TYPE(DfcMifareAbi.DFC_FFI_MIFARE_SET_MOD_TYPE),
  /** Answers a failed login. */ REFUSES_FAILED_LOGIN(
      DfcMifareAbi.DFC_FFI_MIFARE_REFUSES_FAILED_LOGIN),
  /** Silent where NXP refuses. */ IGNORES_UNKNOWN_COMMANDS(
      DfcMifareAbi.DFC_FFI_MIFARE_IGNORES_UNKNOWN_COMMANDS),
  /** A Plus with level 2. */ HAS_LEVEL2(DfcMifareAbi.DFC_FFI_MIFARE_HAS_LEVEL2),
  /** No signature command. */ REFUSES_READ_SIGNATURE(
      DfcMifareAbi.DFC_FFI_MIFARE_REFUSES_READ_SIGNATURE),
  /** A full counter takes zero. */ FULL_COUNTER_TAKES_ZERO(
      DfcMifareAbi.DFC_FFI_MIFARE_FULL_COUNTER_TAKES_ZERO),
  /** Refuses with 5 instead of 4. */ REFUSES_WITH_5(DfcMifareAbi.DFC_FFI_MIFARE_REFUSES_WITH_5),
  /** A Gen 1a magic card. */ GEN1A_BACKDOOR(DfcMifareAbi.DFC_FFI_MIFARE_GEN1A_BACKDOOR),
  /** Silent on damaged frames. */ SILENT_ON_DAMAGE(DfcMifareAbi.DFC_FFI_MIFARE_SILENT_ON_DAMAGE),
  /** Has a backdoor key. */ HAS_BACKDOOR_KEY(DfcMifareAbi.DFC_FFI_MIFARE_HAS_BACKDOOR_KEY),
  /** Has hidden sectors. */ HIDDEN_SECTORS(DfcMifareAbi.DFC_FFI_MIFARE_HIDDEN_SECTORS),
  /** Accepts related opcodes. */ LOOSE_OPCODES(DfcMifareAbi.DFC_FFI_MIFARE_LOOSE_OPCODES),
  /** Refuses in clear. */ REFUSES_IN_CLEAR(DfcMifareAbi.DFC_FFI_MIFARE_REFUSES_IN_CLEAR),
  /** The FM11RF32N variant. */ FM11RF32N(DfcMifareAbi.DFC_FFI_MIFARE_FM11RF32N),
  /** SAK 0C at the first cascade level. */ SAK_IN_CASCADE(
      DfcMifareAbi.DFC_FFI_MIFARE_SAK_IN_CASCADE);

  private final int code;

  DfcMifareBehavior(int code) {
    this.code = code;
  }

  int code() {
    return code;
  }
}
