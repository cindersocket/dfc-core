// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/** The kind of card to be, or to talk to. */
public enum DfcMifareType {
  /** MIFARE Mini. */ MINI(DfcMifareAbi.DFC_FFI_MIFARE_MINI),
  /** MIFARE Classic 1K. */ CLASSIC_1K(DfcMifareAbi.DFC_FFI_MIFARE_CLASSIC_1K),
  /** MIFARE Classic 4K. */ CLASSIC_4K(DfcMifareAbi.DFC_FFI_MIFARE_CLASSIC_4K),
  /** Original Ultralight. */ ULTRALIGHT(DfcMifareAbi.DFC_FFI_MIFARE_ULTRALIGHT),
  /** Ultralight C. */ ULTRALIGHT_C(DfcMifareAbi.DFC_FFI_MIFARE_ULTRALIGHT_C),
  /** Ultralight EV1. */ ULTRALIGHT_EV1(DfcMifareAbi.DFC_FFI_MIFARE_ULTRALIGHT_EV1),
  /** Ultralight AES. */ ULTRALIGHT_AES(DfcMifareAbi.DFC_FFI_MIFARE_ULTRALIGHT_AES),
  /** MIFARE Plus. */ PLUS(DfcMifareAbi.DFC_FFI_MIFARE_PLUS),
  /** Ultimate Magic Card. */ GEN4(DfcMifareAbi.DFC_FFI_MIFARE_GEN4);

  private final int code;

  DfcMifareType(int code) {
    this.code = code;
  }

  int code() {
    return code;
  }
}
