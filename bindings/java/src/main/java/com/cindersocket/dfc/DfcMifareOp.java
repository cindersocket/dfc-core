// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/** One reader operation. {@code ffi/dfc_ffi_mifare.h} says what each one takes. */
public enum DfcMifareOp {
  /** Look for a card. */ SELECT(DfcMifareAbi.DFC_FFI_MIFARE_OP_SELECT),
  /** Halt the card. */ HALT(DfcMifareAbi.DFC_FFI_MIFARE_OP_HALT),
  /** Read blocks or pages. */ READ(DfcMifareAbi.DFC_FFI_MIFARE_OP_READ),
  /** Write a block or page. */ WRITE(DfcMifareAbi.DFC_FFI_MIFARE_OP_WRITE),
  /** Authenticate with a key. */ LOGIN(DfcMifareAbi.DFC_FFI_MIFARE_OP_LOGIN),
  /** Add to a value or counter. */ INCREMENT(DfcMifareAbi.DFC_FFI_MIFARE_OP_INCREMENT),
  /** Take from a value. */ DECREMENT(DfcMifareAbi.DFC_FFI_MIFARE_OP_DECREMENT),
  /** Load a value into the transfer buffer. */ RESTORE(DfcMifareAbi.DFC_FFI_MIFARE_OP_RESTORE),
  /** Store the transfer buffer. */ TRANSFER(DfcMifareAbi.DFC_FFI_MIFARE_OP_TRANSFER),
  /** Set Classic EV1 load modulation. */ MODULATION(DfcMifareAbi.DFC_FFI_MIFARE_OP_MODULATION),
  /** Gen 1a backdoor. */ UNLOCK(DfcMifareAbi.DFC_FFI_MIFARE_OP_UNLOCK),
  /** Read a run of pages. */ FAST_READ(DfcMifareAbi.DFC_FFI_MIFARE_OP_FAST_READ),
  /** Ultralight password login. */ PASSWORD(DfcMifareAbi.DFC_FFI_MIFARE_OP_PASSWORD),
  /** Read the version. */ VERSION(DfcMifareAbi.DFC_FFI_MIFARE_OP_VERSION),
  /** Read the originality signature. */ READ_SIGNATURE(
      DfcMifareAbi.DFC_FFI_MIFARE_OP_READ_SIGNATURE),
  /** Read a counter. */ READ_COUNTER(DfcMifareAbi.DFC_FFI_MIFARE_OP_READ_COUNTER),
  /** Check a counter's tearing flag. */ CHECK_TEARING(
      DfcMifareAbi.DFC_FFI_MIFARE_OP_CHECK_TEARING),
  /** Select a virtual card. */ SELECT_VIRTUAL_CARD(
      DfcMifareAbi.DFC_FFI_MIFARE_OP_SELECT_VIRTUAL_CARD),
  /** Write part of the signature. */ WRITE_SIGNATURE(
      DfcMifareAbi.DFC_FFI_MIFARE_OP_WRITE_SIGNATURE),
  /** Lock or unlock the signature. */ LOCK_SIGNATURE(
      DfcMifareAbi.DFC_FFI_MIFARE_OP_LOCK_SIGNATURE),
  /** Start ISO-DEP on a Plus. */ ACTIVATE(DfcMifareAbi.DFC_FFI_MIFARE_OP_ACTIVATE),
  /** End ISO-DEP. */ DESELECT(DfcMifareAbi.DFC_FFI_MIFARE_OP_DESELECT),
  /** Any other message over ISO-DEP. */ MESSAGE(DfcMifareAbi.DFC_FFI_MIFARE_OP_MESSAGE),
  /** Write a Plus level 0 block. */ PERSONALIZE(DfcMifareAbi.DFC_FFI_MIFARE_OP_PERSONALIZE),
  /** Commit a Plus personalization. */ COMMIT(DfcMifareAbi.DFC_FFI_MIFARE_OP_COMMIT),
  /** Magic card settings. */ SETTINGS(DfcMifareAbi.DFC_FFI_MIFARE_OP_SETTINGS);

  private final int code;

  DfcMifareOp(int code) {
    this.code = code;
  }

  int code() {
    return code;
  }
}
