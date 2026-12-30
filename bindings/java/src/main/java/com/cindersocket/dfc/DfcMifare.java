// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/** What this library carries, and what a credential file holds. */
public final class DfcMifare {
  private DfcMifare() {}

  /**
   * Returns the types this library can act as. None from a build without MIFARE.
   *
   * @return card types
   */
  public static Set<DfcMifareType> cardTypes() {
    requireAbi();
    return typesIn(DfcNative.mifareTypes());
  }

  /**
   * Returns the types this library can talk to.
   *
   * @return reader types
   */
  public static Set<DfcMifareType> readerTypes() {
    requireAbi();
    return typesIn(DfcNative.mifareReaderTypes());
  }

  /**
   * Identifies a credential file, DESFire ones included, from its first octets.
   *
   * @param head start of the file
   * @return what the file holds, even when this library does not read it
   * @throws DfcException if it is not a recognised credential file
   */
  public static DfcCredentialFileInfo probe(byte[] head) throws DfcException {
    requireAbi();
    byte[] info = DfcNative.mifareProbe(Objects.requireNonNull(head, "head"));
    return new DfcCredentialFileInfo(info[0] != 0, info[1] & 0xff, info[2] & 0xff);
  }

  static void requireAbi() {
    if (DfcNative.mifareAbiVersion() != DfcMifareAbi.DFC_FFI_MIFARE_ABI_VERSION)
      throw new IllegalStateException("the native library speaks another MIFARE interface version");
  }

  private static Set<DfcMifareType> typesIn(int bits) {
    Set<DfcMifareType> types = EnumSet.noneOf(DfcMifareType.class);
    for (DfcMifareType type : DfcMifareType.values())
      if ((bits >> type.code() & 1) != 0)
        types.add(type);
    return types;
  }
}
