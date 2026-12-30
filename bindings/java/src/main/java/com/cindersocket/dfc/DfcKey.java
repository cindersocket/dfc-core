// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/**
 * One key slot.
 *
 * @param value key material, as long as the key type says; at most 24 octets, empty for none
 * @param version key version; 0 through 255
 */
public record DfcKey(byte[] value, int version) {
  /**
   * Checks and copies the values.
   *
   * @param value key material, as long as the key type says; at most 24 octets, empty for none
   * @param version key version; 0 through 255
   * @throws IllegalArgumentException if a value is out of range or has the wrong length
   */
  public DfcKey {
    value = DfcModelCheck.atMost(value, 24, "value");
    version = DfcModelCheck.u8(version, "version");
  }
  /**
   * Key material, as long as the key type says.
   *
   * @return a copy: at most 24 octets, empty for none
   */
  @Override
  public byte[] value() {
    return value.clone();
  }
  void write(DfcModelWriter out) {
    out.bounded(value, 24);
    out.u8(version);
  }
  static DfcKey read(DfcModelReader in) throws DfcException {
    return new DfcKey(in.bounded(24), in.u8());
  }
  @Override
  public boolean equals(Object other) {
    return other instanceof DfcKey that && DfcModelWriter.same(this::write, that::write);
  }
  @Override
  public int hashCode() {
    return DfcModelWriter.hash(this::write);
  }
  @Override
  public String toString() {
    return "DfcKey["
        + "length=" + value.length + ", version=" + version + "]";
  }
}
