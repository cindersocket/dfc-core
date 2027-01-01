// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/**
 * Keys that manage delegated applications.
 *
 * @param authenticationKey delegated-application authentication key; 16 octets
 * @param macKey delegated-application MAC key; 16 octets
 * @param encryptionKey delegated-application encryption key; 16 octets
 */
public record DfcDamKeys(byte[] authenticationKey, byte[] macKey, byte[] encryptionKey) {
  /**
   * Checks and copies the values.
   *
   * @param authenticationKey delegated-application authentication key; 16 octets
   * @param macKey delegated-application MAC key; 16 octets
   * @param encryptionKey delegated-application encryption key; 16 octets
   * @throws IllegalArgumentException if a value is out of range or has the wrong length
   */
  public DfcDamKeys {
    authenticationKey = DfcModelCheck.exact(authenticationKey, 16, "authenticationKey");
    macKey = DfcModelCheck.exact(macKey, 16, "macKey");
    encryptionKey = DfcModelCheck.exact(encryptionKey, 16, "encryptionKey");
  }
  /**
   * Delegated-application authentication key.
   *
   * @return a copy: 16 octets
   */
  @Override
  public byte[] authenticationKey() {
    return authenticationKey.clone();
  }
  /**
   * Delegated-application MAC key.
   *
   * @return a copy: 16 octets
   */
  @Override
  public byte[] macKey() {
    return macKey.clone();
  }
  /**
   * Delegated-application encryption key.
   *
   * @return a copy: 16 octets
   */
  @Override
  public byte[] encryptionKey() {
    return encryptionKey.clone();
  }
  void write(DfcModelWriter out) {
    out.octets(authenticationKey);
    out.octets(macKey);
    out.octets(encryptionKey);
  }
  static DfcDamKeys read(DfcModelReader in) throws DfcException {
    return new DfcDamKeys(in.octets(16), in.octets(16), in.octets(16));
  }
  @Override
  public boolean equals(Object other) {
    return other instanceof DfcDamKeys that && DfcModelWriter.same(this::write, that::write);
  }
  @Override
  public int hashCode() {
    return DfcModelWriter.hash(this::write);
  }
  @Override
  public String toString() {
    return "DfcDamKeys["
        + "keys hidden"
        + "]";
  }
}
