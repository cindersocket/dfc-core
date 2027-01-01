// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/**
 * Identity and selection keys of the virtual card.
 *
 * @param installationId installation identifier; at most 16 octets, empty for none
 * @param information information octet; 0 through 255
 * @param capabilities virtual-card capabilities; 2 octets
 * @param uid uID that the virtual card gives; at most 10 octets, empty for none
 * @param selectMacKey selection MAC key; 16 octets
 * @param selectEncryptionKey selection encryption key; 16 octets
 * @param authenticationMandatory whether selection must be authenticated
 */
public record DfcVirtualCardConfiguration(byte[] installationId, int information,
    byte[] capabilities, byte[] uid, byte[] selectMacKey, byte[] selectEncryptionKey,
    boolean authenticationMandatory) {
  /**
   * Checks and copies the values.
   *
   * @param installationId installation identifier; at most 16 octets, empty for none
   * @param information information octet; 0 through 255
   * @param capabilities virtual-card capabilities; 2 octets
   * @param uid uID that the virtual card gives; at most 10 octets, empty for none
   * @param selectMacKey selection MAC key; 16 octets
   * @param selectEncryptionKey selection encryption key; 16 octets
   * @param authenticationMandatory whether selection must be authenticated
   * @throws IllegalArgumentException if a value is out of range or has the wrong length
   */
  public DfcVirtualCardConfiguration {
    installationId = DfcModelCheck.atMost(installationId, 16, "installationId");
    information = DfcModelCheck.u8(information, "information");
    capabilities = DfcModelCheck.exact(capabilities, 2, "capabilities");
    uid = DfcModelCheck.atMost(uid, 10, "uid");
    selectMacKey = DfcModelCheck.exact(selectMacKey, 16, "selectMacKey");
    selectEncryptionKey = DfcModelCheck.exact(selectEncryptionKey, 16, "selectEncryptionKey");
  }
  /**
   * Installation identifier.
   *
   * @return a copy: at most 16 octets, empty for none
   */
  @Override
  public byte[] installationId() {
    return installationId.clone();
  }
  /**
   * Virtual-card capabilities.
   *
   * @return a copy: 2 octets
   */
  @Override
  public byte[] capabilities() {
    return capabilities.clone();
  }
  /**
   * UID that the virtual card gives.
   *
   * @return a copy: at most 10 octets, empty for none
   */
  @Override
  public byte[] uid() {
    return uid.clone();
  }
  /**
   * Selection MAC key.
   *
   * @return a copy: 16 octets
   */
  @Override
  public byte[] selectMacKey() {
    return selectMacKey.clone();
  }
  /**
   * Selection encryption key.
   *
   * @return a copy: 16 octets
   */
  @Override
  public byte[] selectEncryptionKey() {
    return selectEncryptionKey.clone();
  }
  void write(DfcModelWriter out) {
    out.bounded(installationId, 16);
    out.u8(information);
    out.octets(capabilities);
    out.bounded(uid, 10);
    out.octets(selectMacKey);
    out.octets(selectEncryptionKey);
    out.flag(authenticationMandatory);
  }
  static DfcVirtualCardConfiguration read(DfcModelReader in) throws DfcException {
    return new DfcVirtualCardConfiguration(in.bounded(16), in.u8(), in.octets(2), in.bounded(10),
        in.octets(16), in.octets(16), in.flag());
  }
  @Override
  public boolean equals(Object other) {
    return other instanceof DfcVirtualCardConfiguration that
        && DfcModelWriter.same(this::write, that::write);
  }
  @Override
  public int hashCode() {
    return DfcModelWriter.hash(this::write);
  }
  @Override
  public String toString() {
    return "DfcVirtualCardConfiguration["
        + "information=" + information + ", authenticationMandatory=" + authenticationMandatory
        + "]";
  }
}
