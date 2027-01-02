// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/**
 * Settings of the proximity check.
 *
 * @param key proximity key; 16 octets, or null for none
 * @param option option octet that PrepareProximityCheck answers; 0 through 255
 * @param bitrate bit rate that PrepareProximityCheck answers; 0 through 255, or null for none
 * @param publishedResponseTime published response time; 0 through 65535
 */
public record
    DfcProximityConfiguration(byte[] key, int option, Integer bitrate, int publishedResponseTime) {
  /**
   * Checks and copies the values.
   *
   * @param key proximity key; 16 octets, or null for none
   * @param option option octet that PrepareProximityCheck answers; 0 through 255
   * @param bitrate bit rate that PrepareProximityCheck answers; 0 through 255, or null for none
   * @param publishedResponseTime published response time; 0 through 65535
   * @throws IllegalArgumentException if a value is out of range or has the wrong length
   */
  public DfcProximityConfiguration {
    key = DfcModelCheck.optional(key, 16, "key");
    option = DfcModelCheck.u8(option, "option");
    bitrate = DfcModelCheck.optionalU8(bitrate, "bitrate");
    publishedResponseTime = DfcModelCheck.u16(publishedResponseTime, "publishedResponseTime");
  }
  /**
   * Proximity key.
   *
   * @return a copy: 16 octets, or null for none
   */
  @Override
  public byte[] key() {
    return key == null ? null : key.clone();
  }
  void write(DfcModelWriter out) {
    out.optional(key);
    out.u8(option);
    out.optionalU8(bitrate);
    out.u16(publishedResponseTime);
  }
  static DfcProximityConfiguration read(DfcModelReader in) throws DfcException {
    return new DfcProximityConfiguration(in.optional(16), in.u8(), in.optionalU8(), in.u16());
  }
  @Override
  public boolean equals(Object other) {
    return other instanceof DfcProximityConfiguration that
        && DfcModelWriter.same(this::write, that::write);
  }
  @Override
  public int hashCode() {
    return DfcModelWriter.hash(this::write);
  }
  @Override
  public String toString() {
    return "DfcProximityConfiguration["
        + "option=" + option + ", bitrate=" + bitrate
        + ", publishedResponseTime=" + publishedResponseTime + "]";
  }
}
