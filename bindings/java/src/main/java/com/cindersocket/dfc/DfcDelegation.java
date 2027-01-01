// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/**
 * State of a delegated application.
 *
 * @param slotNumber slot number; 0 through 65535
 * @param slotVersion slot version; 0 through 255
 * @param quotaLimit quota, in blocks; 0 through 65535
 * @param freeBlocks blocks still free; 0 through 65535
 * @param formatDisabled whether formatting the application is disabled for good
 */
public record DfcDelegation(
    int slotNumber, int slotVersion, int quotaLimit, int freeBlocks, boolean formatDisabled) {
  /**
   * Checks and copies the values.
   *
   * @param slotNumber slot number; 0 through 65535
   * @param slotVersion slot version; 0 through 255
   * @param quotaLimit quota, in blocks; 0 through 65535
   * @param freeBlocks blocks still free; 0 through 65535
   * @param formatDisabled whether formatting the application is disabled for good
   * @throws IllegalArgumentException if a value is out of range or has the wrong length
   */
  public DfcDelegation {
    slotNumber = DfcModelCheck.u16(slotNumber, "slotNumber");
    slotVersion = DfcModelCheck.u8(slotVersion, "slotVersion");
    quotaLimit = DfcModelCheck.u16(quotaLimit, "quotaLimit");
    freeBlocks = DfcModelCheck.u16(freeBlocks, "freeBlocks");
  }
  void write(DfcModelWriter out) {
    out.u16(slotNumber);
    out.u8(slotVersion);
    out.u16(quotaLimit);
    out.u16(freeBlocks);
    out.flag(formatDisabled);
  }
  static DfcDelegation read(DfcModelReader in) throws DfcException {
    return new DfcDelegation(in.u16(), in.u8(), in.u16(), in.u16(), in.flag());
  }
}
