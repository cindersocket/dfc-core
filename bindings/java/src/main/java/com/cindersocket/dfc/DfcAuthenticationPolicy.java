// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/**
 * The authentication commands that a card or an application takes.
 *
 * @param acceptedCommands accepted commands, a sum of the constants here; without it, a credential
 *     gets those of its key type and generation; 0 through 255, or null for none
 * @param preferredCommand one of the constants here that a client should choose; 0 through 255, or
 *     null for none
 */
public record DfcAuthenticationPolicy(Integer acceptedCommands, Integer preferredCommand) {
  /** Native D40 authentication. */
  public static final int D40 = 0x01;
  /** Native ISO authentication. */
  public static final int ISO_NATIVE = 0x02;
  /** Native AES authentication. */
  public static final int AES = 0x04;
  /** EV2 First authentication. */
  public static final int EV2_FIRST = 0x08;
  /** EV2 NonFirst authentication. */
  public static final int EV2_NON_FIRST = 0x10;
  /** ISO 7816 mutual authentication. */
  public static final int ISO_7816 = 0x20;
  /**
   * Checks and copies the values.
   *
   * @param acceptedCommands accepted commands, a sum of the constants here; without it, a
   *     credential gets those of its key type and generation; 0 through 255, or null for none
   * @param preferredCommand one of the constants here that a client should choose; 0 through 255,
   *     or null for none
   * @throws IllegalArgumentException if a value is out of range or has the wrong length
   */
  public DfcAuthenticationPolicy {
    acceptedCommands = DfcModelCheck.optionalU8(acceptedCommands, "acceptedCommands");
    preferredCommand = DfcModelCheck.optionalU8(preferredCommand, "preferredCommand");
  }
  void write(DfcModelWriter out) {
    out.optionalU8(acceptedCommands);
    out.optionalU8(preferredCommand);
  }
  static DfcAuthenticationPolicy read(DfcModelReader in) throws DfcException {
    return new DfcAuthenticationPolicy(in.optionalU8(), in.optionalU8());
  }
}
