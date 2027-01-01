// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.util.Arrays;

/**
 * A frame as on air. A frame of zero bits is silence.
 *
 * @param data the octets, {@code (bits + 7) / 8} of them
 * @param parity one bit for each whole octet, the first in the top bit; null means that the radio
 *     already checked it, which only a reader takes
 * @param bits data bits, without parity
 */
public record DfcMifareFrame(byte[] data, byte[] parity, int bits) {
  /**
   * Checks that the buffers hold what the bit count says.
   *
   * @param data frame octets
   * @param parity parity bits, or null
   * @param bits data bits
   * @throws IllegalArgumentException if a buffer is shorter than {@code bits} requires
   */
  public DfcMifareFrame {
    if (bits < 0 || data.length < (bits + 7L) / 8
        || (parity != null && parity.length < (bits / 8 + 7L) / 8))
      throw new IllegalArgumentException("frame is shorter than its bit count");
  }

  /**
   * Returns nothing on air.
   *
   * @return a frame of zero bits
   */
  public static DfcMifareFrame silence() {
    return new DfcMifareFrame(new byte[0], new byte[0], 0);
  }

  // Two octets of bit count, then the octets and their parity.
  static DfcMifareFrame unpack(byte[] packed) {
    int bits = (packed[0] & 0xff) << 8 | (packed[1] & 0xff);
    int data = 2 + (bits + 7) / 8;
    return new DfcMifareFrame(Arrays.copyOfRange(packed, 2, data),
        Arrays.copyOfRange(packed, data, data + (bits / 8 + 7) / 8), bits);
  }
}
