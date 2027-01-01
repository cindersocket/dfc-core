// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/** Checks on the values of the credential model: nothing is cut to fit. */
final class DfcModelCheck {
  private DfcModelCheck() {}
  static int u8(int value, String name) {
    return (int) range(value, 0xff, name);
  }
  static int u16(int value, String name) {
    return (int) range(value, 0xffff, name);
  }
  static long u32(long value, String name) {
    return range(value, 0xffff_ffffL, name);
  }
  static Integer optionalU8(Integer value, String name) {
    return value == null ? null : (Integer) u8(value, name);
  }
  static Integer optionalU16(Integer value, String name) {
    return value == null ? null : (Integer) u16(value, name);
  }
  static Long optionalU32(Long value, String name) {
    return value == null ? null : (Long) u32(value, name);
  }
  static byte[] exact(byte[] value, int length, String name) {
    if (value.length != length)
      throw new IllegalArgumentException(name + " has " + length + " octets");
    return value.clone();
  }
  static byte[] optional(byte[] value, int length, String name) {
    return value == null ? null : exact(value, length, name);
  }
  static byte[] atMost(byte[] value, int length, String name) {
    if (value.length > length)
      throw new IllegalArgumentException(name + " has at most " + length + " octets");
    return value.clone();
  }
  private static long range(long value, long maximum, String name) {
    if (value < 0 || value > maximum)
      throw new IllegalArgumentException(name + " is outside 0 through " + maximum);
    return value;
  }
}
