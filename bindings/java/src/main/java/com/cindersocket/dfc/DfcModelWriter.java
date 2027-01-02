// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

/**
 * Packs the credential model for the native bridge, most significant octet first. An optional
 * value is a flag and, when it is there, the value. {@code dfc_jni_model.c} has the same order.
 * The octets hold keys, so every array that this class gives up is cleared.
 */
final class DfcModelWriter implements AutoCloseable {
  private byte[] octets = new byte[512];
  private int length;

  static byte[] pack(Consumer<DfcModelWriter> part) {
    try (DfcModelWriter out = new DfcModelWriter()) {
      part.accept(out);
      return Arrays.copyOf(out.octets, out.length);
    }
  }
  /** Compares two parts of a model by content. */
  static boolean same(Consumer<DfcModelWriter> one, Consumer<DfcModelWriter> other) {
    try (DfcModelWriter a = new DfcModelWriter(); DfcModelWriter b = new DfcModelWriter()) {
      one.accept(a);
      other.accept(b);
      return Arrays.equals(a.octets, 0, a.length, b.octets, 0, b.length);
    }
  }
  static int hash(Consumer<DfcModelWriter> part) {
    byte[] packed = pack(part);
    try {
      return Arrays.hashCode(packed);
    } finally {
      Arrays.fill(packed, (byte) 0);
    }
  }

  void u8(int value) {
    number(value, 1);
  }
  void u16(int value) {
    number(value, 2);
  }
  void u32(long value) {
    number(value, 4);
  }
  void i32(int value) {
    number(value, 4);
  }
  void flag(boolean value) {
    u8(value ? 1 : 0);
  }
  void octets(byte[] value) {
    reserve(value.length);
    System.arraycopy(value, 0, octets, length, value.length);
    length += value.length;
  }
  void sized(byte[] value) {
    u32(value.length);
    octets(value);
  }
  /** A length in one octet, and then as many octets as the longest value has. */
  void bounded(byte[] value, int maximum) {
    u8(value.length);
    octets(value);
    reserve(maximum - value.length);
    length += maximum - value.length;
  }
  <T> void optional(T value, Consumer<T> write) {
    flag(value != null);
    if (value != null)
      write.accept(value);
  }
  void optional(byte[] value) {
    optional(value, this::octets);
  }
  void optionalU8(Integer value) {
    optional(value, this::u8);
  }
  void optionalU16(Integer value) {
    optional(value, this::u16);
  }
  void optionalU32(Long value) {
    optional(value, this::u32);
  }
  /** How many keys there are and how long they are: as key settings 2 say when there are none. */
  void keyCount(List<DfcKey> keys, int keySettings2) {
    u32(keys.size());
    u32(keys.isEmpty() ? (keySettings2 & 0xc0) == 0x40 ? 24 : 16 : keys.get(0).value().length);
  }
  @Override
  public void close() {
    Arrays.fill(octets, (byte) 0);
  }

  private void number(long value, int size) {
    reserve(size);
    for (int shift = 8 * (size - 1); shift >= 0; shift -= 8)
      octets[length++] = (byte) (value >> shift);
  }
  private void reserve(int more) {
    int needed = Math.addExact(length, more);
    if (needed <= octets.length)
      return;
    byte[] grown = Arrays.copyOf(octets, (int) Math.min(Integer.MAX_VALUE - 8L, needed * 2L));
    Arrays.fill(octets, (byte) 0);
    octets = grown;
  }
}
