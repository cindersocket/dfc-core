// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/** Takes apart what the native bridge packed, in the order of {@link DfcModelWriter}. */
final class DfcModelReader {
  private final ByteBuffer in;
  DfcModelReader(byte[] packed) {
    in = ByteBuffer.wrap(packed);
  }

  int u8() throws DfcException {
    return octets(1)[0] & 0xff;
  }
  int u16() throws DfcException {
    return u8() << 8 | u8();
  }
  int i32() throws DfcException {
    return u16() << 16 | u16();
  }
  long u32() throws DfcException {
    return i32() & 0xffff_ffffL;
  }
  boolean flag() throws DfcException {
    return u8() != 0;
  }
  int count(int maximum) throws DfcException {
    long value = u32();
    if (value > maximum)
      throw malformed();
    return (int) value;
  }
  byte[] octets(int length) throws DfcException {
    byte[] value = new byte[length];
    try {
      in.get(value);
    } catch (BufferUnderflowException error) {
      throw malformed();
    }
    return value;
  }
  byte[] sized() throws DfcException {
    return octets(count(in.remaining()));
  }
  byte[] bounded(int maximum) throws DfcException {
    int length = u8();
    if (length > maximum)
      throw malformed();
    byte[] value = octets(length);
    octets(maximum - length);
    return value;
  }
  byte[] optional(int length) throws DfcException {
    return flag() ? octets(length) : null;
  }
  Integer optionalU8() throws DfcException {
    return flag() ? (Integer) u8() : null;
  }
  Integer optionalU16() throws DfcException {
    return flag() ? (Integer) u16() : null;
  }
  Long optionalU32() throws DfcException {
    return flag() ? (Long) u32() : null;
  }
  <T> T constant(List<T> values, long ordinal) throws DfcException {
    if (ordinal < 0 || ordinal >= values.size())
      throw malformed();
    return values.get((int) ordinal);
  }
  /** How many keys follow. Each says its own length, so the common one is passed over. */
  int keyCount() throws DfcException {
    int count = count(in.remaining());
    u32();
    return count;
  }
  List<DfcKey> keys(int count) throws DfcException {
    List<DfcKey> keys = new ArrayList<>();
    for (int i = 0; i < count; i++) keys.add(DfcKey.read(this));
    return keys;
  }
  void finish() throws DfcException {
    if (in.hasRemaining())
      throw malformed();
  }
  private static DfcException malformed() {
    return new DfcException("the native library returned a malformed credential model", -1, 0, -1);
  }
}
