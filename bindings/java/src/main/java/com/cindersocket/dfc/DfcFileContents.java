// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.util.Arrays;

/** What a file holds. Each kind of file has its own. */
public sealed interface DfcFileContents {
  /**
   * A standard or a backup data file.
   *
   * @param size declared size; unsigned 32 bits
   * @param known contents known from offset 0, which may be shorter than the file; empty for none
   * @param complete whether that is the whole file
   */
  public record Data(long size, byte[] known, boolean complete) implements DfcFileContents {
    /**
     * Checks and copies the values.
     *
     * @param size declared size; unsigned 32 bits
     * @param known contents known from offset 0, which may be shorter than the file; empty for none
     * @param complete whether that is the whole file
     * @throws IllegalArgumentException if a value is out of range or has the wrong length
     */
    public Data {
      size = DfcModelCheck.u32(size, "size");
      known = known.clone();
    }
    /**
     * Contents known from offset 0, which may be shorter than the file.
     *
     * @return a copy: empty for none
     */
    @Override
    public byte[] known() {
      return known.clone();
    }
    void write(DfcModelWriter out) {
      out.u32(size);
      out.flag(complete);
      out.sized(known);
    }
    static Data read(DfcModelReader in) throws DfcException {
      long size = in.u32();
      boolean complete = in.flag();
      return new Data(size, in.sized(), complete);
    }
    @Override
    public boolean equals(Object other) {
      return other instanceof Data that && DfcModelWriter.same(this::write, that::write);
    }
    @Override
    public int hashCode() {
      return DfcModelWriter.hash(this::write);
    }
    @Override
    public String toString() {
      return "Data["
          + "size=" + size + ", known=" + known.length + ", complete=" + complete + "]";
    }
  }
  /**
   * A value file.
   *
   * @param lowerLimit lower limit
   * @param upperLimit upper limit
   * @param current current value
   * @param limitedCredit limitedCredit setting; 0 through 255
   * @param limitedCreditValue credit that LimitedCredit still allows
   */
  public record Value(int lowerLimit, int upperLimit, int current, int limitedCredit,
      int limitedCreditValue) implements DfcFileContents {
    /**
     * Checks and copies the values.
     *
     * @param lowerLimit lower limit
     * @param upperLimit upper limit
     * @param current current value
     * @param limitedCredit limitedCredit setting; 0 through 255
     * @param limitedCreditValue credit that LimitedCredit still allows
     * @throws IllegalArgumentException if a value is out of range or has the wrong length
     */
    public Value {
      limitedCredit = DfcModelCheck.u8(limitedCredit, "limitedCredit");
    }
    void write(DfcModelWriter out) {
      out.i32(lowerLimit);
      out.i32(upperLimit);
      out.i32(current);
      out.u8(limitedCredit);
      out.i32(limitedCreditValue);
    }
    static Value read(DfcModelReader in) throws DfcException {
      return new Value(in.i32(), in.i32(), in.i32(), in.u8(), in.i32());
    }
  }
  /**
   * A linear or a cyclic record file.
   *
   * @param recordSize octets in a record; unsigned 32 bits
   * @param maximumRecords most records that the file holds; unsigned 32 bits
   * @param recordCount records written; unsigned 32 bits
   * @param known leading records known, in the card's order; empty for none
   * @param complete whether that is every record
   */
  public record Records(long recordSize, long maximumRecords, long recordCount, byte[] known,
      boolean complete) implements DfcFileContents {
    /**
     * Checks and copies the values.
     *
     * @param recordSize octets in a record; unsigned 32 bits
     * @param maximumRecords most records that the file holds; unsigned 32 bits
     * @param recordCount records written; unsigned 32 bits
     * @param known leading records known, in the card's order; empty for none
     * @param complete whether that is every record
     * @throws IllegalArgumentException if a value is out of range or has the wrong length
     */
    public Records {
      recordSize = DfcModelCheck.u32(recordSize, "recordSize");
      maximumRecords = DfcModelCheck.u32(maximumRecords, "maximumRecords");
      recordCount = DfcModelCheck.u32(recordCount, "recordCount");
      known = known.clone();
      if (known.length > recordSize * recordCount)
        throw new IllegalArgumentException("known holds more records than recordCount");
    }
    /**
     * Leading records known, in the card's order.
     *
     * @return a copy: empty for none
     */
    @Override
    public byte[] known() {
      return known.clone();
    }
    void write(DfcModelWriter out) {
      out.u32(recordSize);
      out.u32(maximumRecords);
      out.u32(recordCount);
      out.flag(complete);
      out.sized(known);
    }
    static Records read(DfcModelReader in) throws DfcException {
      long recordSize = in.u32();
      long maximumRecords = in.u32();
      long recordCount = in.u32();
      boolean complete = in.flag();
      byte[] stored = in.sized();
      // The library keeps room for the records to come, which are no contents yet.
      int known = (int) Math.min(stored.length, recordSize * recordCount);
      return new Records(
          recordSize, maximumRecords, recordCount, Arrays.copyOf(stored, known), complete);
    }
    @Override
    public boolean equals(Object other) {
      return other instanceof Records that && DfcModelWriter.same(this::write, that::write);
    }
    @Override
    public int hashCode() {
      return DfcModelWriter.hash(this::write);
    }
    @Override
    public String toString() {
      return "Records["
          + "recordSize=" + recordSize + ", maximumRecords=" + maximumRecords
          + ", recordCount=" + recordCount + ", complete=" + complete + "]";
    }
  }
  /**
   * A transaction MAC file.
   *
   * @param keyType key type; 0 through 255
   * @param key transaction MAC key; 16 octets
   * @param keyVersion key version; 0 through 255
   * @param counter transactions so far; unsigned 32 bits
   * @param mac mAC of the last transaction; 8 octets
   * @param previousReaderId reader identifier of the transaction before; 16 octets
   */
  public record TransactionMac(int keyType, byte[] key, int keyVersion, long counter, byte[] mac,
      byte[] previousReaderId) implements DfcFileContents {
    /**
     * Checks and copies the values.
     *
     * @param keyType key type; 0 through 255
     * @param key transaction MAC key; 16 octets
     * @param keyVersion key version; 0 through 255
     * @param counter transactions so far; unsigned 32 bits
     * @param mac mAC of the last transaction; 8 octets
     * @param previousReaderId reader identifier of the transaction before; 16 octets
     * @throws IllegalArgumentException if a value is out of range or has the wrong length
     */
    public TransactionMac {
      keyType = DfcModelCheck.u8(keyType, "keyType");
      key = DfcModelCheck.exact(key, 16, "key");
      keyVersion = DfcModelCheck.u8(keyVersion, "keyVersion");
      counter = DfcModelCheck.u32(counter, "counter");
      mac = DfcModelCheck.exact(mac, 8, "mac");
      previousReaderId = DfcModelCheck.exact(previousReaderId, 16, "previousReaderId");
    }
    /**
     * Transaction MAC key.
     *
     * @return a copy: 16 octets
     */
    @Override
    public byte[] key() {
      return key.clone();
    }
    /**
     * MAC of the last transaction.
     *
     * @return a copy: 8 octets
     */
    @Override
    public byte[] mac() {
      return mac.clone();
    }
    /**
     * Reader identifier of the transaction before.
     *
     * @return a copy: 16 octets
     */
    @Override
    public byte[] previousReaderId() {
      return previousReaderId.clone();
    }
    void write(DfcModelWriter out) {
      out.u8(keyType);
      out.octets(key);
      out.u8(keyVersion);
      out.u32(counter);
      out.octets(mac);
      out.octets(previousReaderId);
    }
    static TransactionMac read(DfcModelReader in) throws DfcException {
      return new TransactionMac(
          in.u8(), in.octets(16), in.u8(), in.u32(), in.octets(8), in.octets(16));
    }
    @Override
    public boolean equals(Object other) {
      return other instanceof TransactionMac that && DfcModelWriter.same(this::write, that::write);
    }
    @Override
    public int hashCode() {
      return DfcModelWriter.hash(this::write);
    }
    @Override
    public String toString() {
      return "TransactionMac["
          + "keyType=" + keyType + ", keyVersion=" + keyVersion + ", counter=" + counter + "]";
    }
  }
}
