// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/** One operation and what it takes. Unused fields stay zero or empty. */
public final class DfcMifareOperation {
  final DfcMifareOp op;
  long address;
  long count;
  long amount;
  long option;
  byte[] key = new byte[0];
  byte[] random = new byte[0];
  byte[] data = new byte[0];

  /**
   * Starts the description of an operation.
   *
   * @param op what to do
   */
  public DfcMifareOperation(DfcMifareOp op) {
    this.op = java.util.Objects.requireNonNull(op, "op");
  }

  /**
   * Sets the block, page or key number.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareOperation address(long value) {
    this.address = value;
    return this;
  }

  /**
   * Sets how many blocks or pages.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareOperation count(long value) {
    this.count = value;
    return this;
  }

  /**
   * Sets the amount of a value operation.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareOperation amount(long value) {
    this.amount = value;
    return this;
  }

  /**
   * Sets the variant of the operation.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareOperation option(long value) {
    this.option = value;
    return this;
  }

  /**
   * Sets the key or password.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareOperation key(byte[] value) {
    this.key = value.clone();
    return this;
  }

  /**
   * Sets a challenge nobody can predict, for a login.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareOperation random(byte[] value) {
    this.random = value.clone();
    return this;
  }

  /**
   * Sets what to write or send.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareOperation data(byte[] value) {
    this.data = value.clone();
    return this;
  }
}
