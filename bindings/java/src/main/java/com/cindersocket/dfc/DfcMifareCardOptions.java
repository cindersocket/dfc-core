// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.util.EnumSet;
import java.util.Set;

/** What a card is made of. */
public final class DfcMifareCardOptions {
  final DfcMifareType type;
  final byte[] image;
  byte[] uid = new byte[0];
  byte[] atqa = new byte[2];
  int sak;
  byte[] record;
  byte[] ats = new byte[0];
  byte[] backdoorKey = new byte[6];
  short[] nestedSeeds = new short[0];
  long staticNonce;
  long staticNonceB;
  Set<DfcMifareBehavior> behaviors = EnumSet.noneOf(DfcMifareBehavior.class);

  /**
   * Starts the description of a card.
   *
   * @param type the card to be
   * @param image its blocks or pages in order, keys included
   */
  public DfcMifareCardOptions(DfcMifareType type, byte[] image) {
    this.type = java.util.Objects.requireNonNull(type, "type");
    this.image = image.clone();
  }

  /**
   * Sets the UID, 4 or 7 octets.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareCardOptions uid(byte[] value) {
    this.uid = value.clone();
    return this;
  }

  /**
   * Sets ATQA in transmission order.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareCardOptions atqa(byte[] value) {
    this.atqa = value.clone();
    return this;
  }

  /**
   * Sets SAK; a Plus derives its own.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareCardOptions sak(int value) {
    this.sak = value;
    return this;
  }

  /**
   * Sets what the card keeps outside its blocks or pages.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareCardOptions record(byte[] value) {
    this.record = value == null ? null : value.clone();
    return this;
  }

  /**
   * Sets the ATS of a Plus.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareCardOptions ats(byte[] value) {
    this.ats = value.clone();
    return this;
  }

  /**
   * Sets the backdoor key, used with {@link DfcMifareBehavior#HAS_BACKDOOR_KEY}.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareCardOptions backdoorKey(byte[] value) {
    this.backdoorKey = value.clone();
    return this;
  }

  /**
   * Sets one seed per sector for predictable nested challenges.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareCardOptions nestedSeeds(short[] value) {
    this.nestedSeeds = value.clone();
    return this;
  }

  /**
   * Sets the unsigned 32-bit nonce for key A.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareCardOptions staticNonce(long value) {
    this.staticNonce = value;
    return this;
  }

  /**
   * Sets the unsigned 32-bit nonce for key B.
   *
   * @param value new value
   * @return this
   */
  public DfcMifareCardOptions staticNonceB(long value) {
    this.staticNonceB = value;
    return this;
  }

  /**
   * Sets how the specimen differs from the usual silicon.
   *
   * @param value behaviors, none for a genuine card
   * @return this
   */
  public DfcMifareCardOptions behaviors(DfcMifareBehavior... value) {
    behaviors = EnumSet.noneOf(DfcMifareBehavior.class);
    behaviors.addAll(java.util.Arrays.asList(value));
    return this;
  }
}
