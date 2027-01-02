// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

/** A MIFARE card in process. Methods are serialized. */
public final class DfcMifareCard implements DfcMifareTransport, AutoCloseable {
  private static final int IMAGE = 0;
  private static final int RECORD = 1;
  private static final int BINARY = 2;
  private static final int TEXT = 3;

  private final State state;
  private final DfcCleaner.Cleanable cleanable;

  private static final class State implements Runnable {
    private final AtomicLong handle;

    State(long handle) {
      this.handle = new AtomicLong(handle);
    }

    long require() {
      long value = handle.get();
      if (value == 0)
        throw new IllegalStateException("MIFARE card is closed");
      return value;
    }

    @Override
    public void run() {
      long value = handle.getAndSet(0);
      if (value != 0)
        DfcNative.mifareFree(value);
    }
  }

  private DfcMifareCard(long handle) {
    state = new State(handle);
    cleanable = DfcCleaner.register(this, state);
  }

  /**
   * Makes a card.
   *
   * @param options what it is made of; copied
   * @return a card that must be closed
   * @throws DfcException if the description is not a card this library carries
   */
  public static DfcMifareCard create(DfcMifareCardOptions options) throws DfcException {
    return create(options, null);
  }

  /**
   * Makes a card whose random requests consume the supplied script in order. A request the script
   * cannot satisfy fails with status {@code -5}.
   *
   * @param options what it is made of; copied
   * @param randomScript random octets, or null for the operating system's
   * @return a card that must be closed
   * @throws DfcException if the description is not a card this library carries
   */
  public static DfcMifareCard create(DfcMifareCardOptions options, byte[] randomScript)
      throws DfcException {
    Objects.requireNonNull(options, "options");
    DfcMifare.requireAbi();
    if (options.sak < 0 || options.sak > 0xff || options.staticNonce < 0
        || options.staticNonce > 0xffff_ffffL || options.staticNonceB < 0
        || options.staticNonceB > 0xffff_ffffL)
      throw new IllegalArgumentException("a field of the card is out of range");
    int behaviors = 0;
    for (DfcMifareBehavior behavior : options.behaviors) behaviors |= behavior.code();
    return new DfcMifareCard(
        DfcNative.mifareCreate(options.type.code(), behaviors, (int) options.staticNonce,
            (int) options.staticNonceB, options.uid, options.atqa, options.sak, options.image,
            options.record, options.ats, options.backdoorKey, options.nestedSeeds, randomScript));
  }

  /**
   * Loads the card in a text or binary credential file.
   *
   * @param content the whole file
   * @return a card that must be closed
   * @throws DfcException if the file is malformed or holds another kind of card
   */
  public static DfcMifareCard load(byte[] content) throws DfcException {
    DfcMifare.requireAbi();
    return new DfcMifareCard(DfcNative.mifareLoad(Objects.requireNonNull(content, "content")));
  }

  /**
   * Returns the type the card was made as.
   *
   * @return card type
   * @throws DfcException if the native call fails
   */
  public synchronized DfcMifareType type() throws DfcException {
    int code = DfcNative.mifareType(state.require());
    for (DfcMifareType type : DfcMifareType.values())
      if (type.code() == code)
        return type;
    throw new IllegalStateException("unknown card type " + code);
  }

  /**
   * Answers one frame of a reader. Silence is a frame of zero bits.
   *
   * @param request the reader's frame
   * @return the card's answer
   * @throws DfcException if the card cannot process it
   */
  @Override
  public synchronized DfcMifareFrame exchange(DfcMifareFrame request) throws DfcException {
    return DfcMifareFrame.unpack(DfcNative.mifareExchange(
        state.require(), request.data(), request.parity(), request.bits()));
  }

  /**
   * Takes the field away.
   *
   * @throws DfcException if the native call fails
   */
  public synchronized void fieldOff() throws DfcException {
    DfcNative.mifareFieldOff(state.require());
  }

  /**
   * Returns the blocks or pages as they stand.
   *
   * @return image octets
   * @throws DfcException if the native call fails
   */
  public synchronized byte[] exportImage() throws DfcException {
    return DfcNative.mifareExport(state.require(), IMAGE);
  }

  /**
   * Returns the record as it stands, empty for cards that keep none.
   *
   * @return record octets
   * @throws DfcException if the native call fails
   */
  public synchronized byte[] exportRecord() throws DfcException {
    return DfcNative.mifareExport(state.require(), RECORD);
  }

  /**
   * Returns a binary credential file of the card as it stands.
   *
   * @return file content
   * @throws DfcException if encoding fails
   */
  public synchronized byte[] encode() throws DfcException {
    return DfcNative.mifareExport(state.require(), BINARY);
  }

  /**
   * Returns a text credential file of the card as it stands.
   *
   * @return file content
   * @throws DfcException if encoding fails
   */
  public synchronized String writeText() throws DfcException {
    return new String(DfcNative.mifareExport(state.require(), TEXT), StandardCharsets.UTF_8);
  }

  /** Wipes and releases the native card. */
  @Override
  public synchronized void close() {
    cleanable.clean();
  }
}
