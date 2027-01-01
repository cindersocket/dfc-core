// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.io.IOException;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Talks to a MIFARE card through a radio of the caller's. {@link #run} carries out one operation;
 * {@link #begin} and {@link #step} do the same by hand. A {@link DfcException} from a refusal
 * carries the card's code in {@link DfcException#cardStatus()}. Methods are serialized.
 */
public final class DfcMifareReader implements AutoCloseable {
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
        throw new IllegalStateException("MIFARE reader is closed");
      return value;
    }

    @Override
    public void run() {
      long value = handle.getAndSet(0);
      if (value != 0)
        DfcNative.mifareReaderFree(value);
    }
  }

  private DfcMifareReader(long handle) {
    state = new State(handle);
    cleanable = DfcCleaner.register(this, state);
  }

  /**
   * Makes a reader for cards of one type.
   *
   * @param type the card to talk to
   * @return a reader that must be closed
   * @throws DfcException if this library cannot read that type
   */
  public static DfcMifareReader create(DfcMifareType type) throws DfcException {
    DfcMifare.requireAbi();
    return new DfcMifareReader(DfcNative.mifareReaderCreate(type.code()));
  }

  /**
   * Starts an operation.
   *
   * @param operation what to do; copied
   * @throws DfcException if it does not fit the card or the session
   */
  public synchronized void begin(DfcMifareOperation operation) throws DfcException {
    Objects.requireNonNull(operation, "operation");
    for (long value :
        new long[] {operation.address, operation.count, operation.amount, operation.option})
      if (value < 0 || value > 0xffff_ffffL)
        throw new IllegalArgumentException("an operand is not an unsigned 32-bit value");
    DfcNative.mifareReaderBegin(state.require(), operation.op.code(), (int) operation.address,
        (int) operation.count, (int) operation.amount, (int) operation.option, operation.key,
        operation.random, operation.data);
  }

  /**
   * Takes the card's answer, silence at first, and returns what to send next. A frame of zero bits
   * means that the operation has succeeded.
   *
   * @param answer the card's last answer
   * @return the next frame to send
   * @throws DfcException if the card refused or its answer was wrong
   */
  public synchronized DfcMifareFrame step(DfcMifareFrame answer) throws DfcException {
    return DfcMifareFrame.unpack(
        DfcNative.mifareReaderStep(state.require(), answer.data(), answer.parity(), answer.bits()));
  }

  /**
   * Carries out one operation and returns what it brought. A failing transport aborts it, and the
   * card then has to be selected again.
   *
   * @param transport carries the frames
   * @param operation what to do
   * @return the operation's result
   * @throws DfcException if the card refused or its answer was wrong
   * @throws IOException if the transport failed
   */
  public synchronized byte[] run(DfcMifareTransport transport, DfcMifareOperation operation)
      throws DfcException, IOException {
    Objects.requireNonNull(transport, "transport");
    begin(operation);
    boolean done = false;
    try {
      DfcMifareFrame request = step(DfcMifareFrame.silence());
      while (request.bits() != 0) request = step(transport.exchange(request));
      done = true;
    } finally {
      if (!done)
        abort();
    }
    return result();
  }

  /**
   * Returns what the last operation brought.
   *
   * @return result octets
   * @throws DfcException if the native call fails
   */
  public synchronized byte[] result() throws DfcException {
    return DfcNative.mifareReaderResult(state.require());
  }

  /** Ends an operation whose exchange failed on the way. */
  public synchronized void abort() {
    DfcNative.mifareReaderAbort(state.require());
  }

  /**
   * For a radio that selects cards itself, in place of {@link DfcMifareOp#SELECT}.
   *
   * @param identity what the radio learned
   * @throws DfcException if that is not a valid identity
   */
  public synchronized void assumeSelected(DfcMifareIdentity identity) throws DfcException {
    if (identity.sak() < 0 || identity.sak() > 0xff)
      throw new IllegalArgumentException("sak");
    DfcNative.mifareReaderAssumeSelected(
        state.require(), identity.uid(), identity.atqa(), identity.sak());
  }

  /**
   * Returns the card that is selected.
   *
   * @return its identity
   * @throws DfcException if no card is selected
   */
  public synchronized DfcMifareIdentity identity() throws DfcException {
    byte[] packed = DfcNative.mifareReaderIdentity(state.require());
    return new DfcMifareIdentity(Arrays.copyOfRange(packed, 3, packed.length),
        Arrays.copyOfRange(packed, 1, 3), packed[0] & 0xff);
  }

  /**
   * Returns why the card refused: its code or status, or FF for silence.
   *
   * @return unsigned value
   * @throws DfcException if the native call fails
   */
  public synchronized int refusal() throws DfcException {
    return DfcNative.mifareReaderRefusal(state.require());
  }

  /**
   * Returns how many times its usual limit the card asked for. Usually zero.
   *
   * @return unsigned value
   * @throws DfcException if the native call fails
   */
  public synchronized long extraTime() throws DfcException {
    return DfcNative.mifareReaderExtraTime(state.require()) & 0xffff_ffffL;
  }

  /** Wipes and releases the native reader. */
  @Override
  public synchronized void close() {
    cleanable.clean();
  }
}
