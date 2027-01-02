// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/** Carries a reader's frame to a card and brings its answer back. */
@FunctionalInterface
public interface DfcMifareTransport {
  /**
   * Sends one frame.
   *
   * @param request frame to send
   * @return the card's answer, {@link DfcMifareFrame#silence()} when it gave none
   * @throws java.io.IOException if the radio fails
   * @throws DfcException if a virtual card at the other end fails
   */
  DfcMifareFrame exchange(DfcMifareFrame request) throws java.io.IOException, DfcException;
}
