// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/**
 * What selection learns of a card.
 *
 * @param uid 4, 7 or 10 octets
 * @param atqa two octets in transmission order
 * @param sak select acknowledge
 */
public record DfcMifareIdentity(byte[] uid, byte[] atqa, int sak) {}
