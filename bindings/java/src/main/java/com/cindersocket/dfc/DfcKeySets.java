// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.util.List;

/**
 * The key sets of an application that has at least two.
 *
 * @param maximumKeySize longest key that any set may hold: 16 or 24 octets
 * @param settings key-set settings octet
 * @param sets every set, 2 through 16 of them; the first is the active one
 */
public record DfcKeySets(int maximumKeySize, int settings, List<KeySet> sets) {
  static final int CAPACITY = 16;
  /**
   * One key set.
   *
   * @param version version of the set
   * @param type key type of the set
   * @param initialized whether the set has been initialized
   * @param keys its keys, slot 0 first
   */
  public record KeySet(int version, int type, boolean initialized, List<DfcKey> keys) {
    /**
     * Checks and copies the values.
     *
     * @param version version of the set
     * @param type key type of the set
     * @param initialized whether the set has been initialized
     * @param keys its keys, slot 0 first
     * @throws IllegalArgumentException if a value is out of range
     */
    public KeySet {
      version = DfcModelCheck.u8(version, "version");
      type = DfcModelCheck.u8(type, "type");
      keys = List.copyOf(keys);
    }
  }
  /**
   * Checks and copies the values.
   *
   * @param maximumKeySize longest key that any set may hold: 16 or 24 octets
   * @param settings key-set settings octet
   * @param sets every set, 2 through 16 of them; the first is the active one
   * @throws IllegalArgumentException if a value is out of range or the sets differ in key count
   */
  public DfcKeySets {
    maximumKeySize = DfcModelCheck.u8(maximumKeySize, "maximumKeySize");
    settings = DfcModelCheck.u8(settings, "settings");
    sets = List.copyOf(sets);
    if (sets.size() < 2 || sets.size() > CAPACITY)
      throw new IllegalArgumentException("an application has 2 through 16 key sets, or none");
    int count = sets.get(0).keys().size();
    if (sets.stream().anyMatch(set -> set.keys().size() != count))
      throw new IllegalArgumentException("every key set has as many keys as the first");
  }
}
