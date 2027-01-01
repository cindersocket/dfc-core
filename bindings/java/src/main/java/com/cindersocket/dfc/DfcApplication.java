// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/** One application: its settings, keys and files. */
public final class DfcApplication {
  private final byte[] aid;
  private final int keySettings1;
  private final int keySettings2;
  private final DfcAuthenticationPolicy authentication;
  private final List<DfcKey> keys;
  private final DfcKeySets keySets;
  private final List<DfcFile> files;
  private final Integer isoFileId;
  private final byte[] dfName;
  private final Integer smDisable;
  private final boolean deleteWithApplicationMaster;
  private final byte[] capabilityData;
  private final DfcDelegation delegation;

  private DfcApplication(Builder builder) {
    aid = DfcModelCheck.exact(builder.aid, 3, "aid");
    keySettings1 = DfcModelCheck.u8(builder.keySettings1, "keySettings1");
    keySettings2 = DfcModelCheck.u8(builder.keySettings2, "keySettings2");
    authentication = Objects.requireNonNull(builder.authentication, "authentication");
    keySets = builder.keySets;
    List<DfcKey> given = List.copyOf(builder.keys);
    if (keySets != null && !given.isEmpty() && !given.equals(keySets.sets().get(0).keys()))
      throw new IllegalArgumentException("keys differs from the active key set");
    keys = keySets == null ? given : keySets.sets().get(0).keys();
    files = List.copyOf(builder.files);
    isoFileId = DfcModelCheck.optionalU16(builder.isoFileId, "isoFileId");
    dfName = DfcModelCheck.atMost(builder.dfName, 16, "dfName");
    smDisable = DfcModelCheck.optionalU8(builder.smDisable, "smDisable");
    deleteWithApplicationMaster = builder.deleteWithApplicationMaster;
    capabilityData = DfcModelCheck.optional(builder.capabilityData, 10, "capabilityData");
    delegation = builder.delegation;
  }

  /**
   * Starts from the values that have no usual one.
   *
   * @param aid aID, most significant octet first, as the text encoding writes it; 3 octets
   * @param keySettings1 key settings 1; 0 through 255
   * @param keySettings2 key settings 2: key type and count; 0 through 255
   * @param authentication accepted authentication commands
   * @param keys keys of the active set, slot 0 first
   * @return a builder with everything else absent
   */
  public static Builder builder(byte[] aid, int keySettings1, int keySettings2,
      DfcAuthenticationPolicy authentication, List<DfcKey> keys) {
    Builder builder = new Builder();
    builder.aid = aid;
    builder.keySettings1 = keySettings1;
    builder.keySettings2 = keySettings2;
    builder.authentication = authentication;
    builder.keys = keys;
    return builder;
  }

  /**
   * Starts from this one, to change some of it.
   *
   * @return a builder that holds these values
   */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.aid = aid;
    builder.keySettings1 = keySettings1;
    builder.keySettings2 = keySettings2;
    builder.authentication = authentication;
    builder.keys = keySets == null ? keys : List.of();
    builder.keySets = keySets;
    builder.files = files;
    builder.isoFileId = isoFileId;
    builder.dfName = dfName;
    builder.smDisable = smDisable;
    builder.deleteWithApplicationMaster = deleteWithApplicationMaster;
    builder.capabilityData = capabilityData;
    builder.delegation = delegation;
    return builder;
  }

  /**
   * AID, most significant octet first, as the text encoding writes it.
   *
   * @return a copy: 3 octets
   */
  public byte[] aid() {
    return aid.clone();
  }

  /**
   * Key settings 1.
   *
   * @return 0 through 255
   */
  public int keySettings1() {
    return keySettings1;
  }

  /**
   * Key settings 2: key type and count.
   *
   * @return 0 through 255
   */
  public int keySettings2() {
    return keySettings2;
  }

  /**
   * Accepted authentication commands.
   *
   * @return the value
   */
  public DfcAuthenticationPolicy authentication() {
    return authentication;
  }

  /**
   * Keys of the active set, slot 0 first.
   *
   * @return an unmodifiable list
   */
  public List<DfcKey> keys() {
    return keys;
  }

  /**
   * Key sets.
   *
   * @return null for none
   */
  public DfcKeySets keySets() {
    return keySets;
  }

  /**
   * Files of the application.
   *
   * @return an unmodifiable list
   */
  public List<DfcFile> files() {
    return files;
  }

  /**
   * ISO file identifier.
   *
   * @return 0 through 65535, or null for none
   */
  public Integer isoFileId() {
    return isoFileId;
  }

  /**
   * ISO DF name.
   *
   * @return a copy: at most 16 octets, empty for none
   */
  public byte[] dfName() {
    return dfName.clone();
  }

  /**
   * Secure messaging modes that are off.
   *
   * @return 0 through 255, or null for none
   */
  public Integer smDisable() {
    return smDisable;
  }

  /**
   * Whether the application's master key may delete it.
   *
   * @return whether it is so
   */
  public boolean deleteWithApplicationMaster() {
    return deleteWithApplicationMaster;
  }

  /**
   * Capability data.
   *
   * @return a copy: 10 octets, or null for none
   */
  public byte[] capabilityData() {
    return capabilityData == null ? null : capabilityData.clone();
  }

  /**
   * State of a delegated application.
   *
   * @return null for none
   */
  public DfcDelegation delegation() {
    return delegation;
  }

  void writeSettings(DfcModelWriter out) {
    out.octets(aid);
    out.u8(keySettings1);
    out.u8(keySettings2);
    authentication.write(out);
    out.keyCount(keys, keySettings2);
    out.optionalU16(isoFileId);
    out.bounded(dfName, 16);
    out.optionalU8(smDisable);
    out.flag(deleteWithApplicationMaster);
    out.optional(capabilityData);
    out.optional(delegation, value -> value.write(out));
    List<DfcKeySets.KeySet> sets = keySets == null ? List.of() : keySets.sets();
    out.u32(sets.size());
    if (keySets == null) {
      keys.forEach(key -> key.write(out));
    } else {
      out.u8(keySets.maximumKeySize());
      out.u8(keySets.settings());
      for (DfcKeySets.KeySet set : sets) {
        out.u8(set.version());
        out.u8(set.type());
        out.flag(set.initialized());
      }
      sets.forEach(set -> set.keys().forEach(key -> key.write(out)));
    }
  }
  void write(DfcModelWriter out) {
    writeSettings(out);
    out.u32(files.size());
    files.forEach(file -> file.write(out));
  }
  static Builder read(DfcModelReader in) throws DfcException {
    Builder builder =
        builder(in.octets(3), in.u8(), in.u8(), DfcAuthenticationPolicy.read(in), List.of());
    int count = in.keyCount();
    builder.isoFileId(in.optionalU16())
        .dfName(in.bounded(16))
        .smDisable(in.optionalU8())
        .deleteWithApplicationMaster(in.flag())
        .capabilityData(in.optional(10))
        .delegation(in.flag() ? DfcDelegation.read(in) : null);
    int setCount = in.count(DfcKeySets.CAPACITY);
    if (setCount == 0)
      return builder.keys(in.keys(count));
    int maximumKeySize = in.u8();
    int settings = in.u8();
    int[][] heads = new int[setCount][];
    for (int i = 0; i < setCount; i++) heads[i] = new int[] {in.u8(), in.u8(), in.u8()};
    List<DfcKeySets.KeySet> sets = new ArrayList<>();
    for (int[] head : heads)
      sets.add(new DfcKeySets.KeySet(head[0], head[1], head[2] != 0, in.keys(count)));
    return builder.keySets(new DfcKeySets(maximumKeySize, settings, sets));
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof DfcApplication that && DfcModelWriter.same(this::write, that::write);
  }
  @Override
  public int hashCode() {
    return DfcModelWriter.hash(this::write);
  }
  private static String hex(byte[] bytes) {
    char[] digits = "0123456789abcdef".toCharArray();
    char[] out = new char[bytes.length * 2];
    for (int i = 0; i < bytes.length; i++) {
      int value = bytes[i] & 0xff;
      out[i * 2] = digits[value >>> 4];
      out[i * 2 + 1] = digits[value & 0x0f];
    }
    return new String(out);
  }

  @Override
  public String toString() {
    return "DfcApplication["
        + "aid=" + hex(aid) + ", keys=" + keys.size() + ", files=" + files + "]";
  }

  /** Changes one value at a time. {@link #build} checks them. */
  public static final class Builder {
    private byte[] aid;
    private int keySettings1;
    private int keySettings2;
    private DfcAuthenticationPolicy authentication;
    private List<DfcKey> keys = List.of();
    private DfcKeySets keySets;
    private List<DfcFile> files = List.of();
    private Integer isoFileId;
    private byte[] dfName = new byte[0];
    private Integer smDisable;
    private boolean deleteWithApplicationMaster;
    private byte[] capabilityData;
    private DfcDelegation delegation;

    private Builder() {}

    /**
     * AID, most significant octet first, as the text encoding writes it.
     *
     * @param value the new value: 3 octets
     * @return this builder
     */
    public Builder aid(byte[] value) {
      aid = value.clone();
      return this;
    }

    /**
     * Key settings 1.
     *
     * @param value the new value: 0 through 255
     * @return this builder
     */
    public Builder keySettings1(int value) {
      keySettings1 = value;
      return this;
    }

    /**
     * Key settings 2: key type and count.
     *
     * @param value the new value: 0 through 255
     * @return this builder
     */
    public Builder keySettings2(int value) {
      keySettings2 = value;
      return this;
    }

    /**
     * Accepted authentication commands.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder authentication(DfcAuthenticationPolicy value) {
      authentication = value;
      return this;
    }

    /**
     * Keys of the active set, slot 0 first.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder keys(List<DfcKey> value) {
      keys = value;
      return this;
    }

    /**
     * Key sets. The first gives the keys, so leave {@link #keys} empty with them.
     *
     * @param value the new value: null for none
     * @return this builder
     */
    public Builder keySets(DfcKeySets value) {
      keySets = value;
      return this;
    }

    /**
     * Files of the application.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder files(List<DfcFile> value) {
      files = value;
      return this;
    }

    /**
     * ISO file identifier.
     *
     * @param value the new value: 0 through 65535, or null for none
     * @return this builder
     */
    public Builder isoFileId(Integer value) {
      isoFileId = value;
      return this;
    }

    /**
     * ISO DF name.
     *
     * @param value the new value: at most 16 octets, empty for none
     * @return this builder
     */
    public Builder dfName(byte[] value) {
      dfName = value.clone();
      return this;
    }

    /**
     * Secure messaging modes that are off.
     *
     * @param value the new value: 0 through 255, or null for none
     * @return this builder
     */
    public Builder smDisable(Integer value) {
      smDisable = value;
      return this;
    }

    /**
     * Whether the application's master key may delete it.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder deleteWithApplicationMaster(boolean value) {
      deleteWithApplicationMaster = value;
      return this;
    }

    /**
     * Capability data.
     *
     * @param value the new value: 10 octets, or null for none
     * @return this builder
     */
    public Builder capabilityData(byte[] value) {
      capabilityData = value == null ? null : value.clone();
      return this;
    }

    /**
     * State of a delegated application.
     *
     * @param value the new value: null for none
     * @return this builder
     */
    public Builder delegation(DfcDelegation value) {
      delegation = value;
      return this;
    }

    /**
     * Checks the values and freezes them.
     *
     * @return the immutable result
     * @throws IllegalArgumentException if a value is out of range or has the wrong length
     */
    public DfcApplication build() {
      return new DfcApplication(this);
    }
  }
}
