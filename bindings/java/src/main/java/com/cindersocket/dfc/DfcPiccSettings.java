// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.util.List;
import java.util.Objects;

/** The card level: its settings, keys and files. */
public final class DfcPiccSettings {
  private final int keySettings1;
  private final int keySettings2;
  private final DfcAuthenticationPolicy authentication;
  private final List<DfcKey> keys;
  private final List<DfcFile> files;
  private final boolean randomId;
  private final boolean randomIdLegacy;
  private final boolean formatDisabled;
  private final byte[] ats;
  private final Integer sak;
  private final byte[] atqa;
  private final Integer smDisable;
  private final byte[] ev2Capabilities;
  private final DfcProximityConfiguration proximity;
  private final DfcVirtualCardConfiguration virtualCard;
  private final boolean proximityMandatory;
  private final DfcDamKeys damKeys;

  private DfcPiccSettings(Builder builder) {
    keySettings1 = DfcModelCheck.u8(builder.keySettings1, "keySettings1");
    keySettings2 = DfcModelCheck.u8(builder.keySettings2, "keySettings2");
    authentication = Objects.requireNonNull(builder.authentication, "authentication");
    keys = List.copyOf(builder.keys);
    files = List.copyOf(builder.files);
    randomId = builder.randomId;
    randomIdLegacy = builder.randomIdLegacy;
    formatDisabled = builder.formatDisabled;
    ats = DfcModelCheck.atMost(builder.ats, 20, "ats");
    sak = DfcModelCheck.optionalU8(builder.sak, "sak");
    atqa = DfcModelCheck.optional(builder.atqa, 2, "atqa");
    smDisable = DfcModelCheck.optionalU8(builder.smDisable, "smDisable");
    ev2Capabilities = DfcModelCheck.optional(builder.ev2Capabilities, 6, "ev2Capabilities");
    proximity = builder.proximity;
    virtualCard = builder.virtualCard;
    proximityMandatory = builder.proximityMandatory;
    damKeys = builder.damKeys;
  }

  /**
   * Starts from the values that have no usual one.
   *
   * @param keySettings1 key settings 1; 0 through 255
   * @param keySettings2 key settings 2: key type and count; 0 through 255
   * @param authentication accepted authentication commands
   * @param keys card keys, slot 0 first
   * @return a builder with everything else absent
   */
  public static Builder builder(int keySettings1, int keySettings2,
      DfcAuthenticationPolicy authentication, List<DfcKey> keys) {
    Builder builder = new Builder();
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
    builder.keySettings1 = keySettings1;
    builder.keySettings2 = keySettings2;
    builder.authentication = authentication;
    builder.keys = keys;
    builder.files = files;
    builder.randomId = randomId;
    builder.randomIdLegacy = randomIdLegacy;
    builder.formatDisabled = formatDisabled;
    builder.ats = ats;
    builder.sak = sak;
    builder.atqa = atqa;
    builder.smDisable = smDisable;
    builder.ev2Capabilities = ev2Capabilities;
    builder.proximity = proximity;
    builder.virtualCard = virtualCard;
    builder.proximityMandatory = proximityMandatory;
    builder.damKeys = damKeys;
    return builder;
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
   * Card keys, slot 0 first.
   *
   * @return an unmodifiable list
   */
  public List<DfcKey> keys() {
    return keys;
  }

  /**
   * Files at the card level.
   *
   * @return an unmodifiable list
   */
  public List<DfcFile> files() {
    return files;
  }

  /**
   * Whether anticollision presents a random UID.
   *
   * @return whether it is so
   */
  public boolean randomId() {
    return randomId;
  }

  /**
   * Whether that random UID has the old prefix 80.
   *
   * @return whether it is so
   */
  public boolean randomIdLegacy() {
    return randomIdLegacy;
  }

  /**
   * Whether FormatPICC is refused.
   *
   * @return whether it is so
   */
  public boolean formatDisabled() {
    return formatDisabled;
  }

  /**
   * ATS that replaces the usual one.
   *
   * @return a copy: at most 20 octets, empty for none
   */
  public byte[] ats() {
    return ats.clone();
  }

  /**
   * SAK that replaces the usual one.
   *
   * @return 0 through 255, or null for none
   */
  public Integer sak() {
    return sak;
  }

  /**
   * ATQA that replaces the usual one.
   *
   * @return a copy: 2 octets, or null for none
   */
  public byte[] atqa() {
    return atqa == null ? null : atqa.clone();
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
   * Capabilities that EV2 First answers.
   *
   * @return a copy: 6 octets, or null for none
   */
  public byte[] ev2Capabilities() {
    return ev2Capabilities == null ? null : ev2Capabilities.clone();
  }

  /**
   * Proximity check.
   *
   * @return null for none
   */
  public DfcProximityConfiguration proximity() {
    return proximity;
  }

  /**
   * Virtual card.
   *
   * @return null for none
   */
  public DfcVirtualCardConfiguration virtualCard() {
    return virtualCard;
  }

  /**
   * Whether the card demands a proximity check.
   *
   * @return whether it is so
   */
  public boolean proximityMandatory() {
    return proximityMandatory;
  }

  /**
   * Keys that manage delegated applications.
   *
   * @return null for none
   */
  public DfcDamKeys damKeys() {
    return damKeys;
  }

  void writeSettings(DfcModelWriter out) {
    out.u8(keySettings1);
    out.u8(keySettings2);
    authentication.write(out);
    out.keyCount(keys, keySettings2);
    out.flag(randomId);
    out.flag(randomIdLegacy);
    out.flag(formatDisabled);
    out.bounded(ats, 20);
    out.optionalU8(sak);
    out.optional(atqa);
    out.optionalU8(smDisable);
    out.optional(ev2Capabilities);
    out.optional(proximity, value -> value.write(out));
    out.optional(virtualCard, value -> value.write(out));
    out.flag(proximityMandatory);
    out.optional(damKeys, value -> value.write(out));
    keys.forEach(key -> key.write(out));
  }
  void write(DfcModelWriter out) {
    writeSettings(out);
    out.u32(files.size());
    files.forEach(file -> file.write(out));
  }
  static Builder read(DfcModelReader in) throws DfcException {
    Builder builder = builder(in.u8(), in.u8(), DfcAuthenticationPolicy.read(in), List.of());
    int count = in.keyCount();
    builder.randomId(in.flag())
        .randomIdLegacy(in.flag())
        .formatDisabled(in.flag())
        .ats(in.bounded(20))
        .sak(in.optionalU8())
        .atqa(in.optional(2))
        .smDisable(in.optionalU8())
        .ev2Capabilities(in.optional(6))
        .proximity(in.flag() ? DfcProximityConfiguration.read(in) : null)
        .virtualCard(in.flag() ? DfcVirtualCardConfiguration.read(in) : null)
        .proximityMandatory(in.flag())
        .damKeys(in.flag() ? DfcDamKeys.read(in) : null);
    return builder.keys(in.keys(count));
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof DfcPiccSettings that && DfcModelWriter.same(this::write, that::write);
  }
  @Override
  public int hashCode() {
    return DfcModelWriter.hash(this::write);
  }
  @Override
  public String toString() {
    return "DfcPiccSettings["
        + "keySettings1=" + keySettings1 + ", keySettings2=" + keySettings2
        + ", keys=" + keys.size() + ", files=" + files + "]";
  }

  /** Changes one value at a time. {@link #build} checks them. */
  public static final class Builder {
    private int keySettings1;
    private int keySettings2;
    private DfcAuthenticationPolicy authentication;
    private List<DfcKey> keys = List.of();
    private List<DfcFile> files = List.of();
    private boolean randomId;
    private boolean randomIdLegacy;
    private boolean formatDisabled;
    private byte[] ats = new byte[0];
    private Integer sak;
    private byte[] atqa;
    private Integer smDisable;
    private byte[] ev2Capabilities;
    private DfcProximityConfiguration proximity;
    private DfcVirtualCardConfiguration virtualCard;
    private boolean proximityMandatory;
    private DfcDamKeys damKeys;

    private Builder() {}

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
     * Card keys, slot 0 first.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder keys(List<DfcKey> value) {
      keys = value;
      return this;
    }

    /**
     * Files at the card level.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder files(List<DfcFile> value) {
      files = value;
      return this;
    }

    /**
     * Whether anticollision presents a random UID.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder randomId(boolean value) {
      randomId = value;
      return this;
    }

    /**
     * Whether that random UID has the old prefix 80.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder randomIdLegacy(boolean value) {
      randomIdLegacy = value;
      return this;
    }

    /**
     * Whether FormatPICC is refused.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder formatDisabled(boolean value) {
      formatDisabled = value;
      return this;
    }

    /**
     * ATS that replaces the usual one.
     *
     * @param value the new value: at most 20 octets, empty for none
     * @return this builder
     */
    public Builder ats(byte[] value) {
      ats = value.clone();
      return this;
    }

    /**
     * SAK that replaces the usual one.
     *
     * @param value the new value: 0 through 255, or null for none
     * @return this builder
     */
    public Builder sak(Integer value) {
      sak = value;
      return this;
    }

    /**
     * ATQA that replaces the usual one.
     *
     * @param value the new value: 2 octets, or null for none
     * @return this builder
     */
    public Builder atqa(byte[] value) {
      atqa = value == null ? null : value.clone();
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
     * Capabilities that EV2 First answers.
     *
     * @param value the new value: 6 octets, or null for none
     * @return this builder
     */
    public Builder ev2Capabilities(byte[] value) {
      ev2Capabilities = value == null ? null : value.clone();
      return this;
    }

    /**
     * Proximity check.
     *
     * @param value the new value: null for none
     * @return this builder
     */
    public Builder proximity(DfcProximityConfiguration value) {
      proximity = value;
      return this;
    }

    /**
     * Virtual card.
     *
     * @param value the new value: null for none
     * @return this builder
     */
    public Builder virtualCard(DfcVirtualCardConfiguration value) {
      virtualCard = value;
      return this;
    }

    /**
     * Whether the card demands a proximity check.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder proximityMandatory(boolean value) {
      proximityMandatory = value;
      return this;
    }

    /**
     * Keys that manage delegated applications.
     *
     * @param value the new value: null for none
     * @return this builder
     */
    public Builder damKeys(DfcDamKeys value) {
      damKeys = value;
      return this;
    }

    /**
     * Checks the values and freezes them.
     *
     * @return the immutable result
     * @throws IllegalArgumentException if a value is out of range or has the wrong length
     */
    public DfcPiccSettings build() {
      return new DfcPiccSettings(this);
    }
  }
}
