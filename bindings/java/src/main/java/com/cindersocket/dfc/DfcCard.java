// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.util.List;
import java.util.Objects;

/** The chip that a credential describes. */
public final class DfcCard {
  private final Generation generation;
  private final long storage;
  private final byte[] uid;
  private final UidProvenance uidProvenance;
  private final byte[] hardwareVersion;
  private final byte[] softwareVersion;
  private final byte[] staticSignature;
  private final long nonvolatileMemoryHighWater;
  private final boolean ev2NonFirstResetsCommandCounter;
  private final byte[] productionData;

  private DfcCard(Builder builder) {
    generation = Objects.requireNonNull(builder.generation, "generation");
    storage = DfcModelCheck.u32(builder.storage, "storage");
    uid = DfcModelCheck.atMost(builder.uid, 10, "uid");
    uidProvenance = Objects.requireNonNull(builder.uidProvenance, "uidProvenance");
    hardwareVersion = DfcModelCheck.optional(builder.hardwareVersion, 7, "hardwareVersion");
    softwareVersion = DfcModelCheck.optional(builder.softwareVersion, 7, "softwareVersion");
    staticSignature = DfcModelCheck.optional(builder.staticSignature, 56, "staticSignature");
    nonvolatileMemoryHighWater =
        DfcModelCheck.u32(builder.nonvolatileMemoryHighWater, "nonvolatileMemoryHighWater");
    ev2NonFirstResetsCommandCounter = builder.ev2NonFirstResetsCommandCounter;
    productionData = DfcModelCheck.optional(builder.productionData, 7, "productionData");
  }

  /**
   * Starts from the values that have no usual one.
   *
   * @param generation generation that the card answers as
   * @param storage user memory in octets; unsigned 32 bits
   * @param uid uID of 4, 7 or 10 octets; at most 10 octets, empty for none
   * @return a builder with everything else absent
   */
  public static Builder builder(Generation generation, long storage, byte[] uid) {
    Builder builder = new Builder();
    builder.generation = generation;
    builder.storage = storage;
    builder.uid = uid;
    return builder;
  }

  /**
   * Starts from this one, to change some of it.
   *
   * @return a builder that holds these values
   */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.generation = generation;
    builder.storage = storage;
    builder.uid = uid;
    builder.uidProvenance = uidProvenance;
    builder.hardwareVersion = hardwareVersion;
    builder.softwareVersion = softwareVersion;
    builder.staticSignature = staticSignature;
    builder.nonvolatileMemoryHighWater = nonvolatileMemoryHighWater;
    builder.ev2NonFirstResetsCommandCounter = ev2NonFirstResetsCommandCounter;
    builder.productionData = productionData;
    return builder;
  }

  /**
   * Generation that the card answers as.
   *
   * @return the value
   */
  public Generation generation() {
    return generation;
  }

  /**
   * User memory in octets.
   *
   * @return unsigned 32 bits
   */
  public long storage() {
    return storage;
  }

  /**
   * UID of 4, 7 or 10 octets.
   *
   * @return a copy: at most 10 octets, empty for none
   */
  public byte[] uid() {
    return uid.clone();
  }

  /**
   * Where the UID came from.
   *
   * @return the value
   */
  public UidProvenance uidProvenance() {
    return uidProvenance;
  }

  /**
   * Hardware part of GetVersion, when it is not the usual one.
   *
   * @return a copy: 7 octets, or null for none
   */
  public byte[] hardwareVersion() {
    return hardwareVersion == null ? null : hardwareVersion.clone();
  }

  /**
   * Software part of GetVersion, when it is not the usual one.
   *
   * @return a copy: 7 octets, or null for none
   */
  public byte[] softwareVersion() {
    return softwareVersion == null ? null : softwareVersion.clone();
  }

  /**
   * Originality signature that ReadSignature answers.
   *
   * @return a copy: 56 octets, or null for none
   */
  public byte[] staticSignature() {
    return staticSignature == null ? null : staticSignature.clone();
  }

  /**
   * Most nonvolatile memory ever allocated, in octets.
   *
   * @return unsigned 32 bits
   */
  public long nonvolatileMemoryHighWater() {
    return nonvolatileMemoryHighWater;
  }

  /**
   * Whether EV2 NonFirst starts the command counter again.
   *
   * @return whether it is so
   */
  public boolean ev2NonFirstResetsCommandCounter() {
    return ev2NonFirstResetsCommandCounter;
  }

  /**
   * Octets that end GetVersion: batch, week and year.
   *
   * @return a copy: 7 octets, or null for none
   */
  public byte[] productionData() {
    return productionData == null ? null : productionData.clone();
  }

  void write(DfcModelWriter out) {
    out.u32(generation.ordinal() + 1L);
    out.u32(storage);
    out.u32(uidProvenance.ordinal());
    out.bounded(uid, 10);
    out.optional(hardwareVersion);
    out.optional(softwareVersion);
    out.optional(staticSignature);
    out.u32(nonvolatileMemoryHighWater);
    out.flag(ev2NonFirstResetsCommandCounter);
    out.optional(productionData);
  }
  static DfcCard read(DfcModelReader in) throws DfcException {
    Generation generation = in.constant(List.of(Generation.values()), in.u32() - 1);
    long storage = in.u32();
    UidProvenance provenance = in.constant(List.of(UidProvenance.values()), in.u32());
    return builder(generation, storage, in.bounded(10))
        .uidProvenance(provenance)
        .hardwareVersion(in.optional(7))
        .softwareVersion(in.optional(7))
        .staticSignature(in.optional(56))
        .nonvolatileMemoryHighWater(in.u32())
        .ev2NonFirstResetsCommandCounter(in.flag())
        .productionData(in.optional(7))
        .build();
  }

  /** Card generation. */
  public enum Generation {
    /** DESFire EV1. */
    EV1,
    /** DESFire EV2. */
    EV2,
    /** DESFire EV3. */
    EV3
  }
  /** Where a UID came from. */
  public enum UidProvenance {
    /** Read from a card. */
    REAL,
    /** Made up. */
    RANDOM,
    /** Not recorded. */
    UNKNOWN
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof DfcCard that && DfcModelWriter.same(this::write, that::write);
  }
  @Override
  public int hashCode() {
    return DfcModelWriter.hash(this::write);
  }
  @Override
  public String toString() {
    return "DfcCard["
        + "generation=" + generation + ", storage=" + storage + "]";
  }

  /** Changes one value at a time. {@link #build} checks them. */
  public static final class Builder {
    private Generation generation;
    private long storage;
    private byte[] uid;
    private UidProvenance uidProvenance = UidProvenance.REAL;
    private byte[] hardwareVersion;
    private byte[] softwareVersion;
    private byte[] staticSignature;
    private long nonvolatileMemoryHighWater;
    private boolean ev2NonFirstResetsCommandCounter;
    private byte[] productionData;

    private Builder() {}

    /**
     * Generation that the card answers as.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder generation(Generation value) {
      generation = value;
      return this;
    }

    /**
     * User memory in octets.
     *
     * @param value the new value: unsigned 32 bits
     * @return this builder
     */
    public Builder storage(long value) {
      storage = value;
      return this;
    }

    /**
     * UID of 4, 7 or 10 octets.
     *
     * @param value the new value: at most 10 octets, empty for none
     * @return this builder
     */
    public Builder uid(byte[] value) {
      uid = value.clone();
      return this;
    }

    /**
     * Where the UID came from.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder uidProvenance(UidProvenance value) {
      uidProvenance = value;
      return this;
    }

    /**
     * Hardware part of GetVersion, when it is not the usual one.
     *
     * @param value the new value: 7 octets, or null for none
     * @return this builder
     */
    public Builder hardwareVersion(byte[] value) {
      hardwareVersion = value == null ? null : value.clone();
      return this;
    }

    /**
     * Software part of GetVersion, when it is not the usual one.
     *
     * @param value the new value: 7 octets, or null for none
     * @return this builder
     */
    public Builder softwareVersion(byte[] value) {
      softwareVersion = value == null ? null : value.clone();
      return this;
    }

    /**
     * Originality signature that ReadSignature answers.
     *
     * @param value the new value: 56 octets, or null for none
     * @return this builder
     */
    public Builder staticSignature(byte[] value) {
      staticSignature = value == null ? null : value.clone();
      return this;
    }

    /**
     * Most nonvolatile memory ever allocated, in octets.
     *
     * @param value the new value: unsigned 32 bits
     * @return this builder
     */
    public Builder nonvolatileMemoryHighWater(long value) {
      nonvolatileMemoryHighWater = value;
      return this;
    }

    /**
     * Whether EV2 NonFirst starts the command counter again.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder ev2NonFirstResetsCommandCounter(boolean value) {
      ev2NonFirstResetsCommandCounter = value;
      return this;
    }

    /**
     * Octets that end GetVersion: batch, week and year.
     *
     * @param value the new value: 7 octets, or null for none
     * @return this builder
     */
    public Builder productionData(byte[] value) {
      productionData = value == null ? null : value.clone();
      return this;
    }

    /**
     * Checks the values and freezes them.
     *
     * @return the immutable result
     * @throws IllegalArgumentException if a value is out of range or has the wrong length
     */
    public DfcCard build() {
      return new DfcCard(this);
    }
  }
}
