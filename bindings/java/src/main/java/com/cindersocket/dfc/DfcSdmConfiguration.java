// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/** Secure dynamic messaging settings of a standard data file. */
public final class DfcSdmConfiguration {
  private final int options;
  private final int accessRights;
  private final Long uidOffset;
  private final Long counterOffset;
  private final Long piccDataOffset;
  private final Long macInputOffset;
  private final Long macOffset;
  private final Long encryptedFileOffset;
  private final long encryptedFileLength;
  private final Long counterLimit;
  private final long readCounter;

  private DfcSdmConfiguration(Builder builder) {
    options = DfcModelCheck.u8(builder.options, "options");
    accessRights = DfcModelCheck.u16(builder.accessRights, "accessRights");
    uidOffset = DfcModelCheck.optionalU32(builder.uidOffset, "uidOffset");
    counterOffset = DfcModelCheck.optionalU32(builder.counterOffset, "counterOffset");
    piccDataOffset = DfcModelCheck.optionalU32(builder.piccDataOffset, "piccDataOffset");
    macInputOffset = DfcModelCheck.optionalU32(builder.macInputOffset, "macInputOffset");
    macOffset = DfcModelCheck.optionalU32(builder.macOffset, "macOffset");
    encryptedFileOffset =
        DfcModelCheck.optionalU32(builder.encryptedFileOffset, "encryptedFileOffset");
    encryptedFileLength = DfcModelCheck.u32(builder.encryptedFileLength, "encryptedFileLength");
    counterLimit = DfcModelCheck.optionalU32(builder.counterLimit, "counterLimit");
    readCounter = DfcModelCheck.u32(builder.readCounter, "readCounter");
  }

  /**
   * Starts from the values that have no usual one.
   *
   * @param options options octet; 0 through 255
   * @param accessRights access rights, as ChangeFileSettings has them; 0 through 65535
   * @return a builder with everything else absent
   */
  public static Builder builder(int options, int accessRights) {
    Builder builder = new Builder();
    builder.options = options;
    builder.accessRights = accessRights;
    return builder;
  }

  /**
   * Starts from this one, to change some of it.
   *
   * @return a builder that holds these values
   */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.options = options;
    builder.accessRights = accessRights;
    builder.uidOffset = uidOffset;
    builder.counterOffset = counterOffset;
    builder.piccDataOffset = piccDataOffset;
    builder.macInputOffset = macInputOffset;
    builder.macOffset = macOffset;
    builder.encryptedFileOffset = encryptedFileOffset;
    builder.encryptedFileLength = encryptedFileLength;
    builder.counterLimit = counterLimit;
    builder.readCounter = readCounter;
    return builder;
  }

  /**
   * Options octet.
   *
   * @return 0 through 255
   */
  public int options() {
    return options;
  }

  /**
   * Access rights, as ChangeFileSettings has them.
   *
   * @return 0 through 65535
   */
  public int accessRights() {
    return accessRights;
  }

  /**
   * Where the UID is mirrored.
   *
   * @return unsigned 32 bits, or null for none
   */
  public Long uidOffset() {
    return uidOffset;
  }

  /**
   * Where the read counter is mirrored.
   *
   * @return unsigned 32 bits, or null for none
   */
  public Long counterOffset() {
    return counterOffset;
  }

  /**
   * Where the encrypted PICC data is.
   *
   * @return unsigned 32 bits, or null for none
   */
  public Long piccDataOffset() {
    return piccDataOffset;
  }

  /**
   * Where the input of the MAC begins.
   *
   * @return unsigned 32 bits, or null for none
   */
  public Long macInputOffset() {
    return macInputOffset;
  }

  /**
   * Where the MAC is.
   *
   * @return unsigned 32 bits, or null for none
   */
  public Long macOffset() {
    return macOffset;
  }

  /**
   * Where the encrypted file data is.
   *
   * @return unsigned 32 bits, or null for none
   */
  public Long encryptedFileOffset() {
    return encryptedFileOffset;
  }

  /**
   * Length of the encrypted file data.
   *
   * @return unsigned 32 bits
   */
  public long encryptedFileLength() {
    return encryptedFileLength;
  }

  /**
   * Limit of the read counter.
   *
   * @return unsigned 32 bits, or null for none
   */
  public Long counterLimit() {
    return counterLimit;
  }

  /**
   * Reads so far.
   *
   * @return unsigned 32 bits
   */
  public long readCounter() {
    return readCounter;
  }

  void write(DfcModelWriter out) {
    out.u8(options);
    out.u16(accessRights);
    out.optionalU32(uidOffset);
    out.optionalU32(counterOffset);
    out.optionalU32(piccDataOffset);
    out.optionalU32(macInputOffset);
    out.optionalU32(macOffset);
    out.optionalU32(encryptedFileOffset);
    out.u32(encryptedFileLength);
    out.optionalU32(counterLimit);
    out.u32(readCounter);
  }
  static DfcSdmConfiguration read(DfcModelReader in) throws DfcException {
    return builder(in.u8(), in.u16())
        .uidOffset(in.optionalU32())
        .counterOffset(in.optionalU32())
        .piccDataOffset(in.optionalU32())
        .macInputOffset(in.optionalU32())
        .macOffset(in.optionalU32())
        .encryptedFileOffset(in.optionalU32())
        .encryptedFileLength(in.u32())
        .counterLimit(in.optionalU32())
        .readCounter(in.u32())
        .build();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof DfcSdmConfiguration that
        && DfcModelWriter.same(this::write, that::write);
  }
  @Override
  public int hashCode() {
    return DfcModelWriter.hash(this::write);
  }
  @Override
  public String toString() {
    return "DfcSdmConfiguration["
        + "options=" + options + ", accessRights=" + accessRights + ", readCounter=" + readCounter
        + "]";
  }

  /** Changes one value at a time. {@link #build} checks them. */
  public static final class Builder {
    private int options;
    private int accessRights;
    private Long uidOffset;
    private Long counterOffset;
    private Long piccDataOffset;
    private Long macInputOffset;
    private Long macOffset;
    private Long encryptedFileOffset;
    private long encryptedFileLength;
    private Long counterLimit;
    private long readCounter;

    private Builder() {}

    /**
     * Options octet.
     *
     * @param value the new value: 0 through 255
     * @return this builder
     */
    public Builder options(int value) {
      options = value;
      return this;
    }

    /**
     * Access rights, as ChangeFileSettings has them.
     *
     * @param value the new value: 0 through 65535
     * @return this builder
     */
    public Builder accessRights(int value) {
      accessRights = value;
      return this;
    }

    /**
     * Where the UID is mirrored.
     *
     * @param value the new value: unsigned 32 bits, or null for none
     * @return this builder
     */
    public Builder uidOffset(Long value) {
      uidOffset = value;
      return this;
    }

    /**
     * Where the read counter is mirrored.
     *
     * @param value the new value: unsigned 32 bits, or null for none
     * @return this builder
     */
    public Builder counterOffset(Long value) {
      counterOffset = value;
      return this;
    }

    /**
     * Where the encrypted PICC data is.
     *
     * @param value the new value: unsigned 32 bits, or null for none
     * @return this builder
     */
    public Builder piccDataOffset(Long value) {
      piccDataOffset = value;
      return this;
    }

    /**
     * Where the input of the MAC begins.
     *
     * @param value the new value: unsigned 32 bits, or null for none
     * @return this builder
     */
    public Builder macInputOffset(Long value) {
      macInputOffset = value;
      return this;
    }

    /**
     * Where the MAC is.
     *
     * @param value the new value: unsigned 32 bits, or null for none
     * @return this builder
     */
    public Builder macOffset(Long value) {
      macOffset = value;
      return this;
    }

    /**
     * Where the encrypted file data is.
     *
     * @param value the new value: unsigned 32 bits, or null for none
     * @return this builder
     */
    public Builder encryptedFileOffset(Long value) {
      encryptedFileOffset = value;
      return this;
    }

    /**
     * Length of the encrypted file data.
     *
     * @param value the new value: unsigned 32 bits
     * @return this builder
     */
    public Builder encryptedFileLength(long value) {
      encryptedFileLength = value;
      return this;
    }

    /**
     * Limit of the read counter.
     *
     * @param value the new value: unsigned 32 bits, or null for none
     * @return this builder
     */
    public Builder counterLimit(Long value) {
      counterLimit = value;
      return this;
    }

    /**
     * Reads so far.
     *
     * @param value the new value: unsigned 32 bits
     * @return this builder
     */
    public Builder readCounter(long value) {
      readCounter = value;
      return this;
    }

    /**
     * Checks the values and freezes them.
     *
     * @return the immutable result
     * @throws IllegalArgumentException if a value is out of range or has the wrong length
     */
    public DfcSdmConfiguration build() {
      return new DfcSdmConfiguration(this);
    }
  }
}
