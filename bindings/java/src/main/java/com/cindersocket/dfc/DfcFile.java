// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/** One file. */
public final class DfcFile {
  private final int number;
  private final Type type;
  private final int communicationSettings;
  private final int accessRights;
  private final DfcFileContents contents;
  private final Integer isoFileId;
  private final List<Integer> additionalAccessRights;
  private final DfcSdmConfiguration sdm;

  private DfcFile(Builder builder) {
    number = DfcModelCheck.u8(builder.number, "number");
    type = Objects.requireNonNull(builder.type, "type");
    communicationSettings =
        DfcModelCheck.u8(builder.communicationSettings, "communicationSettings");
    accessRights = DfcModelCheck.u16(builder.accessRights, "accessRights");
    contents = Objects.requireNonNull(builder.contents, "contents");
    isoFileId = DfcModelCheck.optionalU16(builder.isoFileId, "isoFileId");
    additionalAccessRights = List.copyOf(builder.additionalAccessRights);
    sdm = builder.sdm;
    additionalAccessRights.forEach(rights -> DfcModelCheck.u16(rights, "additionalAccessRights"));
    if (additionalAccessRights.size() > DfcLayout.DFC_FFI_MAX_ADDITIONAL_ACCESS_RIGHTS)
      throw new IllegalArgumentException("a file has at most seven additional access-right sets");
    if (contents.getClass() != type.contents)
      throw new IllegalArgumentException(
          "a file of this type holds " + type.contents.getSimpleName());
  }

  /**
   * Starts from the values that have no usual one.
   *
   * @param number file number; 0 through 255
   * @param type file type
   * @param communicationSettings communication settings octet; 0 through 255
   * @param accessRights access rights: read, write, read and write, change, from the top four bits;
   *     0 through 65535
   * @param contents what the file holds
   * @return a builder with everything else absent
   */
  public static Builder builder(int number, Type type, int communicationSettings, int accessRights,
      DfcFileContents contents) {
    Builder builder = new Builder();
    builder.number = number;
    builder.type = type;
    builder.communicationSettings = communicationSettings;
    builder.accessRights = accessRights;
    builder.contents = contents;
    return builder;
  }

  /**
   * Starts from this one, to change some of it.
   *
   * @return a builder that holds these values
   */
  public Builder toBuilder() {
    Builder builder = new Builder();
    builder.number = number;
    builder.type = type;
    builder.communicationSettings = communicationSettings;
    builder.accessRights = accessRights;
    builder.contents = contents;
    builder.isoFileId = isoFileId;
    builder.additionalAccessRights = additionalAccessRights;
    builder.sdm = sdm;
    return builder;
  }

  /**
   * File number.
   *
   * @return 0 through 255
   */
  public int number() {
    return number;
  }

  /**
   * File type.
   *
   * @return the value
   */
  public Type type() {
    return type;
  }

  /**
   * Communication settings octet.
   *
   * @return 0 through 255
   */
  public int communicationSettings() {
    return communicationSettings;
  }

  /**
   * Access rights: read, write, read and write, change, from the top four bits.
   *
   * @return 0 through 65535
   */
  public int accessRights() {
    return accessRights;
  }

  /**
   * What the file holds.
   *
   * @return the value
   */
  public DfcFileContents contents() {
    return contents;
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
   * Additional access-right sets, in the order of the command.
   *
   * @return an unmodifiable list
   */
  public List<Integer> additionalAccessRights() {
    return additionalAccessRights;
  }

  /**
   * Secure dynamic messaging.
   *
   * @return null for none
   */
  public DfcSdmConfiguration sdm() {
    return sdm;
  }

  void write(DfcModelWriter out) {
    write(out, (int) DfcLayout.DFC_FFI_OWNER_PICC);
  }
  void write(DfcModelWriter out, int owner) {
    out.i32(owner);
    out.u8(number);
    out.u8(type.ordinal());
    out.u8(communicationSettings);
    out.u16(accessRights);
    out.optionalU16(isoFileId);
    out.u8(additionalAccessRights.size());
    additionalAccessRights.forEach(out::u16);
    if (contents instanceof DfcFileContents.Data data)
      data.write(out);
    else if (contents instanceof DfcFileContents.Value value)
      value.write(out);
    else if (contents instanceof DfcFileContents.Records records)
      records.write(out);
    else
      ((DfcFileContents.TransactionMac) contents).write(out);
    out.optional(sdm, value -> value.write(out));
  }
  /** Reads what follows the owner. */
  static DfcFile read(DfcModelReader in) throws DfcException {
    int number = in.u8();
    Type type = in.constant(List.of(Type.values()), in.u8());
    int communicationSettings = in.u8();
    int accessRights = in.u16();
    Integer isoFileId = in.optionalU16();
    List<Integer> additional = new ArrayList<>();
    for (int left = in.u8(); left > 0; left--) additional.add(in.u16());
    DfcFileContents contents = switch (type) {
      case STANDARD_DATA, BACKUP_DATA -> DfcFileContents.Data.read(in);
      case VALUE -> DfcFileContents.Value.read(in);
      case LINEAR_RECORD, CYCLIC_RECORD -> DfcFileContents.Records.read(in);
      case TRANSACTION_MAC -> DfcFileContents.TransactionMac.read(in);
    };
    return builder(number, type, communicationSettings, accessRights, contents)
        .isoFileId(isoFileId)
        .additionalAccessRights(additional)
        .sdm(in.flag() ? DfcSdmConfiguration.read(in) : null)
        .build();
  }

  /** File type. */
  public enum Type {
    /** Standard data file. */
    STANDARD_DATA(DfcFileContents.Data.class),
    /** Backup data file. */
    BACKUP_DATA(DfcFileContents.Data.class),
    /** Value file. */
    VALUE(DfcFileContents.Value.class),
    /** Linear record file. */
    LINEAR_RECORD(DfcFileContents.Records.class),
    /** Cyclic record file. */
    CYCLIC_RECORD(DfcFileContents.Records.class),
    /** Transaction MAC file. */
    TRANSACTION_MAC(DfcFileContents.TransactionMac.class);

    private final Class<? extends DfcFileContents> contents;
    Type(Class<? extends DfcFileContents> contents) {
      this.contents = contents;
    }
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof DfcFile that && DfcModelWriter.same(this::write, that::write);
  }
  @Override
  public int hashCode() {
    return DfcModelWriter.hash(this::write);
  }
  @Override
  public String toString() {
    return "DfcFile["
        + "number=" + number + ", type=" + type + ", contents=" + contents + "]";
  }

  /** Changes one value at a time. {@link #build} checks them. */
  public static final class Builder {
    private int number;
    private Type type;
    private int communicationSettings;
    private int accessRights;
    private DfcFileContents contents;
    private Integer isoFileId;
    private List<Integer> additionalAccessRights = List.of();
    private DfcSdmConfiguration sdm;

    private Builder() {}

    /**
     * File number.
     *
     * @param value the new value: 0 through 255
     * @return this builder
     */
    public Builder number(int value) {
      number = value;
      return this;
    }

    /**
     * File type.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder type(Type value) {
      type = value;
      return this;
    }

    /**
     * Communication settings octet.
     *
     * @param value the new value: 0 through 255
     * @return this builder
     */
    public Builder communicationSettings(int value) {
      communicationSettings = value;
      return this;
    }

    /**
     * Access rights: read, write, read and write, change, from the top four bits.
     *
     * @param value the new value: 0 through 65535
     * @return this builder
     */
    public Builder accessRights(int value) {
      accessRights = value;
      return this;
    }

    /**
     * What the file holds.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder contents(DfcFileContents value) {
      contents = value;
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
     * Additional access-right sets, in the order of the command.
     *
     * @param value the new value
     * @return this builder
     */
    public Builder additionalAccessRights(List<Integer> value) {
      additionalAccessRights = value;
      return this;
    }

    /**
     * Secure dynamic messaging.
     *
     * @param value the new value: null for none
     * @return this builder
     */
    public Builder sdm(DfcSdmConfiguration value) {
      sdm = value;
      return this;
    }

    /**
     * Checks the values and freezes them.
     *
     * @return the immutable result
     * @throws IllegalArgumentException if a value is out of range or has the wrong length
     */
    public DfcFile build() {
      return new DfcFile(this);
    }
  }
}
