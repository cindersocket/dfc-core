// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Everything that a DESFire credential describes, as immutable values.
 *
 * <p>{@link DfcCredential#model} reads one and {@link DfcCredential#fromModel} makes a credential
 * of one. The model holds key material that Java cannot clear, so do not keep it for longer than
 * it is needed. Optional fields of a file that have no property here travel along with a model
 * that was read, so saving it loses none of them.
 */
public final class DfcCredentialModel {
  private final DfcCard card;
  private final DfcPiccSettings picc;
  private final List<DfcApplication> applications;
  private final byte[] optionalFields;

  /**
   * Describes a new credential.
   *
   * @param card the chip
   * @param picc the card level
   * @param applications the applications, in the order that the card lists them
   */
  public DfcCredentialModel(DfcCard card, DfcPiccSettings picc, List<DfcApplication> applications) {
    this(card, picc, applications, new byte[0]);
  }
  private DfcCredentialModel(
      DfcCard card, DfcPiccSettings picc, List<DfcApplication> applications, byte[] optional) {
    this.card = Objects.requireNonNull(card, "card");
    this.picc = Objects.requireNonNull(picc, "picc");
    this.applications = List.copyOf(applications);
    optionalFields = optional;
  }
  /**
   * Returns the chip.
   *
   * @return chip-level description
   */
  public DfcCard card() {
    return card;
  }
  /**
   * Returns the card level.
   *
   * @return its settings, keys and files
   */
  public DfcPiccSettings picc() {
    return picc;
  }
  /**
   * Returns the applications.
   *
   * @return an unmodifiable list in the order that the card lists them
   */
  public List<DfcApplication> applications() {
    return applications;
  }
  /**
   * Replaces the chip.
   *
   * @param value the new chip
   * @return a model that differs only in that
   */
  public DfcCredentialModel withCard(DfcCard value) {
    return new DfcCredentialModel(value, picc, applications, optionalFields);
  }
  /**
   * Replaces the card level.
   *
   * @param value the new card level
   * @return a model that differs only in that
   */
  public DfcCredentialModel withPicc(DfcPiccSettings value) {
    return new DfcCredentialModel(card, value, applications, optionalFields);
  }
  /**
   * Replaces the applications.
   *
   * @param value the new applications
   * @return a model that differs only in that
   */
  public DfcCredentialModel withApplications(List<DfcApplication> value) {
    return new DfcCredentialModel(card, picc, value, optionalFields);
  }

  void write(DfcModelWriter out) {
    card.write(out);
    picc.writeSettings(out);
    out.u32(applications.size());
    applications.forEach(application -> application.writeSettings(out));
    out.u32(picc.files().size()
        + applications.stream().mapToLong(application -> application.files().size()).sum());
    picc.files().forEach(file -> file.write(out));
    for (int owner = 0; owner < applications.size(); owner++)
      for (DfcFile file : applications.get(owner).files()) file.write(out, owner);
    out.sized(optionalFields);
  }
  static DfcCredentialModel read(byte[] packed) throws DfcException {
    DfcModelReader in = new DfcModelReader(packed);
    DfcCard card = DfcCard.read(in);
    DfcPiccSettings.Builder picc = DfcPiccSettings.read(in);
    int count = in.count(packed.length);
    List<DfcApplication.Builder> applications = new ArrayList<>();
    List<List<DfcFile>> files = new ArrayList<>();
    files.add(new ArrayList<>());
    for (int i = 0; i < count; i++) {
      applications.add(DfcApplication.read(in));
      files.add(new ArrayList<>());
    }
    // The card level comes first, and its number is one below that of the first application.
    for (long left = in.u32(); left > 0; left--) {
      List<DfcFile> owned = in.constant(files, in.i32() + 1L);
      owned.add(DfcFile.read(in));
    }
    List<DfcApplication> built = new ArrayList<>();
    for (int i = 0; i < count; i++) built.add(applications.get(i).files(files.get(i + 1)).build());
    byte[] optional = in.sized();
    in.finish();
    return new DfcCredentialModel(card, picc.files(files.get(0)).build(), built, optional);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof DfcCredentialModel that
        && DfcModelWriter.same(this::write, that::write);
  }
  @Override
  public int hashCode() {
    return DfcModelWriter.hash(this::write);
  }
  @Override
  public String toString() {
    return "DfcCredentialModel[card=" + card + ", picc=" + picc + ", applications=" + applications
        + "]";
  }
}
