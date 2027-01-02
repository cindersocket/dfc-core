package com.cindersocket.dfc;

/** ISO 14443-A activation values presented by a virtual card. */
public final class DfcActivation {
  private final byte[] uid;
  private final byte[] atqa;
  private final int sak;
  private final byte[] ats;
  private final byte[] protocol;
  private final byte[] rfDetail;
  DfcActivation(byte[] uid, byte[] atqa, int sak, byte[] ats, byte[] protocol, byte[] rfDetail) {
    this.uid = uid.clone();
    this.atqa = atqa.clone();
    this.sak = sak;
    this.ats = ats.clone();
    this.protocol = protocol.clone();
    this.rfDetail = rfDetail.clone();
  }
  /**
   * Returns the card identifier.
   * @return a defensive copy of the 4-, 7-, or 10-byte UID
   */
  public byte[] uid() {
    return uid.clone();
  }
  /**
   * Returns the ATQA.
   * @return a defensive copy of the two bytes in wire order
   */
  public byte[] atqa() {
    return atqa.clone();
  }
  /**
   * Returns the SAK.
   * @return the unsigned one-byte value
   */
  public int sak() {
    return sak;
  }
  /**
   * Returns the ATS.
   * @return a defensive copy excluding its length byte
   */
  public byte[] ats() {
    return ats.clone();
  }
  /**
   * Returns the protocol-identification octets.
   * @return a defensive copy, empty when the library gives none
   */
  public byte[] protocol() {
    return protocol.clone();
  }
  /**
   * Returns the RF detail octets.
   * @return a defensive copy, empty when the library gives none
   */
  public byte[] rfDetail() {
    return rfDetail.clone();
  }
}
