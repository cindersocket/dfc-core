package com.cindersocket.dfc;

import java.util.Arrays;

/** A validated DFC credential in canonical binary form. Close it to clear its key-bearing bytes. */
public final class DfcCredential implements AutoCloseable {
  private static final class State implements Runnable {
    private final byte[] binary;
    private boolean closed;
    State(byte[] binary) {
      this.binary = binary;
    }
    @Override
    public synchronized void run() {
      Arrays.fill(binary, (byte) 0);
      closed = true;
    }
    synchronized byte[] requireOpen() {
      if (closed)
        throw new IllegalStateException("credential is closed");
      return binary;
    }
    synchronized boolean isClosed() {
      return closed;
    }
  }
  private final State state;
  private final DfcCleaner.Cleanable cleanable;
  private final int stableHashCode;
  DfcCredential(byte[] binary) {
    state = new State(binary);
    stableHashCode = Arrays.hashCode(binary);
    cleanable = DfcCleaner.register(this, state);
  }
  /**
   * Returns canonical binary form.
   * @return a new copy of the key-bearing bytes
   */
  public byte[] encode() {
    return state.requireOpen().clone();
  }
  /**
   * Renders canonical text form.
   * @return text representation
   * @throws DfcException if native encoding fails
   */
  public String writeText() throws DfcException {
    return DfcNative.credentialText(state.requireOpen());
  }
  /**
   * Validates the decoded model.
   * @throws DfcException if this credential violates a model invariant
   */
  public void validate() throws DfcException {
    DfcNative.credentialValidate(state.requireOpen());
  }
  /**
   * Reports whether an application's master key may delete that application.
   * @param application zero-based application index in credential order
   * @return configured delete permission
   * @throws DfcException if the index is invalid or native decoding fails
   */
  public boolean deleteWithApplicationMaster(int application) throws DfcException {
    return DfcNative.credentialDeleteWithApplicationMaster(state.requireOpen(), application);
  }
  /**
   * Returns a file's additional access-right sets in wire order.
   * @param owner application index, or -1 for a PICC-level file
   * @param fileNumber native file number from 0 through 31
   * @return a new array of packed unsigned 16-bit access-right values
   * @throws DfcException if the index is invalid or native decoding fails
   */
  public int[] additionalAccessRights(int owner, int fileNumber) throws DfcException {
    return DfcNative.credentialAdditionalAccessRights(state.requireOpen(), owner, fileNumber);
  }
  /**
   * Returns persistent card-runtime behavior.
   * @return a typed copy of the card-runtime policy
   * @throws DfcException if native decoding fails
   */
  public DfcCardRuntimePolicy cardRuntimePolicy() throws DfcException {
    return DfcCardRuntimePolicy.decode(DfcNative.credentialCardRuntimePolicy(state.requireOpen()));
  }
  /**
   * Returns the seven octets that end GetVersion: batch, week and year.
   *
   * @return a copy of them, or an empty array when the credential records none
   * @throws DfcException if native decoding fails
   */
  public byte[] productionData() throws DfcException {
    return DfcNative.credentialProductionData(state.requireOpen());
  }
  /**
   * Reads everything that this credential describes.
   *
   * @return an immutable copy, which holds key material and does not depend on this object
   * @throws DfcException if native decoding fails
   */
  public DfcCredentialModel model() throws DfcException {
    byte[] packed = DfcNative.credentialModel(state.requireOpen());
    try {
      return DfcCredentialModel.read(packed);
    } finally {
      Arrays.fill(packed, (byte) 0);
    }
  }
  /**
   * Makes a credential of a model.
   *
   * @param model what the credential describes
   * @return owned credential that must be closed
   * @throws DfcException if the model breaks a rule of the format or does not fit this library
   */
  public static DfcCredential fromModel(DfcCredentialModel model) throws DfcException {
    byte[] packed = DfcModelWriter.pack(model::write);
    try {
      return new DfcCredential(DfcNative.credentialBuild(packed));
    } finally {
      Arrays.fill(packed, (byte) 0);
    }
  }
  /** Clears the canonical key-bearing bytes owned by this object. */
  @Override
  public void close() {
    cleanable.clean();
  }
  @Override
  public boolean equals(Object other) {
    if (other == this)
      return true;
    return other instanceof DfcCredential credential && !state.isClosed()
        && !credential.state.isClosed()
        && Arrays.equals(state.requireOpen(), credential.state.requireOpen());
  }
  @Override
  public int hashCode() {
    return stableHashCode;
  }
}
