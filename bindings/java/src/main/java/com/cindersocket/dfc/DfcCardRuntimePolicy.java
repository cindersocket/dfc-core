package com.cindersocket.dfc;

/**
 * Card-runtime behavior persisted with a credential.
 * @param nonvolatileMemoryHighWater greatest modeled nonvolatile allocation in bytes
 * @param ev2NonFirstResetsCommandCounter whether successful EV2 NonFirst resets CmdCtr
 */
public record
    DfcCardRuntimePolicy(long nonvolatileMemoryHighWater, boolean ev2NonFirstResetsCommandCounter) {
  static DfcCardRuntimePolicy decode(long[] values) {
    if (values == null || values.length != 2)
      throw new IllegalStateException("invalid native card-runtime policy");
    if (values[0] < 0 || values[0] > 0xffffffffL)
      throw new IllegalStateException("invalid nonvolatile-memory high-water mark");
    return new DfcCardRuntimePolicy(values[0], values[1] != 0);
  }
}
