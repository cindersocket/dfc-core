package com.cindersocket.dfc;

/** Shared assertions for the standalone Java tests. */
public final class DfcTestSupport {
  private DfcTestSupport() {}

  public static void check(boolean condition, String message) {
    if (!condition)
      throw new AssertionError(message);
  }
}
