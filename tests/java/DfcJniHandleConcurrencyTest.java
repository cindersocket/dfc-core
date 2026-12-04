package com.cindersocket.dfc;

import static com.cindersocket.dfc.DfcTestSupport.check;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicReference;

public final class DfcJniHandleConcurrencyTest {
  @FunctionalInterface
  private interface Operation {
    void run() throws Throwable;
  }

  private static void race(Operation operation, Operation close) throws Exception {
    var failure = new AtomicReference<Throwable>();
    var start = new java.util.concurrent.CountDownLatch(1);
    Thread operationThread = new Thread(() -> runAfter(start, operation, failure));
    Thread closeThread = new Thread(() -> runAfter(start, close, failure));
    operationThread.start();
    closeThread.start();
    start.countDown();
    operationThread.join();
    closeThread.join();
    Throwable error = failure.get();
    if (error != null && !(error instanceof DfcException))
      throw new AssertionError("unexpected concurrent handle failure", error);
  }

  private static void runAfter(java.util.concurrent.CountDownLatch start, Operation operation,
      AtomicReference<Throwable> failure) {
    try {
      start.await();
      operation.run();
    } catch (Throwable error) {
      failure.compareAndSet(null, error);
    }
  }

  private static void expectInvalid(Operation operation) throws Exception {
    try {
      operation.run();
      throw new AssertionError("closed native handle was accepted");
    } catch (DfcException expected) {
      check(expected.status() != 0, "closed handle status");
    } catch (Exception expected) {
      throw expected;
    } catch (Throwable expected) {
      throw new AssertionError("wrong closed-handle failure", expected);
    }
  }

  public static void main(String[] arguments) throws Exception {
    check(arguments.length == 1, "credential path required");
    byte[] credential = DfcNative.credentialLoad(Files.readAllBytes(Path.of(arguments[0])));

    for (int iteration = 0; iteration < 200; iteration++) {
      long picc = DfcNative.piccCreate(credential, new byte[0]);
      race(() -> DfcNative.piccSnapshot(picc), () -> DfcNative.piccFree(picc));

      long reader = DfcNative.readerCreate();
      race(() -> DfcNative.readerState(reader), () -> DfcNative.readerFree(reader));

      long transactionMac = DfcNative.transactionMacCreate(64, new byte[16], new byte[7], 1);
      race(()
               -> DfcNative.transactionMacAddValue(transactionMac, 0x0c, 1, 1),
          () -> DfcNative.transactionMacFree(transactionMac));
    }

    long picc = DfcNative.piccCreate(credential, new byte[0]);
    DfcNative.piccFree(picc);
    expectInvalid(() -> DfcNative.piccSnapshot(picc));
    expectInvalid(() -> DfcNative.piccFree(picc));
  }
}
