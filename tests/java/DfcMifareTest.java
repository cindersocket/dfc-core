// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
import com.cindersocket.dfc.DfcException;
import com.cindersocket.dfc.DfcMifare;
import com.cindersocket.dfc.DfcMifareCard;
import com.cindersocket.dfc.DfcMifareCardOptions;
import com.cindersocket.dfc.DfcMifareFrame;
import com.cindersocket.dfc.DfcMifareIdentity;
import com.cindersocket.dfc.DfcMifareOp;
import com.cindersocket.dfc.DfcMifareOperation;
import com.cindersocket.dfc.DfcMifareReader;
import com.cindersocket.dfc.DfcMifareType;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.EnumSet;

/** Each MIFARE reader of this library against its card: login, write, read and refusal. */
public final class DfcMifareTest {
  private static final byte[] CHALLENGE = {
      9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24};
  private static final byte[] BLOCK = filled(16, 0x3C);
  private static final byte[] UID = {4, 1, 2, 3, 4, 5, 6};

  private DfcMifareTest() {}

  public static void main(String[] args) throws Exception {
    if (DfcMifare.cardTypes().isEmpty()) {
      check(System.getenv("DFC_EXPECT_MIFARE") == null, "the library was built without MIFARE");
      System.out.println("Java MIFARE tests skipped: built without MIFARE");
      return;
    }
    check(DfcMifare.cardTypes().equals(EnumSet.allOf(DfcMifareType.class)), "card types");
    check(DfcMifare.readerTypes().equals(EnumSet.allOf(DfcMifareType.class)), "reader types");
    classic(DfcMifareType.MINI);
    classic(DfcMifareType.CLASSIC_1K);
    classic(DfcMifareType.CLASSIC_4K);
    classic(DfcMifareType.GEN4);
    ultralight(DfcMifareType.ULTRALIGHT, 0);
    ultralight(DfcMifareType.ULTRALIGHT_C, 8);
    ultralight(DfcMifareType.ULTRALIGHT_EV1, 0);
    ultralight(DfcMifareType.ULTRALIGHT_AES, 16);
    plus();
    magicSettings();
    manualSteps();
    credentialFiles();
    badInput();
    System.out.println("Java MIFARE reader and card tests passed");
  }

  private static void classic(DfcMifareType type) throws Exception {
    try (Bench bench = new Bench(type)) {
      check(bench.card.type() == type, "type");
      byte[] uid = bench.run(op(DfcMifareOp.SELECT));
      check(Arrays.equals(uid, bench.reader.identity().uid()), "UID");
      byte[] factory = filled(6, 0xFF);
      bench.run(op(DfcMifareOp.LOGIN).key(factory).random(Arrays.copyOf(CHALLENGE, 4)));
      bench.run(op(DfcMifareOp.WRITE).address(1).data(BLOCK));
      DfcMifareOperation read = op(DfcMifareOp.READ).address(1).count(1);
      same(bench.run(read), BLOCK, type + " read");
      same(Arrays.copyOfRange(bench.card.exportImage(), 16, 32), BLOCK, type + " image");
      // A wrong key is refused, and the card drops out until selected again.
      bench.selectAgain();
      bench.refused(op(DfcMifareOp.LOGIN).key(new byte[6]).random(Arrays.copyOf(CHALLENGE, 4)));
      bench.refused(read);
    }
  }

  private static void ultralight(DfcMifareType type, int challenge) throws Exception {
    try (Bench bench = new Bench(type)) {
      same(bench.run(op(DfcMifareOp.SELECT)), UID, type + " UID");
      DfcMifareOperation login =
          op(DfcMifareOp.LOGIN).key(new byte[16]).random(Arrays.copyOf(CHALLENGE, challenge));
      if (challenge != 0)
        bench.run(login);
      if (type == DfcMifareType.ULTRALIGHT_EV1)
        bench.run(op(DfcMifareOp.PASSWORD).key(new byte[4]));
      bench.run(op(DfcMifareOp.WRITE).address(5).data(Arrays.copyOf(BLOCK, 4)));
      byte[] expected = Arrays.copyOf(BLOCK, 16);
      System.arraycopy(image(type), 24, expected, 4, 12);
      same(bench.run(op(DfcMifareOp.READ).address(5).count(4)), expected, type + " read");
      bench.selectAgain();
      if (challenge != 0)
        bench.refused(login.key(filled(16, 7)));
      else if (type == DfcMifareType.ULTRALIGHT_EV1)
        check(
            bench.refused(op(DfcMifareOp.PASSWORD).key(new byte[] {1, 2, 3, 4})).cardStatus() >= 0,
            "password refusal");
      else
        bench.refused(op(DfcMifareOp.READ).address(0xC0).count(4));
    }
  }

  private static void plus() throws Exception {
    try (Bench bench = new Bench(DfcMifareType.PLUS)) {
      bench.run(op(DfcMifareOp.SELECT));
      check(bench.run(op(DfcMifareOp.ACTIVATE).option(8)).length > 0, "ATS");
      DfcMifareOperation login =
          op(DfcMifareOp.LOGIN).address(0x4000).option(1).key(filled(16, 0x22)).random(CHALLENGE);
      bench.run(login);
      bench.run(op(DfcMifareOp.WRITE).address(1).data(BLOCK));
      same(bench.run(op(DfcMifareOp.READ).address(1).count(1)), BLOCK, "Plus read");
      check(bench.refused(login.key(new byte[16])).cardStatus() != 0, "Plus refusal");
      bench.run(op(DfcMifareOp.DESELECT));
      same(Arrays.copyOf(bench.card.exportRecord(), 2), new byte[] {3, 0x1F}, "Plus record");
    }
  }

  private static void magicSettings() throws Exception {
    try (Bench bench = new Bench(DfcMifareType.GEN4)) {
      bench.run(op(DfcMifareOp.SELECT));
      DfcMifareOperation settings = op(DfcMifareOp.SETTINGS).address(0xC6).key(new byte[4]);
      byte[] found = bench.run(settings);
      // The card ends its settings with two octets of its own.
      check(found.length == 32, "settings length");
      same(Arrays.copyOf(found, 30), record(DfcMifareType.GEN4), "settings");
      bench.refused(settings.key(new byte[] {9, 9, 9, 9}));
    }
  }

  private static void manualSteps() throws Exception {
    Bench bench = new Bench(DfcMifareType.ULTRALIGHT);
    try (bench) {
      bench.reader.begin(op(DfcMifareOp.SELECT));
      DfcMifareFrame request = bench.reader.step(DfcMifareFrame.silence());
      while (request.bits() != 0) request = bench.reader.step(bench.card.exchange(request));
      DfcMifareIdentity identity = bench.reader.identity();
      same(identity.uid(), UID, "identity");
      check(bench.reader.extraTime() == 0, "extra time");
      try {
        bench.reader.run(
            frame -> { throw new IOException("radio"); }, op(DfcMifareOp.READ).address(4).count(4));
        throw new AssertionError("a failing radio was ignored");
      } catch (IOException expected) {
        check("radio".equals(expected.getMessage()), "transport failure");
      }
      bench.refused(op(DfcMifareOp.HALT));
      bench.reader.assumeSelected(identity);
      bench.refused(op(DfcMifareOp.RESTORE));
    }
    try {
      bench.card.exportImage();
      throw new AssertionError("a closed card answered");
    } catch (IllegalStateException expected) {
      // Closed.
    }
  }

  private static void credentialFiles() throws Exception {
    for (String name :
        new String[] {"mini", "classic-1k", "classic-1k-clone", "classic-4k-partial", "ultralight",
            "ultralight-c", "ultralight-ev1", "ultralight-aes", "plus", "ultimate-magic"}) {
      byte[] text = Files.readAllBytes(Path.of("examples/credentials/v8-" + name + ".dfc"));
      byte[] binary = Files.readAllBytes(Path.of("examples/credentials/v8-" + name + ".dfcb"));
      for (byte[] content : new byte[][] {text, binary}) {
        check(DfcMifare.probe(content).version() == 8, name + " version");
        check(DfcMifare.probe(content).text() == (content == text), name + " encoding");
        try (DfcMifareCard card = DfcMifareCard.load(content)) {
          same(card.encode(), binary, name + " binary");
          same(card.writeText().getBytes(StandardCharsets.UTF_8), text, name + " text");
        }
      }
      try {
        DfcMifareCard.load(Arrays.copyOf(text, 20)).close();
        throw new AssertionError(name + ": a truncated file loaded");
      } catch (DfcException expected) {
        // Malformed.
      }
    }
  }

  private static void badInput() throws Exception {
    DfcMifareType type = DfcMifareType.CLASSIC_1K;
    try {
      DfcMifareCard
          .create(new DfcMifareCardOptions(type, new byte[1023]).uid(Arrays.copyOf(UID, 4)))
          .close();
      throw new AssertionError("a short image was accepted");
    } catch (DfcException expected) {
      // Refused.
    }
    try {
      new DfcMifareFrame(new byte[0], null, 8);
      throw new AssertionError("a short frame was accepted");
    } catch (IllegalArgumentException expected) {
      // Refused.
    }
    // A script too short for the card's challenge.
    try (DfcMifareCard card = DfcMifareCard.create(options(type), new byte[1]);
        DfcMifareReader reader = DfcMifareReader.create(type)) {
      reader.run(card, op(DfcMifareOp.SELECT));
      reader.run(
          card, op(DfcMifareOp.LOGIN).key(filled(6, 0xFF)).random(Arrays.copyOf(CHALLENGE, 4)));
      throw new AssertionError("an exhausted random source was ignored");
    } catch (DfcException expected) {
      check(expected.status() == -5, "random status " + expected.status());
    }
  }

  private static DfcMifareOperation op(DfcMifareOp op) {
    return new DfcMifareOperation(op);
  }

  private static byte[] filled(int length, int value) {
    byte[] bytes = new byte[length];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  // A card with a sector or pages that factory keys and passwords open.
  private static byte[] image(DfcMifareType type) {
    int size = switch (type) {
      case MINI -> 320;
      case CLASSIC_1K -> 1024;
      case ULTRALIGHT -> 64;
      case ULTRALIGHT_C -> 192;
      case ULTRALIGHT_EV1 -> 80;
      case ULTRALIGHT_AES -> 240;
      case PLUS -> 2048;
      default -> 4096;
    };
    byte[] image = new byte[size];
    for (int i = 0; i < size; i++) image[i] = (byte) (i * 31 + i / 256);
    switch (type) {
      case ULTRALIGHT_C -> {
        Arrays.fill(image, (byte) 0);
        image[0x2A * 4] = 0x30;
      }
      case ULTRALIGHT_AES -> {
        Arrays.fill(image, (byte) 0);
        image[0x29 * 4 + 3] = 0x3C;
      }
      case ULTRALIGHT -> Arrays.fill(image, 8, 16, (byte) 0);
      case ULTRALIGHT_EV1 -> {
        Arrays.fill(image, (byte) 0);
        image[16 * 4 + 3] = (byte) 0xFF;
      }
      default -> {
        Arrays.fill(image, 48, 64, (byte) 0xFF);
        byte[] access = {(byte) 0xFF, 0x07, (byte) 0x80, 0x69};
        System.arraycopy(access, 0, image, 54, 4);
      }
    }
    if (type == DfcMifareType.PLUS)
      image[48 + 5] = 0x0F;
    if (type == DfcMifareType.GEN4) {
      image[0] = 4;
      image[4] = (byte) (image[0] ^ image[1] ^ image[2] ^ image[3]);
    }
    return image;
  }

  private static byte[] record(DfcMifareType type) {
    switch (type) {
      case ULTRALIGHT_EV1, ULTRALIGHT_AES -> {
        return new byte[73];
      }
      case PLUS -> {
        byte[] record = new byte[1426];
        record[0] = 3;
        record[1] = 0x1F;
        Arrays.fill(record, 82, 98, (byte) 0x22);
        return record;
      }
      case GEN4 -> {
        byte[] record = new byte[30];
        record[24] = 0x44;
        record[26] = 0x08;
        record[28] = (byte) 0xFF;
        return record;
      }
      default -> {
        return null;
      }
    }
  }

  private static DfcMifareCardOptions options(DfcMifareType type) {
    boolean single = type == DfcMifareType.MINI || type == DfcMifareType.CLASSIC_1K;
    return new DfcMifareCardOptions(type, image(type))
        .uid(Arrays.copyOf(UID, single ? 4 : 7))
        .atqa(new byte[] {0x44, 0})
        .record(record(type));
  }

  private static void check(boolean condition, String label) {
    if (!condition)
      throw new AssertionError(label);
  }

  private static void same(byte[] actual, byte[] expected, String label) {
    check(Arrays.equals(actual, expected), label);
  }

  private static final class Bench implements AutoCloseable {
    final DfcMifareCard card;
    final DfcMifareReader reader;

    Bench(DfcMifareType type) throws DfcException {
      card = DfcMifareCard.create(options(type));
      reader = DfcMifareReader.create(type);
    }

    byte[] run(DfcMifareOperation operation) throws Exception {
      return reader.run(card, operation);
    }

    DfcException refused(DfcMifareOperation operation) throws Exception {
      try {
        reader.run(card, operation);
      } catch (DfcException error) {
        return error;
      }
      throw new AssertionError("the card accepted what it should refuse");
    }

    void selectAgain() throws Exception {
      card.fieldOff();
      run(op(DfcMifareOp.SELECT));
    }

    @Override
    public void close() {
      card.close();
      reader.close();
    }
  }
}
