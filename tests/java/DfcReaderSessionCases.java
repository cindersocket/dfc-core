import static com.cindersocket.dfc.DfcTestSupport.check;

import com.cindersocket.dfc.DfcCommand;
import com.cindersocket.dfc.DfcCredential;
import com.cindersocket.dfc.DfcCredentialCodec;
import com.cindersocket.dfc.DfcException;
import com.cindersocket.dfc.DfcReader;
import com.cindersocket.dfc.DfcReaderCard;
import com.cindersocket.dfc.DfcReaderSession;
import com.cindersocket.dfc.DfcTransport;
import com.cindersocket.dfc.DfcVirtualPicc;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

/** End-to-end reader sessions against the emulated card. Run by {@link DfcJniSmokeTest}. */
final class DfcReaderSessionCases {
  private static final DfcReader.Framing ISO = DfcReader.Framing.ISO_7816;
  private static final DfcReader.Communication PLAIN = DfcReader.Communication.PLAIN;
  private static final DfcReader.Communication MAC = DfcReader.Communication.MAC;
  private static final byte[] APPLICATION = {1, 2, 3};
  private static final byte[] NO_KEY = new byte[0];
  private static final int LARGE = 400;
  private static final int RECORD = 300;
  private static final int READ_CHUNK = 40;
  private static final int CARD_AUTHENTICATION_ERROR = 0xae;

  private DfcReaderSessionCases() {}

  private interface ThrowingCall {
    void run() throws Exception;
  }

  static void run(String maximalPath) throws Exception {
    testLargeWrites();
    testChangeKey();
    testChangeKeyEv2();
    testNonFirstCounterSetting();
    testDeleteSessionSetting();
    testDelegatedApplication(maximalPath);
    testTransportReentry();
    testOptionalFieldsSurvive();
  }

  private static <T extends Throwable> T refused(Class<T> type, String label, ThrowingCall call) {
    try {
      call.run();
    } catch (Throwable error) {
      if (type.isInstance(error))
        return type.cast(error);
      throw new AssertionError(label + ": wrong exception " + error, error);
    }
    throw new AssertionError(label + ": accepted");
  }

  private static byte[] filled(int length, int seed) {
    byte[] bytes = new byte[length];
    for (int i = 0; i < length; i++) bytes[i] = (byte) (i ^ seed);
    return bytes;
  }

  private static String hex(byte[] bytes) {
    StringBuilder text = new StringBuilder();
    for (byte value : bytes) text.append(String.format(" %02X", value & 0xff));
    return text.toString().trim();
  }

  private static String file(int index, String type, int communication, String body) {
    String prefix = "Application 00 File 0" + index + " ";
    StringBuilder text = new StringBuilder();
    text.append(prefix).append("Number: 0").append(index).append('\n');
    text.append(prefix).append("Type: ").append(type).append('\n');
    text.append(prefix).append("Communication Settings: 0").append(communication).append('\n');
    text.append(prefix).append("Access Rights: 00 00\n");
    for (String line : body.split("\n")) text.append(prefix).append(line).append('\n');
    return text.toString();
  }

  private static String cardText(String generation, String authentication, String extra) {
    String data = "Size: " + LARGE + "\nData: " + hex(new byte[LARGE]) + "\nData Complete: 1";
    String zero = hex(new byte[16]);
    return "Filetype: DFC Credential\nVersion: 8\nCard Generation: " + generation
        + "\nCard Storage: 4096\nUID: 04 22 33 44 55 66 77\nUID Provenance: Random\n" + extra
        + "PICC Key Settings 1: 0F\nPICC Key Settings 2: 01\n"
        + "PICC Authentication Commands: ISO\nPICC Preferred Authentication Command: ISO\n"
        + "PICC Key Count: 1\nPICC Key 00: " + zero + "\nPICC Key 00 Version: 00\n"
        + "PICC File Count: 0\nApplication Count: 1\nApplication 00 AID: 01 02 03\n"
        + "Application 00 Key Settings 1: 0F\nApplication 00 Key Settings 2: 82\n"
        + "Application 00 Authentication Commands: " + authentication
        + "\nApplication 00 Preferred Authentication Command: AES\n"
        + "Application 00 Key Count: 2\nApplication 00 Key 00: " + zero
        + "\nApplication 00 Key 00 Version: 00\nApplication 00 Key 01: " + zero
        + "\nApplication 00 Key 01 Version: 00\nApplication 00 File Count: 3\n"
        + file(0, "Standard Data", 0, data) + file(1, "Standard Data", 1, data)
        + file(2, "Standard Data", 3, data);
  }

  private static DfcCredential ev3(String extra) throws DfcException {
    return DfcCredentialCodec.parse(cardText("EV3", "AES, EV2First, EV2NonFirst", extra));
  }

  private static DfcVirtualPicc activated(DfcCredential credential) throws DfcException {
    DfcVirtualPicc picc = DfcVirtualPicc.create(credential);
    picc.activate();
    return picc;
  }

  private static void select(DfcReader reader, byte[] aid) throws Exception {
    check(reader.exchange(DfcCommand.selectApplication(aid), ISO, PLAIN).successful(), "select");
  }

  private static void login(DfcReader reader, boolean ev2, int keyNumber, byte[] key)
      throws Exception {
    if (ev2)
      reader.authenticateEv2First(keyNumber, key, NO_KEY, ISO);
    else
      reader.authenticate(DfcReader.Cipher.AES, keyNumber, key, ISO);
  }

  private static DfcReaderSession.AuthenticationMode mode(DfcReader reader) throws DfcException {
    return reader.session().authenticationMode();
  }

  private static byte[] read(DfcReader reader, int file, int length,
      DfcReader.Communication communication) throws Exception {
    byte[] result = new byte[length];
    for (int offset = 0; offset < length; offset += READ_CHUNK) {
      int count = Math.min(READ_CHUNK, length - offset);
      byte[] part =
          reader.exchange(DfcCommand.readData(file, offset, count), ISO, communication).data();
      check(part.length == count, "read length " + part.length);
      System.arraycopy(part, 0, result, offset, count);
    }
    return result;
  }

  private static void testLargeWrites() throws Exception {
    DfcReader.Communication[] modes = DfcReader.Communication.values();
    for (boolean ev2 : new boolean[] {false, true}) {
      try (DfcVirtualPicc picc = activated(ev3("")); DfcReader reader = new DfcReader(picc)) {
        select(reader, APPLICATION);
        DfcCommand createRecordFile = new DfcCommand(
            0xc1, new byte[] {3, 3, 0, 0, (byte) RECORD, (byte) (RECORD >>> 8), 0, 2, 0, 0});
        check(reader.exchange(createRecordFile, ISO, PLAIN).successful(), "create record file");
        login(reader, ev2, 0, new byte[16]);
        for (int file = 0; file < modes.length; file++) {
          byte[] written = filled(LARGE, 0x30 + file);
          check(reader.writeData(file, 0, written, ISO, modes[file]).successful(), "write");
          check(Arrays.equals(read(reader, file, LARGE, modes[file]), written),
              "large write " + modes[file] + " ev2=" + ev2);
          check(Arrays.equals(written, filled(LARGE, 0x30 + file)), "caller data untouched");
        }
        byte[] record = filled(RECORD, 0x11);
        check(
            reader.writeRecord(3, 0, record, ISO, DfcReader.Communication.ENCIPHERED).successful(),
            "write record");
        reader.exchange(DfcCommand.commitTransaction(), ISO, PLAIN);
        DfcCommand readRecord = DfcCommand.readRecords(3, 0, 1);
        check(Arrays.equals(
                  reader.exchange(readRecord, ISO, DfcReader.Communication.ENCIPHERED).data(),
                  record),
            "record contents");
        byte[] updated = filled(RECORD, 0x77);
        check(reader.updateRecord(3, 0, 0, updated, ISO, DfcReader.Communication.ENCIPHERED)
                  .successful(),
            "update record");
        reader.exchange(DfcCommand.commitTransaction(), ISO, PLAIN);
        check(Arrays.equals(
                  reader.exchange(readRecord, ISO, DfcReader.Communication.ENCIPHERED).data(),
                  updated),
            "updated record contents");
        refused(DfcException.class, "negative offset",
            () -> reader.writeData(0, -1, new byte[1], ISO, PLAIN));
        refused(DfcException.class, "wide file number",
            () -> reader.writeData(256, 0, new byte[1], ISO, PLAIN));
        refused(DfcException.class, "negative record",
            () -> reader.updateRecord(3, -1, 0, new byte[1], ISO, PLAIN));
        check(reader.exchange(DfcCommand.getVersion(), ISO, PLAIN).successful(),
            "usable after refusals");
      }
    }
  }

  private static void testChangeKey() throws Exception {
    byte[] replacement = filled(16, 0x21);
    try (DfcVirtualPicc picc = activated(ev3("")); DfcReader reader = new DfcReader(picc)) {
      select(reader, APPLICATION);
      login(reader, false, 0, new byte[16]);
      reader.changeKey(1, replacement, new byte[16], true, 1, ISO);
      check(mode(reader) == DfcReaderSession.AuthenticationMode.AES,
          "changing another key keeps the session");
      reader.changeKey(0, replacement, NO_KEY, true, 1, ISO);
      check(mode(reader) == DfcReaderSession.AuthenticationMode.NONE,
          "changing the login key ends the session");
      check(Arrays.equals(replacement, filled(16, 0x21)), "caller key untouched");
      DfcException old =
          refused(DfcException.class, "old key", () -> login(reader, false, 0, new byte[16]));
      check(old.cardStatus() == CARD_AUTHENTICATION_ERROR, "old key status " + old.cardStatus());
      login(reader, false, 0, replacement);
      login(reader, false, 1, replacement);
      refused(IllegalArgumentException.class, "short key",
          () -> reader.changeKey(1, new byte[15], NO_KEY, false, 0, ISO));
      refused(IllegalArgumentException.class, "short AES key",
          () -> reader.changeKey(1, new byte[8], NO_KEY, true, 0, ISO));
      refused(IllegalArgumentException.class, "mismatched current key",
          () -> reader.changeKey(0, replacement, new byte[8], true, 0, ISO));
      refused(IllegalArgumentException.class, "wide version",
          () -> reader.changeKey(1, replacement, NO_KEY, true, 256, ISO));
      refused(DfcException.class, "other key without its current value",
          () -> reader.changeKey(0, replacement, NO_KEY, true, 0, ISO));
    }
  }

  private static void testChangeKeyEv2() throws Exception {
    byte[] replacement = filled(16, 0x42);
    try (DfcVirtualPicc picc = activated(ev3("")); DfcReader reader = new DfcReader(picc)) {
      select(reader, APPLICATION);
      login(reader, true, 0, new byte[16]);
      reader.changeKeyEv2(0, 1, replacement, new byte[16], 1, ISO);
      check(mode(reader) == DfcReaderSession.AuthenticationMode.EV2,
          "changing another key keeps the EV2 session");
      reader.changeKeyEv2(0, 0, replacement, NO_KEY, 1, ISO);
      check(mode(reader) == DfcReaderSession.AuthenticationMode.NONE,
          "changing the login key ends the EV2 session");
      refused(DfcException.class, "old EV2 key", () -> login(reader, true, 0, new byte[16]));
      login(reader, true, 0, replacement);
      login(reader, true, 1, replacement);
      refused(IllegalArgumentException.class, "short EV2 key",
          () -> reader.changeKeyEv2(0, 1, new byte[8], NO_KEY, 0, ISO));
      refused(IllegalArgumentException.class, "short current EV2 key",
          () -> reader.changeKeyEv2(0, 1, replacement, new byte[8], 0, ISO));
      refused(IllegalArgumentException.class, "wide key set",
          () -> reader.changeKeyEv2(256, 1, replacement, replacement, 0, ISO));
    }
  }

  private static void testNonFirstCounterSetting() throws Exception {
    for (boolean configured : new boolean[] {false, true}) {
      try (DfcCredential credential = ev3("Card EV2 NonFirst Resets Command Counter: 1\n")) {
        DfcReaderCard card = new DfcReaderCard(
            false, credential.cardRuntimePolicy().ev2NonFirstResetsCommandCounter() && configured);
        try (DfcVirtualPicc picc = activated(credential); DfcReader reader = new DfcReader(picc)) {
          reader.setCard(card);
          reader.clearSession();
          select(reader, APPLICATION);
          login(reader, true, 0, new byte[16]);
          read(reader, 1, 8, MAC);
          reader.authenticateEv2NonFirst(0, new byte[16], ISO);
          if (configured) {
            check(reader.session().ev2CommandCounter() == 0, "counter reset");
            read(reader, 1, 8, MAC);
          } else {
            refused(DfcException.class, "counter out of step", () -> read(reader, 1, 8, MAC));
          }
        }
      }
    }
  }

  private static void testDeleteSessionSetting() throws Exception {
    for (boolean keeps : new boolean[] {false, true}) {
      DfcCredential credential = DfcCredentialCodec.parse(cardText("EV1", "AES", ""));
      try (DfcVirtualPicc picc = activated(credential); DfcReader reader = new DfcReader(picc)) {
        reader.setCard(new DfcReaderCard(keeps, false));
        select(reader, new byte[3]);
        reader.authenticate(DfcReader.Cipher.ISO, 0, new byte[16], ISO);
        DfcCommand delete = new DfcCommand(0xda, new byte[] {3, 2, 1});
        check(reader.exchange(delete, ISO, PLAIN).successful(), "delete application");
        check((mode(reader) == DfcReaderSession.AuthenticationMode.ISO) == keeps,
            "session after delete, keeps=" + keeps);
        if (keeps)
          check(reader.exchange(DfcCommand.getApplicationIds(), ISO, PLAIN).successful(),
              "kept session in step");
      }
    }
  }

  private static void testDelegatedApplication(String maximalPath) throws Exception {
    DfcCredential credential = DfcCredentialCodec.load(Files.readAllBytes(Path.of(maximalPath)));
    byte[] authenticationKey = filled(16, 0);
    byte[] macKey = filled(16, 0);
    byte[] encryptionKey = filled(16, 0);
    for (int i = 0; i < 16; i++) {
      authenticationKey[i] = (byte) (0x40 + i);
      macKey[i] = (byte) (0x50 + i);
      encryptionKey[i] = (byte) (0x60 + i);
    }
    byte[] header = {0x0a, 0x0b, 0x0c, 0x01, 0x00, 0x00, 0x40, 0x00, 0x0f, (byte) 0x81};
    byte[] initial = filled(16, 0xab);
    try (DfcVirtualPicc picc = activated(credential); DfcReader reader = new DfcReader(picc)) {
      select(reader, new byte[3]);
      login(reader, true, 0x10, authenticationKey);
      refused(IllegalArgumentException.class, "short header",
          ()
              -> reader.createDelegatedApplication(
                  new byte[9], encryptionKey, macKey, initial, 3, ISO));
      refused(IllegalArgumentException.class, "short DAM key",
          () -> reader.createDelegatedApplication(header, new byte[15], macKey, initial, 3, ISO));
      reader.createDelegatedApplication(header, encryptionKey, macKey, initial, 3, ISO);
      check(mode(reader) == DfcReaderSession.AuthenticationMode.EV2, "delegated keeps session");
      select(reader, new byte[] {0x0c, 0x0b, 0x0a});
      login(reader, false, 0, initial);
    }
  }

  private static void testTransportReentry() throws Exception {
    try (DfcVirtualPicc picc = activated(ev3(""))) {
      DfcReader[] holder = new DfcReader[1];
      AtomicInteger attempts = new AtomicInteger();
      DfcTransport transport = frame -> {
        DfcReader inner = holder[0];
        for (ThrowingCall call : new ThrowingCall[] {
                 ()
                     -> inner.exchange(DfcCommand.getVersion(), ISO, PLAIN),
                 ()
                     -> inner.writeData(0, 0, new byte[1], ISO, PLAIN),
                 ()
                     -> inner.authenticate(DfcReader.Cipher.AES, 0, new byte[16], ISO),
                 ()
                     -> inner.authenticateEv2First(0, new byte[16], NO_KEY, ISO),
                 ()
                     -> inner.changeKey(0, new byte[16], NO_KEY, true, 0, ISO),
                 ()
                     -> inner.changeKeyEv2(0, 0, new byte[16], NO_KEY, 0, ISO),
                 ()
                     -> inner.setCard(new DfcReaderCard(false, false)),
                 inner::session,
                 inner::clearSession,
             }) {
          IllegalStateException error =
              refused(IllegalStateException.class, "reentrant call", call);
          check(error.getMessage().contains("transport callback"), error.getMessage());
          attempts.incrementAndGet();
        }
        return picc.transceive(frame);
      };
      try (DfcReader reader = new DfcReader(transport)) {
        holder[0] = reader;
        select(reader, APPLICATION);
        login(reader, true, 0, new byte[16]);
        byte[] written = filled(LARGE, 3);
        check(reader.writeData(2, 0, written, ISO, DfcReader.Communication.ENCIPHERED).successful(),
            "write despite reentry");
        check(Arrays.equals(read(reader, 2, LARGE, DfcReader.Communication.ENCIPHERED), written),
            "contents despite reentry");
        check(attempts.get() > 0, "transport was not reentered");
      }
      DfcTransport failing = frame -> {
        throw new IOException("removed");
      };
      try (DfcReader reader = new DfcReader(failing)) {
        refused(IOException.class, "failing write",
            () -> reader.writeData(0, 0, new byte[LARGE], ISO, PLAIN));
        check(mode(reader) == DfcReaderSession.AuthenticationMode.NONE, "usable after failure");
      }
    }
  }

  private static void testOptionalFieldsSurvive() throws Exception {
    String line = "PICC Default Key: " + hex(filled(25, 0x30)) + "\n";
    String after = "PICC Key 00 Version: 00\n";
    try (DfcCredential credential =
             DfcCredentialCodec.parse(cardText("EV3", "AES", "").replace(after, after + line));
        DfcCredential decoded = DfcCredentialCodec.decode(credential.encode());
        DfcCredential reparsed = DfcCredentialCodec.parse(decoded.writeText());
        DfcVirtualPicc picc = activated(reparsed);
        DfcCredential exported = picc.exportCredential()) {
      check(exported.writeText().contains(line), "default key lost");
    }
  }
}
