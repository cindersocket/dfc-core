// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
import com.cindersocket.dfc.DfcCredential;
import com.cindersocket.dfc.DfcCredentialCodec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/** The card's production data survives both encodings. */
public final class DfcProductionDataTest {
  private DfcProductionDataTest() {}

  public static void main(String[] args) throws Exception {
    String plain = Files.readString(Path.of("examples/credentials/v8-minimal.dfc"));
    try (DfcCredential without = DfcCredentialCodec.parse(plain)) {
      check(without.productionData().length == 0, "absent production data");
    }
    String line = "Card Production Data: A1 B2 C3 D4 E5 32 26\n";
    int at = plain.indexOf("\nPICC ") + 1;
    byte[] expected = {(byte) 0xA1, (byte) 0xB2, (byte) 0xC3, (byte) 0xD4, (byte) 0xE5, 0x32, 0x26};
    try (DfcCredential credential =
             DfcCredentialCodec.parse(plain.substring(0, at) + line + plain.substring(at));
        DfcCredential decoded = DfcCredentialCodec.decode(credential.encode())) {
      check(Arrays.equals(credential.productionData(), expected), "parsed production data");
      check(Arrays.equals(decoded.productionData(), expected), "decoded production data");
      check(decoded.writeText().contains(line), "written production data");
    }
    System.out.println("Java production data test passed");
  }

  private static void check(boolean condition, String label) {
    if (!condition)
      throw new AssertionError(label);
  }
}
