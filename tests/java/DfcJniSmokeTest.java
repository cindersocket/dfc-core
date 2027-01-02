import static com.cindersocket.dfc.DfcTestSupport.check;

import com.cindersocket.dfc.DfcCommand;
import com.cindersocket.dfc.DfcCapabilities;
import com.cindersocket.dfc.DfcCardRuntimePolicy;
import com.cindersocket.dfc.DfcCredential;
import com.cindersocket.dfc.DfcCredentialCodec;
import com.cindersocket.dfc.DfcLibrary;
import com.cindersocket.dfc.DfcPiccSnapshot;
import com.cindersocket.dfc.DfcReader;
import com.cindersocket.dfc.DfcReaderSession;
import com.cindersocket.dfc.DfcResponse;
import com.cindersocket.dfc.DfcVirtualPicc;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public final class DfcJniSmokeTest {
  private static final int OPTIONAL_FIELDS_ABI = 10;

  public static void main(String[] arguments) throws Exception {
    check(arguments.length == 2, "minimal and EV2 credential paths required");
    byte[] source = Files.readAllBytes(Path.of(arguments[0]));
    DfcCredential credential = DfcCredentialCodec.load(source);
    credential.validate();
    DfcCredential reparsed = DfcCredentialCodec.parse(credential.writeText());
    check(credential.equals(reparsed), "credential text round-trip");
    check(DfcLibrary.abiVersion() == DfcLibrary.requiredAbiVersion(), "ABI version");
    check(DfcLibrary.requiredAbiVersion() == OPTIONAL_FIELDS_ABI, "optional fields ABI version");
    check(DfcLibrary.capabilities() != 0, "capabilities");
    DfcCapabilities capabilities = DfcLibrary.capabilityReport();
    check(capabilities.buildRole() == DfcCapabilities.BuildRole.SIMULATOR, "typed build role");
    check(capabilities.buildProfile() == DfcCapabilities.BuildProfile.FULL_EV3,
        "typed build profile");
    check(capabilities.features().contains(DfcCapabilities.Feature.STORAGE_16K), "16K capability");
    check(capabilities.features().contains(DfcCapabilities.Feature.STORAGE_32K), "32K capability");
    check(Arrays.equals(DfcCommand.selectApplication(new byte[] {(byte) 0xd3, 0x49, 0x4f}).data(),
              new byte[] {0x4f, 0x49, (byte) 0xd3}),
        "SelectApplication converts model AID to wire order");

    try (DfcVirtualPicc picc = DfcVirtualPicc.createForReplay(credential, new byte[64]);
        DfcReader reader = new DfcReader(picc)) {
      check(picc.activate().uid().length > 0, "activation UID");
      check(
          picc.snapshot().selection() == DfcPiccSnapshot.Selection.PICC, "activated PICC snapshot");
      DfcResponse version = reader.exchange(
          DfcCommand.getVersion(), DfcReader.Framing.ISO_7816, DfcReader.Communication.PLAIN);
      check(version.successful(), "GetVersion status");
      check(version.data().length == 28, "GetVersion response length");

      byte[] key = new byte[16];
      byte[] randomA = new byte[8];
      Arrays.fill(randomA, (byte) 0x5a);
      reader.authenticateForReplay(
          DfcReader.Cipher.ISO, 0, key, DfcReader.Framing.ISO_7816, randomA);
      check(reader.session().authenticationMode() == DfcReaderSession.AuthenticationMode.ISO,
          "ISO reader session");
      check(DfcReader.Communication.ENCIPHERED.ordinal() == 2,
          "test must distinguish native values from enum ordinals");
      for (DfcReader.Communication communication : DfcReader.Communication.values()) {
        check(
            reader
                .exchange(DfcCommand.getApplicationIds(), DfcReader.Framing.ISO_7816, communication)
                .successful(),
            communication + " authenticated exchange");
      }
    }

    DfcCredential ev2Credential =
        DfcCredentialCodec.load(Files.readAllBytes(Path.of(arguments[1])));
    String delegatedFormatText =
        ev2Credential.writeText().replace("Application 00 Delegated Free Blocks: 40\n",
            "Application 00 Delegated Free Blocks: 40\n"
                + "Application 00 Delegated Format Disabled: 1\n");
    DfcCredential delegatedFormat = DfcCredentialCodec.parse(delegatedFormatText);
    check(delegatedFormat.writeText().contains("Application 00 Delegated Format Disabled: 1\n"),
        "delegated format setting text round-trip");
    check(DfcCredentialCodec.decode(delegatedFormat.encode()).equals(delegatedFormat),
        "delegated format setting binary round-trip");
    check(ev2Credential.deleteWithApplicationMaster(0), "Delete With AppMaster public model field");
    String additionalRightsText =
        ev2Credential.writeText()
            .replace("Application 00 File 00 Communication Settings: 03\n",
                "Application 00 File 00 Communication Settings: 83\n")
            .replace("Application 00 File 00 Access Rights: 00 00\n",
                "Application 00 File 00 Access Rights: 00 00\n"
                    + "Application 00 File 00 Additional Access Rights Count: 2\n"
                    + "Application 00 File 00 Additional Access Rights 00: EE EE\n"
                    + "Application 00 File 00 Additional Access Rights 01: 00 00\n");
    DfcCredential additionalRights = DfcCredentialCodec.parse(additionalRightsText);
    check(Arrays.equals(additionalRights.additionalAccessRights(0, 1), new int[] {0xeeee, 0x0000}),
        "additional access rights public model field");
    String cardRuntimePolicyText =
        ev2Credential.writeText().replace("Card Software Version: 04 01 01 03 00 1A 05\n",
            "Card Software Version: 04 01 01 03 00 1A 05\n"
                + "Card Nonvolatile Memory High Water: 1536\n"
                + "Card EV2 NonFirst Resets Command Counter: 1\n");
    DfcCredential cardRuntimePolicy = DfcCredentialCodec.parse(cardRuntimePolicyText);
    DfcCardRuntimePolicy policy = cardRuntimePolicy.cardRuntimePolicy();
    check(policy.nonvolatileMemoryHighWater() == 1536,
        "nonvolatile memory high-water public model field");
    check(policy.ev2NonFirstResetsCommandCounter(),
        "EV2 NonFirst command-counter policy public model field");
    DfcCredential decodedCardRuntimePolicy = DfcCredentialCodec.decode(cardRuntimePolicy.encode());
    check(decodedCardRuntimePolicy.cardRuntimePolicy().equals(policy),
        "card-runtime policy binary round-trip");
    String limitedCreditText =
        ev2Credential.writeText().replace("Application 00 File 02 Limited Credit: 01\n",
            "Application 00 File 02 Limited Credit: 01\n"
                + "Application 00 File 02 Limited Credit Value: 37\n");
    DfcCredential limitedCredit = DfcCredentialCodec.parse(limitedCreditText);
    check(limitedCredit.writeText().contains("Application 00 File 02 Limited Credit Value: 37\n"),
        "limited credit value text round-trip");
    check(DfcCredentialCodec.decode(limitedCredit.encode()).equals(limitedCredit),
        "limited credit value binary round-trip");
    String legacyRandomIdText = credential.writeText().replace("PICC Key 00 Version: 00\n",
        "PICC Key 00 Version: 00\n"
            + "PICC Random ID: 1\n"
            + "PICC Random ID Legacy Prefix: 1\n");
    DfcCredential legacyRandomId = DfcCredentialCodec.parse(legacyRandomIdText);
    check(legacyRandomId.writeText().contains("PICC Random ID Legacy Prefix: 1\n"),
        "legacy random ID prefix text round-trip");
    check(DfcCredentialCodec.decode(legacyRandomId.encode()).equals(legacyRandomId),
        "legacy random ID prefix binary round-trip");
    byte[] ev2Key = new byte[16];
    for (int index = 0; index < ev2Key.length; index++) ev2Key[index] = (byte) index;
    try (DfcVirtualPicc picc = DfcVirtualPicc.createForReplay(ev2Credential, new byte[64]);
        DfcReader reader = new DfcReader(picc)) {
      picc.activate();
      reader.authenticateEv2ForReplay(
          true, 0, ev2Key, new byte[0], DfcReader.Framing.ISO_7816, new byte[16]);
      check(reader.session().authenticationMode() == DfcReaderSession.AuthenticationMode.EV2,
          "EV2 reader session");
      check(picc.snapshot().ev2CommandCounter() != null, "EV2 PICC session");
    }

    DfcReader[] callbackReader = new DfcReader[1];
    try {
      callbackReader[0] = new DfcReader(command -> {
        callbackReader[0].close();
        return new byte[] {(byte) 0x91, (byte) 0xaf};
      });
      try {
        callbackReader[0].exchange(
            DfcCommand.getVersion(), DfcReader.Framing.ISO_7816, DfcReader.Communication.PLAIN);
        throw new AssertionError("reentrant close unexpectedly completed the exchange");
      } catch (IllegalStateException expected) {
        check(expected.getMessage().equals("reader is closed"),
            "reentrant close must report the closed reader");
      }
    } finally {
      if (callbackReader[0] != null)
        callbackReader[0].close();
    }

    int[] callbackCount = new int[1];
    try {
      callbackReader[0] = new DfcReader(command -> {
        if (++callbackCount[0] == 2)
          callbackReader[0].close();
        return callbackCount[0] == 1 ? new byte[] {(byte) 0x91, (byte) 0xaf}
                                     : new byte[] {(byte) 0x91, 0x00};
      });
      try {
        callbackReader[0].exchange(
            DfcCommand.getVersion(), DfcReader.Framing.ISO_7816, DfcReader.Communication.PLAIN);
        throw new AssertionError("chained reentrant close unexpectedly completed the exchange");
      } catch (IllegalStateException expected) {
        check(expected.getMessage().equals("reader is closed"),
            "chained reentrant close must report the closed reader");
      }
    } finally {
      if (callbackReader[0] != null)
        callbackReader[0].close();
    }

    try {
      callbackReader[0] = new DfcReader(command -> {
        callbackReader[0].close();
        throw new java.io.IOException("transport sentinel");
      });
      try {
        callbackReader[0].exchange(
            DfcCommand.getVersion(), DfcReader.Framing.ISO_7816, DfcReader.Communication.PLAIN);
        throw new AssertionError("throwing transport unexpectedly completed the exchange");
      } catch (java.io.IOException expected) {
        check(expected.getMessage().equals("transport sentinel"),
            "reentrant close must preserve the transport exception");
      }
    } finally {
      if (callbackReader[0] != null)
        callbackReader[0].close();
    }

    DfcReaderSessionCases.run(arguments[1]);
  }
}
