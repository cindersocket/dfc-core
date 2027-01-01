// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
import static com.cindersocket.dfc.DfcTestSupport.check;

import com.cindersocket.dfc.DfcActivation;
import com.cindersocket.dfc.DfcApplication;
import com.cindersocket.dfc.DfcAuthenticationPolicy;
import com.cindersocket.dfc.DfcCard;
import com.cindersocket.dfc.DfcCommand;
import com.cindersocket.dfc.DfcCredential;
import com.cindersocket.dfc.DfcCredentialCodec;
import com.cindersocket.dfc.DfcCredentialModel;
import com.cindersocket.dfc.DfcDamKeys;
import com.cindersocket.dfc.DfcDelegation;
import com.cindersocket.dfc.DfcException;
import com.cindersocket.dfc.DfcFile;
import com.cindersocket.dfc.DfcFileContents;
import com.cindersocket.dfc.DfcKey;
import com.cindersocket.dfc.DfcKeySets;
import com.cindersocket.dfc.DfcPiccSettings;
import com.cindersocket.dfc.DfcPiccSnapshot;
import com.cindersocket.dfc.DfcProximityConfiguration;
import com.cindersocket.dfc.DfcReader;
import com.cindersocket.dfc.DfcSdmConfiguration;
import com.cindersocket.dfc.DfcVirtualCardConfiguration;
import com.cindersocket.dfc.DfcVirtualPicc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

/** The credential model: what it reads, that a rebuild loses nothing, and what it refuses. */
public final class DfcCredentialModelTest {
  private static final byte[] KEY = HexFormat.of().parseHex("00112233445566778899AABBCCDDEEFF");
  private static final byte[] AID = {0x11, 0x22, 0x33};
  private static final byte[] DATA = {1, 2, 3, 4, 5, 6, 7, 8};
  private static final DfcAuthenticationPolicy AES = new DfcAuthenticationPolicy(null, null);

  private DfcCredentialModelTest() {}

  private interface Call {
    Object run() throws Exception;
  }

  public static void main(String[] arguments) throws Exception {
    examplesAndFixtures(Path.of(arguments[0]), Path.of(arguments[1]));
    readValues();
    eachFieldAlone();
    optionalFields();
    refusals();
    ownership();
    fromNothing();
    System.out.println("Java credential model test passed");
  }

  // -------------------------------------------------------------- lossless ---

  private static DfcCredentialModel rebuilt(DfcCredentialModel model) throws DfcException {
    try (DfcCredential credential = DfcCredential.fromModel(model)) {
      return credential.model();
    }
  }

  private static void sameOctets(byte[] content, String name) throws DfcException {
    try (DfcCredential credential = DfcCredentialCodec.load(content);
        DfcCredential again = DfcCredential.fromModel(credential.model())) {
      check(Arrays.equals(credential.encode(), again.encode()), name + " after a rebuild");
      check(credential.model().equals(again.model()), name + " as a model");
      check(credential.model().hashCode() == again.model().hashCode(), name + " hash");
    }
  }

  private static void examplesAndFixtures(Path examples, Path plans) throws Exception {
    int loaded = 0;
    for (Path path : listing(examples, ".dfc", ".dfcb")) {
      String name = path.getFileName().toString();
      if (!name.matches("v\\d-(minimal|maximal|auth-commands)\\..*"))
        continue;
      sameOctets(Files.readAllBytes(path), name);
      loaded++;
    }
    check(loaded == 18, "every DESFire example is read, not " + loaded);
    int fixtures = 0;
    for (Path path : listing(plans, ".plan")) {
      List<String> lines = Files.readAllLines(path);
      if (lines.stream().anyMatch(line -> line.startsWith("skip ")))
        continue;
      for (String line : lines)
        if (line.startsWith("credential ") || line.startsWith("final ")) {
          byte[] content = HexFormat.of().parseHex(line.substring(line.indexOf(' ') + 1));
          sameOctets(content, path.getFileName() + " " + line.substring(0, 5));
          fixtures++;
        }
    }
    check(fixtures > 2000, "every plan's credentials are read, not " + fixtures);
    System.out.println("java model: " + loaded + " examples and " + fixtures + " fixtures rebuilt");
  }

  private static List<Path> listing(Path directory, String... suffixes) throws Exception {
    try (Stream<Path> paths = Files.list(directory)) {
      return paths.filter(path -> Stream.of(suffixes).anyMatch(path.toString()::endsWith))
          .sorted()
          .toList();
    }
  }

  private static DfcCredentialModel example(String name) throws Exception {
    try (DfcCredential credential =
             DfcCredentialCodec.load(Files.readAllBytes(Path.of("examples/credentials/" + name)))) {
      return credential.model();
    }
  }

  private static byte[] run(int first, int length) {
    byte[] octets = new byte[length];
    for (int i = 0; i < length; i++) octets[i] = (byte) (first + i);
    return octets;
  }

  /** The values that the text of the largest example gives, each where the model names it. */
  private static void readValues() throws Exception {
    DfcCredentialModel model = example("v8-maximal.dfc");
    DfcCard card = model.card();
    byte[] uid = HexFormat.of().parseHex("04826A32911080");
    DfcCard expectedCard = DfcCard.builder(DfcCard.Generation.EV3, 8192, uid)
                               .uidProvenance(DfcCard.UidProvenance.RANDOM)
                               .staticSignature(run(0x10, 56))
                               .hardwareVersion(HexFormat.of().parseHex("04010133001A05"))
                               .softwareVersion(HexFormat.of().parseHex("04010103001A05"))
                               .build();
    check(card.equals(expectedCard), "card values");
    int commands = DfcAuthenticationPolicy.AES | DfcAuthenticationPolicy.EV2_FIRST
        | DfcAuthenticationPolicy.EV2_NON_FIRST | DfcAuthenticationPolicy.ISO_7816;
    DfcPiccSettings expectedPicc =
        DfcPiccSettings
            .builder(0x0f, 0x82,
                new DfcAuthenticationPolicy(commands, DfcAuthenticationPolicy.ISO_7816),
                List.of(new DfcKey(run(0, 16), 1)))
            .files(List.of(DfcFile
                    .builder(0, DfcFile.Type.STANDARD_DATA, 0x80, 0xeeee,
                        new DfcFileContents.Data(4, new byte[] {0x11, 0x22, 0x33, 0x44}, true))
                    .additionalAccessRights(List.of(0x0fff, 0xf0ff))
                    .build()))
            .randomId(true)
            .formatDisabled(true)
            .ats(HexFormat.of().parseHex("067577810280"))
            .sak(0x20)
            .atqa(new byte[] {0x44, 3})
            .smDisable(0)
            .ev2Capabilities(run(1, 6))
            .proximity(new DfcProximityConfiguration(run(0x10, 16), 1, 2, 320))
            .virtualCard(new DfcVirtualCardConfiguration(new byte[] {0x11, 0x22, 0x33, 0x44}, 1,
                new byte[] {0, 3}, uid, run(0x20, 16), run(0x30, 16), false))
            .damKeys(new DfcDamKeys(run(0x40, 16), run(0x50, 16), run(0x60, 16)))
            .build();
    check(model.picc().equals(expectedPicc), "PICC values");
    DfcApplication application = model.applications().get(0);
    check(model.applications().size() == 4 && application.files().size() == 6, "counts");
    DfcSdmConfiguration expectedSdm = DfcSdmConfiguration.builder(0xc1, 0xe0fe)
                                          .uidOffset(8L)
                                          .counterOffset(22L)
                                          .piccDataOffset(36L)
                                          .macInputOffset(8L)
                                          .macOffset(54L)
                                          .encryptedFileOffset(36L)
                                          .encryptedFileLength(16)
                                          .counterLimit(1000L)
                                          .readCounter(7)
                                          .build();
    DfcKeySets expectedSets = new DfcKeySets(16, 1,
        List.of(new DfcKeySets.KeySet(1, application.keySets().sets().get(0).type(), true,
                    List.of(new DfcKey(run(0x70, 16), 1), new DfcKey(run(0x80, 16), 1))),
            new DfcKeySets.KeySet(2, application.keySets().sets().get(1).type(), true,
                List.of(new DfcKey(run(0x90, 16), 2), new DfcKey(run(0xa0, 16), 2)))));
    DfcApplication expected =
        DfcApplication
            .builder(new byte[] {1, 2, 3}, 0x0f, 0x82,
                new DfcAuthenticationPolicy(commands, DfcAuthenticationPolicy.EV2_FIRST), List.of())
            .keySets(expectedSets)
            .isoFileId(0xa1a2)
            .dfName("MAXIMAL".getBytes(java.nio.charset.StandardCharsets.US_ASCII))
            .smDisable(2)
            .deleteWithApplicationMaster(true)
            .capabilityData(run(1, 10))
            .delegation(new DfcDelegation(4, 1, 64, 40, false))
            .files(List.of(
                DfcFile
                    .builder(1, DfcFile.Type.STANDARD_DATA, 3, 0,
                        new DfcFileContents.Data(64, new byte[] {0x11, 0x22, 0x33, 0x44}, false))
                    .sdm(expectedSdm)
                    .build(),
                DfcFile
                    .builder(2, DfcFile.Type.BACKUP_DATA, 1, 0xeeee,
                        new DfcFileContents.Data(4, HexFormat.of().parseHex("DEADBEEF"), true))
                    .isoFileId(0x1234)
                    .build(),
                DfcFile
                    .builder(3, DfcFile.Type.VALUE, 3, 0xeeee,
                        new DfcFileContents.Value(-100, 1000, 42, 1, 0))
                    .build(),
                DfcFile
                    .builder(4, DfcFile.Type.LINEAR_RECORD, 0, 0xeeee,
                        new DfcFileContents.Records(4, 4, 2, run(1, 8), true))
                    .build(),
                DfcFile
                    .builder(5, DfcFile.Type.CYCLIC_RECORD, 1, 0xeeee,
                        new DfcFileContents.Records(
                            2, 3, 2, HexFormat.of().parseHex("AABBCCDD"), true))
                    .build(),
                DfcFile
                    .builder(0x1f, DfcFile.Type.TRANSACTION_MAC, 3, 0x1f00,
                        new DfcFileContents.TransactionMac(2, run(0xb0, 16), 3, 9,
                            HexFormat.of().parseHex("0123456789ABCDEF"), run(0xc0, 16)))
                    .build()))
            .build();
    check(application.equals(expected), "application values");
  }

  private static DfcCredentialModel card(
      DfcCredentialModel model, UnaryOperator<DfcCard.Builder> change) {
    return model.withCard(change.apply(model.card().toBuilder()).build());
  }
  private static DfcCredentialModel picc(
      DfcCredentialModel model, UnaryOperator<DfcPiccSettings.Builder> change) {
    return model.withPicc(change.apply(model.picc().toBuilder()).build());
  }
  private static DfcCredentialModel application(
      DfcCredentialModel model, int index, UnaryOperator<DfcApplication.Builder> change) {
    List<DfcApplication> applications = new ArrayList<>(model.applications());
    applications.set(index, change.apply(applications.get(index).toBuilder()).build());
    return model.withApplications(applications);
  }
  private static DfcCredentialModel file(
      DfcCredentialModel model, int index, UnaryOperator<DfcFile.Builder> change) {
    return application(model, 0, builder -> {
      List<DfcFile> files = new ArrayList<>(model.applications().get(0).files());
      files.set(index, change.apply(files.get(index).toBuilder()).build());
      return builder.files(files);
    });
  }
  private static DfcCredentialModel sdm(
      DfcCredentialModel model, UnaryOperator<DfcSdmConfiguration.Builder> change) {
    DfcSdmConfiguration sdm = model.applications().get(0).files().get(0).sdm();
    return file(model, 0, builder -> builder.sdm(change.apply(sdm.toBuilder()).build()));
  }
  private static byte[] filled(int length, int value) {
    byte[] octets = new byte[length];
    Arrays.fill(octets, (byte) value);
    return octets;
  }

  /** Every field changed on its own is still changed after a rebuild, and nothing else is. */
  private static void eachFieldAlone() throws Exception {
    DfcCredentialModel full = example("v8-maximal.dfc");
    Map<String, Function<DfcCredentialModel, DfcCredentialModel>> changes = new LinkedHashMap<>();
    changes.put("storage", m -> card(m, b -> b.storage(m.card().storage() * 2)));
    changes.put("uid", m -> card(m, b -> b.uid(filled(4, 0x3c))));
    changes.put("uidProvenance", m -> card(m, b -> b.uidProvenance(DfcCard.UidProvenance.UNKNOWN)));
    changes.put("hardwareVersion", m -> card(m, b -> b.hardwareVersion(filled(7, 0x11))));
    changes.put("no hardwareVersion", m -> card(m, b -> b.hardwareVersion(null)));
    changes.put("softwareVersion", m -> card(m, b -> b.softwareVersion(filled(7, 0x12))));
    changes.put("staticSignature", m -> card(m, b -> b.staticSignature(filled(56, 0x13))));
    changes.put("no staticSignature", m -> card(m, b -> b.staticSignature(null)));
    changes.put("highWater", m -> card(m, b -> b.nonvolatileMemoryHighWater(4096)));
    changes.put("nonFirst",
        m
        -> card(m,
            b -> b.ev2NonFirstResetsCommandCounter(!m.card().ev2NonFirstResetsCommandCounter())));
    changes.put("productionData", m -> card(m, b -> b.productionData(filled(7, 0x14))));

    changes.put(
        "picc keySettings1", m -> picc(m, b -> b.keySettings1(m.picc().keySettings1() ^ 0x04)));
    changes.put("picc acceptedCommands",
        m
        -> picc(m,
            b
            -> b.authentication(new DfcAuthenticationPolicy(
                DfcAuthenticationPolicy.AES | DfcAuthenticationPolicy.EV2_FIRST,
                DfcAuthenticationPolicy.AES))));
    changes.put("picc key", m -> picc(m, b -> {
      List<DfcKey> keys = new ArrayList<>(m.picc().keys());
      keys.set(0, new DfcKey(filled(keys.get(0).value().length, 0x15), keys.get(0).version()));
      return b.keys(keys);
    }));
    changes.put("picc key version", m -> picc(m, b -> {
      List<DfcKey> keys = new ArrayList<>(m.picc().keys());
      keys.set(0, new DfcKey(keys.get(0).value(), 0x77));
      return b.keys(keys);
    }));
    changes.put("picc files", m -> picc(m, b -> b.files(List.of())));
    changes.put(
        "randomId", m -> picc(m, b -> b.randomId(!m.picc().randomId()).randomIdLegacy(false)));
    changes.put("randomIdLegacy", m -> picc(m, b -> b.randomId(true).randomIdLegacy(true)));
    changes.put("formatDisabled", m -> picc(m, b -> b.formatDisabled(!m.picc().formatDisabled())));
    changes.put("ats", m -> picc(m, b -> b.ats(HexFormat.of().parseHex("067777710280"))));
    changes.put("sak", m -> picc(m, b -> b.sak(0x24)));
    changes.put("no sak", m -> picc(m, b -> b.sak(null)));
    changes.put("atqa", m -> picc(m, b -> b.atqa(new byte[] {0x04, 0x03})));
    changes.put("smDisable", m -> picc(m, b -> b.smDisable(0x04)));
    changes.put("ev2Capabilities", m -> picc(m, b -> b.ev2Capabilities(filled(6, 0x16))));
    DfcProximityConfiguration proximity = full.picc().proximity();
    changes.put("proximity key",
        m
        -> picc(m,
            b
            -> b.proximity(new DfcProximityConfiguration(filled(16, 0x17), proximity.option(),
                proximity.bitrate(), proximity.publishedResponseTime()))));
    changes.put("proximity option",
        m
        -> picc(m,
            b
            -> b.proximity(new DfcProximityConfiguration(proximity.key(), proximity.option() ^ 1,
                proximity.bitrate(), proximity.publishedResponseTime()))));
    changes.put("proximity time",
        m
        -> picc(m,
            b
            -> b.proximity(new DfcProximityConfiguration(
                proximity.key(), proximity.option(), proximity.bitrate(), 0x1234))));
    changes.put("proximity bitrate",
        m
        -> picc(m,
            b
            -> b.proximity(new DfcProximityConfiguration(
                proximity.key(), 1, 0x55, proximity.publishedResponseTime()))));
    DfcVirtualCardConfiguration vc = full.picc().virtualCard();
    changes.put("virtual card",
        m
        -> picc(m,
            b
            -> b.virtualCard(new DfcVirtualCardConfiguration(filled(16, 0x18), vc.information() ^ 1,
                filled(2, 0x19), filled(7, 0x1a), filled(16, 0x1b), filled(16, 0x1c),
                !vc.authenticationMandatory()))));
    changes.put("proximityMandatory",
        m -> picc(m, b -> b.proximityMandatory(!m.picc().proximityMandatory())));
    changes.put("damKeys",
        m
        -> picc(m,
            b -> b.damKeys(new DfcDamKeys(filled(16, 0x1d), filled(16, 0x1e), filled(16, 0x1f)))));

    changes.put("aid", m -> application(m, 0, b -> b.aid(filled(3, 0x20))));
    changes.put("keySettings1", m -> application(m, 0, b -> b.keySettings1(0x0b)));
    changes.put("isoFileId", m -> application(m, 0, b -> b.isoFileId(0xbeef)));
    changes.put("dfName", m -> application(m, 0, b -> b.dfName(filled(16, 0x41))));
    changes.put("no dfName", m -> application(m, 0, b -> b.dfName(new byte[0])));
    changes.put("app smDisable", m -> application(m, 0, b -> b.smDisable(0x04)));
    changes.put("app preferred",
        m
        -> application(m, 0,
            b
            -> b.authentication(new DfcAuthenticationPolicy(
                DfcAuthenticationPolicy.AES, DfcAuthenticationPolicy.AES))));
    changes.put("deleteWithApplicationMaster",
        m -> application(m, 0, b -> b.deleteWithApplicationMaster(false)));
    changes.put("capabilityData", m -> application(m, 0, b -> b.capabilityData(filled(10, 0x21))));
    changes.put("delegation",
        m -> application(m, 0, b -> b.delegation(new DfcDelegation(5, 2, 80, 41, true))));
    DfcKeySets sets = full.applications().get(0).keySets();
    changes.put("keySets", m -> application(m, 0, b -> {
      List<DfcKeySets.KeySet> changed = new ArrayList<>(sets.sets());
      changed.add(new DfcKeySets.KeySet(9, sets.sets().get(0).type(), false,
          List.of(new DfcKey(filled(16, 1), 3), new DfcKey(filled(16, 2), 3))));
      return b.keySets(new DfcKeySets(sets.maximumKeySize(), 0, changed));
    }));

    changes.put("file number", m -> file(m, 0, b -> b.number(0x0a)));
    changes.put("file settings", m -> file(m, 1, b -> b.communicationSettings(0x03)));
    changes.put("file rights", m -> file(m, 1, b -> b.accessRights(0x1010)));
    changes.put("file isoFileId", m -> file(m, 1, b -> b.isoFileId(0x4321)));
    changes.put("no file isoFileId", m -> file(m, 1, b -> b.isoFileId(null)));
    changes.put("additional rights",
        m
        -> file(m, 1,
            b
            -> b.communicationSettings(0x81).additionalAccessRights(
                List.of(0xeeee, 0x0101, 0x1010, 0xeeee, 0x0000, 0x1111, 0x0e0e))));
    changes.put("backup data",
        m -> file(m, 1, b -> b.contents(new DfcFileContents.Data(9, filled(5, 0x22), false))));
    changes.put("value",
        m
        -> file(m, 2,
            b -> b.contents(new DfcFileContents.Value(-2000000000, 2000000000, -7, 3, 1234))));
    changes.put("records",
        m
        -> file(
            m, 3, b -> b.contents(new DfcFileContents.Records(3, 5, 2, filled(6, 0x23), true))));
    changes.put("cyclic records",
        m
        -> file(
            m, 4, b -> b.contents(new DfcFileContents.Records(3, 5, 4, filled(6, 0x23), false))));
    changes.put("transaction MAC",
        m
        -> file(m, 5,
            b
            -> b.contents(new DfcFileContents.TransactionMac(
                2, filled(16, 0x24), 0x25, 0x01020304, filled(8, 0x26), filled(16, 0x27)))));
    changes.put("no sdm", m -> file(m, 0, b -> b.sdm(null)));
    changes.put("sdm options", m -> sdm(m, b -> b.options(0xd1)));
    changes.put("sdm rights", m -> sdm(m, b -> b.accessRights(0xe0f1)));
    changes.put("sdm uidOffset", m -> sdm(m, b -> b.uidOffset(9L)));
    changes.put("sdm counterOffset", m -> sdm(m, b -> b.counterOffset(23L)));
    changes.put("sdm piccDataOffset", m -> sdm(m, b -> b.piccDataOffset(35L)));
    changes.put("sdm macInputOffset", m -> sdm(m, b -> b.macInputOffset(7L)));
    changes.put("sdm macOffset", m -> sdm(m, b -> b.macOffset(55L)));
    changes.put("sdm encryptedFileOffset", m -> sdm(m, b -> b.encryptedFileOffset(33L)));
    changes.put("sdm encryptedFileLength", m -> sdm(m, b -> b.encryptedFileLength(17)));
    changes.put("sdm counterLimit", m -> sdm(m, b -> b.counterLimit(999L)));
    changes.put("sdm readCounter", m -> sdm(m, b -> b.readCounter(8)));

    List<String> failures = new ArrayList<>();
    for (var change : changes.entrySet()) {
      DfcCredentialModel changed = change.getValue().apply(full);
      if (changed.equals(full))
        failures.add(change.getKey() + " changes nothing");
      try {
        if (!rebuilt(changed).equals(changed))
          failures.add(change.getKey() + " is lost in a rebuild");
      } catch (DfcException error) {
        failures.add(change.getKey() + " is refused: " + error.getMessage());
      }
    }
    DfcCredentialModel minimal = example("v8-minimal.dfc");
    for (DfcCard.Generation generation : DfcCard.Generation.values()) {
      DfcCredentialModel changed = picc(card(minimal, b -> b.generation(generation)),
          b -> b.authentication(new DfcAuthenticationPolicy(DfcAuthenticationPolicy.D40, null)));
      if (rebuilt(changed).card().generation() != generation || !rebuilt(changed).equals(changed))
        failures.add(generation + " is lost in a rebuild");
    }
    check(failures.isEmpty(), String.join("; ", failures));
    // The model must reach the native fields that it names, not only agree with itself.
    try (DfcCredential credential =
             DfcCredential.fromModel(changes.get("sdm macOffset").apply(full))) {
      check(credential.writeText().contains("SDM MAC Offset: 55\n"), "named field in the text");
    }
    try (DfcCredential credential =
             DfcCredential.fromModel(changes.get("transaction MAC").apply(full))) {
      String text = credential.writeText();
      check(text.contains("Transaction Counter: 16909060\n")
              && text.contains("Transaction Key Version: 25\n")
              && text.contains("Transaction MAC: 26 26 26 26 26 26 26 26\n"),
          "transaction MAC fields in the text");
    }
  }

  private static void optionalFields() throws Exception {
    String text = Files.readString(Path.of("examples/credentials/v8-minimal.dfc"));
    byte[] plain;
    try (DfcCredential credential = DfcCredentialCodec.parse(text)) {
      plain = credential.encode();
    }
    // An extension that this version does not know, at the end of the root.
    byte[] extension = {(byte) 0xc0, 3, 0x0a, 0x0b, 0x0c};
    byte[] content = Arrays.copyOf(plain, plain.length + extension.length);
    System.arraycopy(extension, 0, content, plain.length, extension.length);
    check(plain[0] == 0x60 && (plain[1] & 0xff) < 0x80 - extension.length, "short root length");
    content[1] = (byte) ((content[1] & 0xff) + extension.length);
    try (DfcCredential credential = DfcCredentialCodec.decode(content)) {
      DfcCredentialModel model = credential.model();
      check(!model.equals(example("v8-minimal.dfc")), "an extension makes a model differ");
      DfcCredentialModel changed =
          picc(card(model, b -> b.uid(filled(7, 0x31))), b -> b.formatDisabled(true))
              .withApplications(model.applications());
      try (DfcCredential again = DfcCredential.fromModel(changed)) {
        byte[] octets = again.encode();
        check(Arrays.equals(
                  Arrays.copyOfRange(octets, octets.length - extension.length, octets.length),
                  extension),
            "the extension survives changes to the rest");
      }
      check(Arrays.equals(DfcCredential.fromModel(model).encode(), content), "and a rebuild");
    }
  }

  // -------------------------------------------------------------- refusals ---

  private static void refused(Class<? extends Exception> kind, Call call, String label) {
    try {
      call.run();
    } catch (Exception error) {
      check(kind.isInstance(error), label + " raises " + error);
      return;
    }
    throw new AssertionError(label + " is accepted");
  }

  private static void refusals() throws Exception {
    Class<IllegalArgumentException> range = IllegalArgumentException.class;
    DfcCredentialModel full = example("v8-maximal.dfc");
    refused(range, () -> new DfcKey(new byte[25], 0), "a key of 25 octets");
    refused(range, () -> new DfcKey(KEY, 256), "a key version of 256");
    refused(range, () -> new DfcAuthenticationPolicy(-1, null), "a negative command set");
    refused(range, () -> new DfcDelegation(65536, 0, 0, 0, false), "a slot number of 65536");
    refused(range, () -> new DfcDamKeys(KEY, new byte[15], KEY), "a DAM key of 15 octets");
    refused(range, () -> card(full, b -> b.uid(new byte[11])), "a UID of 11 octets");
    refused(range, () -> card(full, b -> b.storage(1L << 32)), "a storage of 2^32");
    refused(range, () -> card(full, b -> b.hardwareVersion(new byte[6])), "a version of 6 octets");
    refused(range, () -> picc(full, b -> b.ats(new byte[21])), "an ATS of 21 octets");
    refused(range, () -> picc(full, b -> b.sak(256)), "a SAK of 256");
    refused(range, () -> application(full, 0, b -> b.dfName(new byte[17])), "a long DF name");
    refused(range,
        ()
            -> application(full, 0, b -> b.keys(List.of(new DfcKey(KEY, 1)))),
        "keys that differ from the active set");
    DfcKeySets sets = full.applications().get(0).keySets();
    refused(range, () -> new DfcKeySets(16, 0, sets.sets().subList(0, 1)), "one key set");
    refused(range, () -> file(full, 1, b -> b.accessRights(0x10000)), "wide access rights");
    refused(range,
        ()
            -> file(full, 1, b -> b.additionalAccessRights(List.of(1, 2, 3, 4, 5, 6, 7, 8))),
        "eight additional access-right sets");
    refused(range,
        ()
            -> file(full, 1, b -> b.additionalAccessRights(List.of(-1))),
        "a negative access-right set");
    refused(range, () -> file(full, 1, b -> b.type(DfcFile.Type.VALUE)), "data in a value file");
    refused(range, () -> sdm(full, b -> b.uidOffset(-1L)), "a negative SDM offset");

    refused(
        range, () -> new DfcFileContents.Records(4, 9, 1, DATA, false), "records past the count");

    Class<DfcException> rule = DfcException.class;
    refused(rule, () -> rebuilt(card(full, b -> b.uid(new byte[5]))), "a UID of 5 octets");
    refused(rule, () -> rebuilt(file(full, 1, b -> b.number(32))), "file number 32");
    refused(rule, () -> rebuilt(file(full, 1, b -> b.number(1))), "a file number twice");
    refused(rule, () -> rebuilt(file(full, 1, b -> b.accessRights(0x5555))), "rights of no key");
    refused(rule,
        ()
            -> rebuilt(file(full, 1, b -> b.contents(new DfcFileContents.Data(4, DATA, false)))),
        "more data than the file holds");
    refused(rule,
        ()
            -> rebuilt(
                file(full, 1, b -> b.contents(new DfcFileContents.Data(1L << 24, DATA, false)))),
        "a file of 2^24 octets");
    refused(rule, () -> rebuilt(sdm(full, b -> b.macOffset(64L))), "an SDM offset past the end");
    refused(rule,
        ()
            -> rebuilt(application(full, 0, b -> b.aid(full.applications().get(1).aid()))),
        "an AID twice");
    refused(rule,
        ()
            -> rebuilt(picc(full, b -> b.randomId(false).randomIdLegacy(true))),
        "an old prefix without a random UID");
    refused(rule,
        ()
            -> rebuilt(picc(full, b -> b.keys(List.of(new DfcKey(new byte[7], 0))))),
        "a key of 7 octets");
    List<DfcApplication> many = new ArrayList<>();
    for (int i = 0; i < 300; i++)
      many.add(DfcApplication
              .builder(new byte[] {1, (byte) (i >> 8), (byte) i}, 0x0f, 0x81, AES,
                  List.of(new DfcKey(KEY, 0)))
              .build());
    refused(rule, () -> rebuilt(full.withApplications(many)), "300 applications");
  }

  private static void ownership() throws Exception {
    byte[] key = KEY.clone();
    DfcKey held = new DfcKey(key, 1);
    key[0] ^= 1;
    held.value()[1] ^= 1;
    check(Arrays.equals(held.value(), KEY), "a key keeps its own octets");
    DfcCard.Builder builder = example("v8-maximal.dfc").card().toBuilder();
    byte[] uid = filled(7, 0x42);
    DfcCard card = builder.uid(uid).build();
    uid[0] = 0;
    card.uid()[1] = 0;
    check(Arrays.equals(card.uid(), filled(7, 0x42)), "a card keeps its own UID");

    DfcCredentialModel full = example("v8-maximal.dfc");
    refused(UnsupportedOperationException.class,
        () -> full.applications().remove(0), "a change to a list of the model");
    String shown = full + " " + full.applications() + full.applications().get(0).keySets()
        + full.picc().keys() + full.picc().proximity() + full.picc().virtualCard()
        + full.picc().damKeys();
    List<byte[]> secrets = new ArrayList<>(List.of(full.picc().proximity().key(),
        full.picc().virtualCard().selectMacKey(), full.picc().virtualCard().selectEncryptionKey(),
        full.picc().damKeys().macKey(), full.picc().damKeys().encryptionKey(),
        ((DfcFileContents.TransactionMac) full.applications().get(0).files().get(5).contents())
            .key()));
    full.picc().keys().forEach(value -> secrets.add(value.value()));
    full.applications().get(0).keySets().sets().forEach(
        set -> set.keys().forEach(value -> secrets.add(value.value())));
    String digits = shown.replaceAll("[^0-9A-Fa-f]", "").toLowerCase();
    for (byte[] secret : secrets) {
      check(!digits.contains(HexFormat.of().formatHex(secret)), "toString shows no key");
      check(!shown.contains(Arrays.toString(secret)), "toString shows no key as numbers");
    }
  }

  // ------------------------------------------------------- a card of our own ---

  private static void fromNothing() throws Exception {
    DfcFile file = DfcFile
                       .builder(2, DfcFile.Type.STANDARD_DATA, 0x03, 0x0000,
                           new DfcFileContents.Data(DATA.length, DATA, true))
                       .build();
    DfcApplication application =
        DfcApplication
            .builder(AID, 0x0f, 0x82, AES, List.of(new DfcKey(KEY, 5), new DfcKey(KEY, 6)))
            .files(List.of(file))
            .build();
    DfcCredentialModel model = new DfcCredentialModel(
        DfcCard.builder(DfcCard.Generation.EV2, 4096, filled(7, 0x04)).build(),
        DfcPiccSettings.builder(0x0f, 0x81, AES, List.of(new DfcKey(new byte[16], 0))).build(),
        List.of(application));
    try (DfcCredential credential = DfcCredential.fromModel(model);
        DfcVirtualPicc picc = DfcVirtualPicc.create(credential);
        DfcReader reader = new DfcReader(picc)) {
      DfcCredentialModel read = credential.model();
      // A credential always names the accepted commands: here those of an AES key.
      DfcAuthenticationPolicy commands = read.picc().authentication();
      check(commands.acceptedCommands() != null
              && (commands.acceptedCommands() & DfcAuthenticationPolicy.EV2_FIRST) != 0
              && commands.preferredCommand() == null,
          "the usual commands of an AES key");
      check(application(picc(read, b -> b.authentication(AES)), 0, b -> b.authentication(AES))
                .equals(model),
          "the credential describes the model");
      DfcActivation activation = picc.activate();
      check(Arrays.equals(activation.uid(), filled(7, 0x04)), "activation UID");
      check(Arrays.equals(activation.protocol(), new byte[] {2, 2}),
          "activation protocol " + HexFormat.of().formatHex(activation.protocol()));
      check(Arrays.equals(activation.rfDetail(), new byte[] {1, 0x51, 0x57}),
          "activation RF detail " + HexFormat.of().formatHex(activation.rfDetail()));
      activation.protocol()[0] ^= 1;
      check(activation.protocol()[0] == 2, "activation keeps its own octets");

      DfcReader.Framing iso = DfcReader.Framing.ISO_7816;
      check(reader.exchange(DfcCommand.selectApplication(AID), iso, DfcReader.Communication.PLAIN)
                .successful(),
          "selection");
      check(picc.snapshot().ev2KeyNumber() == null, "no EV2 key before a login");
      reader.authenticateEv2First(1, KEY, new byte[0], iso);
      DfcPiccSnapshot snapshot = picc.snapshot();
      check(Integer.valueOf(1).equals(snapshot.ev2KeyNumber()), "EV2 key number");
      check(Integer.valueOf(0).equals(snapshot.ev2CommandCounter()), "EV2 command counter");
      reader.authenticateEv2First(0, KEY, new byte[0], iso);
      check(Integer.valueOf(0).equals(picc.snapshot().ev2KeyNumber()), "EV2 key number 0");
      check(Arrays.equals(reader
                              .exchange(DfcCommand.readData(2, 0, DATA.length), iso,
                                  DfcReader.Communication.ENCIPHERED)
                              .data(),
                DATA),
          "enciphered file");
      check(new DfcPiccSnapshot(DfcPiccSnapshot.Selection.PICC, null, new byte[0], false, null,
                null, null, false, false)
                  .ev2KeyNumber()
              == null,
          "the constructor from before the EV2 key number");
    }
  }
}
