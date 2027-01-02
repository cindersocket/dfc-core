# Changelog

## 2.3.1 (Unreleased)

- Return ISO-form native read data through the secured listener and accept complete
  long writes after ISO-DEP request chaining without a spurious EV2 integrity error.
- Reuse the native command chain as the EV2 decrypt buffer and skip EV2 envelope
  staging when no EV2 session is active.
- Reuse response and delegated-creation scratch storage to reduce secured listener
  stack use without adding allocations.
- Match captured EV3 unknown-command, proximity-select, and directory ordering
  behavior; replace replay answer overrides with card setup state where measured.
- Remove an unused ISO SELECT handler and run its tests through the virtual PICC.
- Fix proximity check edge cases: use overlap-safe `memmove` when stripping `0x90` on
  raw native `ProximityCheck` over ISO-DEP frame exchange, strip `0x90` before staging
  direct-API `BufferTooSmall` retries, enforce EV3 `proximity_failed` ISO-7816 `69 85`
  lockout whenever `DFC_ENABLE_PROXIMITY_CHECK` is enabled, abort active proximity state
  on malformed `PreparePC`, reject mid-round proximity interruption outside EV2, keep
  `PreparePC` RNG retries atomic, preserve preconfigured proximity bitrate/response time
  defaults, and clear `proximity_failed` on ISO master-file or VC re-selection.
- Match genuine DESFire EV3 8K silicon across 12 new PC/SC conformance captures:
  preserve D40 sessions on `91 1E` integrity errors, reset selection to PICC on
  `SelectApplication` length errors (`91 7E`), accept EV3's optional 1-byte `GetCardUID`
  parameter (`00` UID, `01` permission denied, `02+` parameter error), route ISO-7816
  `EXTERNAL AUTHENTICATE` after completed VC authentication, enforce EV3 Case 4 DF-name
  VC decoys under mandatory VC auth, set EV3 VC capabilities to `00 0C`, and tighten
  `DfcReader` selection/VC-FCI/error-state tracking so altered-reply checks rise from
  7,400 to 13,800+.
- Allow version 8 DER and text credentials to encode and decode explicit proximity
  timing/bitrate parameters without a static card proximity key (`PICC Proximity Key`),
  restoring full replay of session-key and high-bitrate EV3 proximity captures.
- Tighten emulator-vs-reader compile gates (`dfc_sdm_verify_ascii`, split reader and
  emulator helpers in `dfc_secure_messaging`, and emulator-only EV2 command tables),
  add `dfc_file_probe_binary()` for binary decoders, make
  `DFC_VIRTUAL_PICC_MAX_BLOCK_SIZE` configurable, reorder hot struct fields for Thumb-1
  addressing, reuse `DfcTlvFields` in `decode_credential` (`744 -> 640 B` max static
  stack), replace prefixed `snprintf` key formatting in `dfc_text.c`, and move
  `.code2`-only Flipper unity engine helpers out of `.text`.

## 2.3.0 (2027-01-02)

- Update the pinned `tiny-crypto-c` dependency to `5.0.0` (`flipper-v5.0.0`), enabling
  `TC_FOOTGUN_SINGLE_DES` and `TC_FOOTGUN_DES_WEAK_KEYS` where DES/TDEA protocol
  compatibility requires them.
- Extend the Flipper package with a standalone `desfire_reader` plugin, optional single
  translation-unit (`unity=True`) plugin builds, `.code2` cold-text splitting for
  `desfire_engine`, streaming text import/export (`dfc_text_parse_stream` /
  `dfc_text_write_stream`), and deduplicated dynamic key-pool storage.
- Clear prepared virtual PICC retry state when a direct ISO-DEP exchange fails before
  saving a retry command, preventing subsequent direct exchanges from failing with
  `ProtocolError`.
- Fix `DfcCmacFinalPrePadded` on the `tiny-crypto-c` backend for multi-block inputs so
  finalization always uses subkey `K2` without relying on a trailing `0x80` byte in the
  final block.
- Fix an out-of-bounds read in `ChangeFileSettings` when an EV3 SDM meta-read key
  references a key number the application does not have.
- Set the octet that the emulated Classic card looked at when a selected card got a frame
  of fewer than eight bits. The frame was dropped either way.
- Load every broken credential fixture again with its one fault mended, so a file that is
  refused for another reason no longer passes. Three fixtures were refused for another
  reason and now carry only the fault they are named for.
- Wrap the MIFARE card and reader in Python, Rust (feature `mifare`), .NET and Java. The
  published packages still carry no MIFARE cards.
- Build a DESFire credential from values in Python (`Credential.from_model`) and read and
  build one in Java (`DfcCredential.model` and `fromModel`), as Rust and .NET could. A
  card's activation and snapshot now have the same values in every binding.
- Correct about a hundred answers of the emulated DESFire card, most of them refusals of an
  EV3 and the order of its checks, from recordings that were not replayed before. Among
  them are logins with card-level keys, two selected applications, delegated applications,
  proximity checks, SDM settings and ISO commands beside a Transaction MAC file.
- Replay every DESFire recording in `make -C tests vectors`, also those of used cards. What
  a recording leaves out, and where the emulated card is known to differ, is in
  `tests/vectors/desfire/replay-notes.txt`. The bindings replay the recordings of used
  cards too, and the random UID of every activation is compared with the recorded one.
- Measure coverage with the recordings of used cards as well, and raise the floors. Replay
  every DESFire recording on a 32-bit build in CI.
- Check what the MIFARE readers accept: they have to return the data the card holds and
  refuse every recorded answer once a bit of it was changed.
- Keep the last seven octets of GetVersion (batch and date) with a card, as
  `Card Production Data` in text and field `89` in binary, and in every binding.
- Keep an EV2 session in the client after deleting an application at card level, as the
  card does.
- Let the DESFire client use everything the emulated card can do: ISO 7816 file commands in
  a session, the ISO login that leaves the algorithm to the card, ChangeKey under EV2, SDM
  settings, DF names, file counters, files of a second selected application and deleting
  delegated applications. The ISO-DEP reader takes a card number and asks for speeds. ISO
  commands and deleting delegated applications are in every binding, the rest is C only.
- Expose a card's production data in Java and as a Rust accessor, and add `random_fill`
  and `fixed_time_equal` to Rust.
- Save that a card requires a proximity check when it has no virtual card. The setting was
  lost, so a saved card answered readers it should have refused.
- Accept a file created for Secure Dynamic Messaging that has no settings for it yet in
  `dfc_ffi_credential_add_file`. .NET could not save a card with one.
- Accept a value file with an unused limited credit amount in `dfc_ffi_credential_add_file`.
  Every debit leaves one, and such a card could not be built again.
- Let an application load the DESFire `.dfcb` codec and the engine one at a time. The
  Flipper package has a `desfire_codec` and a `desfire_engine` plugin beside `desfire`,
  and `dfc_model_accept` refuses a model from a build with another layout.
- The model rules moved to `src/dfc_model.c`; add it to a build that lists sources by
  name. They now also refuse a delegated slot count beyond the slot array.
- Set `dirty` for the SDM read counter, for application capability data set by
  SetConfiguration, and for an immediate change that an aborted transaction would have
  unmarked. `dirty` now tells whether the saved card can have changed.
- Add a development interface, off by default (`DFC_ENABLE_LOOPBACK`), that drives an
  emulated card with text lines without a radio, and `scripts/dfc-loopback.py` to use it
  and to replay recordings over it. See [docs/loopback.md](docs/loopback.md).
- The Flipper package compiles direct calls, so a DESFire plugin takes about 7 KB less
  memory.
- Add card emulation for MIFARE Classic 1K/4K, Mini, Ultralight, Ultralight C,
  Ultralight EV1, Ultralight AES and MIFARE Plus (levels 0, 1 and 3). Each has
  its own `DFC_ENABLE_MIFARE_*` switch and all are off by default.
- Add the reader's side of every one of these cards: `dfc_mfc_reader.h`,
  `dfc_mfu_reader.h`, `dfc_mfp_reader.h` and `dfc_gen4_reader.h`, with
  `dfc_type_a_reader.h` for selecting a card and `dfc_iso_dep_reader.h` for front ends
  without ISO-DEP of their own. `DFC_ENABLE_READER` and `DFC_ENABLE_EMULATOR` now apply to
  every card in the build, so each can be built for either side or both.
- Build only what NXP's cards do unless asked for more. Clones and magic cards have
  switches of their own, also off by default: `DFC_ENABLE_MIFARE_CLASSIC_CLONES`,
  `DFC_ENABLE_MIFARE_GEN1A`, `DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES` and
  `DFC_ENABLE_MIFARE_GEN4`. A build without the one a card needs refuses the card as
  unsupported, and `dfc_mifare_behaviors` tells what it can follow.
- Emulate the Ultimate Magic Card (Gen 4 GTU) with `DFC_ENABLE_MIFARE_GEN4`: its
  settings commands, shadow modes, UIDs of 4, 7 and 10 octets, and Classic and
  Ultralight modes, as 323 recordings of version 03A0 show them. Credential files hold
  one as card type `40`.
- Treat damaged frames, frame lengths, value operands and blocks past the end as a genuine
  Classic EV1 does, from 192 recordings of one. Clones that differ have flags:
  `SilentOnDamage` for the FM11RF08S, `RefusesInClear` for another Fudan 1K, and
  `Fm11rf32n` for Fudan's 4K. A card with static challenges now has its fixed challenge for
  a nested login too.
- Add `SakInCascade` for a Gen 3 magic card, whose first cascade level of a seven-byte UID
  answers SAK 0C where NXP cards send 04. A Classic card now also follows its selection
  marks before the field is first lost.
- Advance credential writers to version 8, with a card type any loader can read
  through `dfc_file_probe` and optional extension fields that survive a save.
  Versions 4 through 7 still load.
- Load and save those files through the flat MIFARE interface, and recognise any
  credential file with `dfc_ffi_mifare_probe_file`.
- Drive every MIFARE card from the flat interface too, with `dfc_ffi_mifare_reader_new`,
  `_begin` and `_step`. It works in frames, so the caller needs nothing but a radio.
- Add `dfc_mifare_select` for radios that select a card in hardware, and
  `parity_unknown` for those that do not report parity.
- Follow a genuine DESFire EV1 2K in its memory accounting, the order of its
  checks, its creation, login, key and value rules, its ISO commands, its framing
  and its ISO-DEP blocks, with about 35,500 captured exchanges replayed. An EV1 now
  needs the final `Le` of a wrapped command, as EV2 and EV3 already did.
- Count the memory of a DESFire EV3 as genuine 2K, 4K and 8K cards do: FreeMem and the
  point where a card is full now match.
- Follow genuine EV2 4K and EV3 8K cards in the length checks of every command, in their
  memory accounting, and in what ISO SELECT finds. An EV2 answers a request for a name
  it does not have as another virtual card would, and is then locked until selected.
- Hold EV2 and EV3 to the ISO-DEP rules of a genuine card: frames longer than announced and
  malformed blocks go unanswered, and a wrapped command carries at most 54 octets of data
  unless its command can be chained.
- Follow them in the ISO file commands: their status words, `Le` 00 as at most 256 octets,
  APPEND RECORD committing what is pending, and cyclic records read oldest first.
- Follow them in what ChangeFileSettings, ChangeKey, CreateApplication and SetConfiguration
  check, and in which order. The default key and the change of an ISO name are new.
- Replay about 12,700 exchanges of those two cards, picked from 60,000 so that each code path
  they reach is kept. A few hundred captured answers are still given differently; those steps
  are left out.
- Encipher the originality signature inside a session, as the cards do, and let the reader
  decipher it. The emulator sent it in the clear, which a reader could not verify.
- Send GetVersion and GetDFNames in an EV2 session with one MAC over all frames. A MAC on the
  first frame broke the session.
- Tell the reader how a card differs from the EV2 and EV3 rules, from C with
  `dfc_ffi_reader_session_set_card` and from every binding. Only the C core could.
- Fix EV2 login from Rust without reader capabilities, which always failed, and let Rust carry
  the optional fields of a credential into one it rebuilds.
- Python reports SDM offsets and the counter limit of a file as `None` when it has none. They
  read as 0, which is an offset too.
- Guard the .NET reader and the .NET and Python Transaction MAC verifiers against use from two
  threads. A transport that calls back into its own .NET reader gets an exception.
- Stop an Ultralight AES session for good when its command counter runs out. It started again
  at zero, so that old messages were good once more.
- Accept Secure Dynamic Messaging settings only on an EV3 and only for a file with an ISO
  file id, as the cards do.
- Read files with Secure Dynamic Messaging of any size. The emulator refused those over 192
  octets, and 256 is the usual size.
- Follow a genuine EV3 8K in Secure Dynamic Messaging: which settings it refuses and in what
  order, which reads count, where a frame ends early so that a mirror stays whole, what goes
  into the keys, and enciphered card data without a UID. 17 new recordings of that card
  are replayed.
- Keep the version and quota of a delegated slot after its application is deleted, as the
  cards do, and store them in the new optional field `PICC Delegated Empty Slots`. The
  delegated key can now delete such an application.
- Reserve the whole quota of a delegated application on the card, count its files against that
  quota as an EV3 8K does, and refuse with `0E` what no longer fits or a quota too small for
  the application itself. The free blocks did not change before.
- Follow the EV3 8K in who may change key sets and how those commands are checked in each kind
  of login, in the length check of CommitReaderID, and in ISO file commands inside a login. A
  transaction MAC file now reads as its last counter and MAC; the MAC was never stored.
- Copy each octet of a chained write once instead of with every frame, derive the CMAC keys of
  AES once per message, and spend less time on short ISO 14443-3 answers and on Crypto1.
- Repeat an R(ACK) that answered an R(NAK) when the reader asks again, on every generation.
- Reuse the place of a deleted file on an EV3, refuse transaction timers above 3, and do not
  let an application on an EV3 select itself by its ISO file id.
- Read enciphered data whose length the card pads, plain replies of several frames in an EV2
  session, and record files that were saved and loaded again. The reader refused all three.
- Keep what an EV2 or EV3 received of a chained write that the reader broke off, take an empty
  continuation frame, and fill native frames with 59 octets of data.
- Follow both cards in how value commands, key versions, proximity checks and logins with a
  missing key fail, and in which errors end a session or a transaction.
- Correct the selection of virtual cards, in the emulator and the reader: the card sends its
  challenge in the clear, and the proof is made from that. A card that insists on the
  selection or on a proximity check now refuses everything else before it.
- Let the master key and the virtual card configuration key change the card-level keys
  10 to 12 and 20 to 23, with their versions, and take logins with keys 10 and 20.
  `PICC Card Key State` saves them, an optional field of version 8.
- Allow a proximity check in an AES or EV2 session without a proximity key, and keep a
  passed one until the next activation, also when an application is selected.
- Give an empty DESFire EV1 8K its 7,936 octets, and refuse to delete another application
  from inside one, as a genuine card does.
- Keep the optional fields of a credential, such as the default key of an EV1, when .NET
  saves it. It dropped them silently. `dfc_ffi_credential_get_optional_fields` and its
  counterpart carry them, which raises the interface version to 10. They include the
  versions of the card-level keys and the virtual card configuration key.
- Leave the mandatory proximity check and login off in the `v8-maximal` example, so that
  the example programs can read the card.
- Take all three SetConfiguration options of an EV1. The key that new applications
  start with is saved as `PICC Default Key`, an optional field of version 8.
- Take the ISO login with the card's own key on every EV1, as a genuine one does
  whatever the type of that key. A file of version 6 or later lists the logins of its
  card, so one that was saved without it stays without it.
- Let the reader work with a genuine EV1: it refuses wrapped commands with more than
  54 octets of data, and INTERNAL AUTHENTICATE without the exact `Le`. The reader
  sent both.
- Give an EV1 with random UID a UID that starts with `80`, keep its login after
  DeleteApplication, and refuse a disabled FormatPICC before anything but its length.
- Save cards in every state they can be brought into. Refused until now were ISO
  identifiers that an EV1 accepts but newer cards reserve, a file created for SDM
  before its settings are written, the limit a debit leaves in a value file without
  LimitedCredit, and an application whose key type changed with its key set.
- Follow NXP's Ultralight C with frames it cannot use: unknown commands, damaged and
  misshapen frames, second logins, wrong CRCs before it is selected, and refused
  compatibility writes. `IgnoresUnknownCommands` marks the clones that stay silent.
- Follow NXP's Ultralight AES in the same way. It differs in its silence, its early
  reads and its HLTA. Its originality key now gets a challenge or a lockout.
- Answer anticollision that stops inside an octet, on every MIFARE card.
- Follow Fudan's FM11RF08S in what it makes of wrong parity: overlooked in a login
  answer, silence in a command, a refusal in its CRC and in the data of a write.
- Decipher the answer to GetFileCounters in the reader, and check the MAC of the answer to
  DeleteApplication, as genuine cards send them. `DfcReaderSession.card` tells the reader
  that a card keeps its login after deleting an application, as an EV1 does, or restarts the
  command counter with a NonFirst login, which only one recording of an EV3 4K shows.
- Read the length of a credential file in a buffer larger than 65,535 octets correctly.
- Refuse switch combinations that cannot work when they are compiled, each with its reason.
- Describe a self-contained plugin for each kind of card in the Flipper package.
- Add the three cipher sources and the command registry that the Flipper package
  left out, and drop a second declaration that its compiler flags refuse.
- Store MIFARE Classic, Mini, Ultralight and Plus cards in `.dfc` and `.dfcb`
  files. `DFC_ENABLE_MIFARE_FILES` builds the format, with any MIFARE card or alone.
- Compile `tlv.c` of tiny-crypto-c with either crypto backend. An mbedTLS build
  now needs that source too.
- Add `DFC_ENABLE_DESFIRE`, on by default, so a build can leave DESFire out.
- Add `dfc_mifare.h`, one interface for every enabled MIFARE card, and a flat
  version in `dfc_ffi_mifare.h` with its own ABI number. `dfc_ffi.h` is
  unchanged.
- Emulate the Gen 1a magic Classic, its backdoor and its flaws included.
- Emulate the Fudan FM11RF08S: its backdoor key, hidden sectors, fixed nested
  challenges and loose command decoder.
- Replay the captured MIFARE sessions against the emulated cards, parity
  included, and add a fuzzer for them (`make -C tests fuzz-mifare`).
- Update tiny-crypto-c to its v4.0.0 Flipper source package.
- Share the three-pass login, AES session MAC, ISO-DEP block helpers and basic
  utilities between DESFire and the MIFARE cards. DESFire behavior is unchanged.

## 2.2.1 (2026-12-24)

- Use tiny-crypto-c streaming AES and DES CMAC and shared secure wiping in the
  Tiny backend, while retaining failure injection in dedicated tests.
- Update the pinned tiny-crypto-c dependency to its v3.0.1 release.
- Start the implicit `EE E0 00` transaction timer on native and ISO-wrapped
  native commands, and re-arm it after expiry for direct emulator callers.
- Stage the complete full EV3 source set and command registry in the Flipper
  package, and correct the sample manifest helper call.
- Add provenance-checked MIFARE Classic, Mini, Ultralight, Ultralight C,
  Ultralight EV1, and Ultralight AES hardware captures and implementation plans.

## 2.2.0 (2026-12-22)

- Model EV2 application and file memory allocation, including the 4 KiB card's
  free-memory behavior.
- Expand conformance coverage with physical EV2 proximity, file, transaction,
  and capacity captures, plus repeated EV3 8 KiB lifecycle captures.
- Update tiny-crypto-c to its v3.0.0 Flipper source package and use its shared
  AN10922 and CRC implementations in the Tiny backend.
- Provide a source-only Flipper package with a FAM helper, keeping the
  platform port and tiny-crypto-c in the consuming application.
- Correct transaction timer thresholds and feature-gate handling, with
  regression coverage for disabled features.
- Decrypt reassembled EV2 commands in place so chained secure writes retain
  their command buffer ownership.
- Add configurable Tiny-Crypto AES and DES S-box modes and exercise their
  combinations in CI.

## 2.1.0 (2026-12-04)

- Advance credential writers to version 7 for the application
  `Delete With AppMaster` field. Readers continue to accept versions 4 through
  7, and saving a loaded version 6 credential upgrades it to version 7.
- Allow delegated applications to replace an occupied slot with the same AID
  while keeping failed replacement attempts atomic.
- Add a physical-card capture for same-AID delegated replacement and raw
  ISO-DEP ProximityCheck framing coverage around captured card payloads.
- Preserve up to seven additional file access-right sets in credentials and
  expose them through ABI 9.
- Complete two-application selection and transactions, including secondary
  authentication, file access, commit, and rollback behavior.
- Enable ProximityCheck, 16 KiB and 32 KiB storage, and memory-bounded
  application capacity in the full EV2 profile.
- Negotiate ISO-DEP response blocks up to 256 bytes when a configured ATS and
  reader frame size both allow them.
- Add physical-card captures for additional access-right limits and
  two-application transactions, including the rejected eighth rights set.
- Model the captured EV3 NonFirst counter behavior for both 2K and 4K cards.

## 2.0.0 (2026-10-26)

- Add allocation-free AN10922 key diversification for AES-128, two-key TDEA,
  and three-key TDEA, including DESFire key-version preservation (#19).
- Add allocation-free typed decoders for GetVersion, application and file
  identifiers, file settings, key settings, and key versions (#20).
- Add allocation-free verification for authenticated ASCII SDM messages,
  including encrypted PICC and file data from captured card responses (#21).
- Add structured Transaction MAC receipt verification with helpers for the
  supported transaction inputs and Reader ID handling (#22).
- Stream Transaction MAC input through a bounded accumulator so transactions at
  the configured file-data limit remain verifiable (#159).
- Expose the new diversification, decoder, SDM, and Transaction MAC APIs through
  the Python, Rust, Java, Android, and .NET bindings.
- Document every public binding API with enforced Python, Rust, Java, Android,
  and .NET documentation builds.
- Split Python native declarations by responsibility, name every FFI parameter,
  and verify the complete signature registry against the public C header.
- Replace closed-domain binding integers with typed enums and make inactive
  snapshot and session fields explicit in the 2.0 source APIs (#199).
- Validate Python replay challenges before random generation or native and
  transport calls, preventing undersized EV2 buffers from reaching fixed-length
  native reads.
- Reject invalid ISO authentication references, algorithm and key combinations,
  replay challenge lengths, and EV2 capability inputs in Java before transport.
- Define SDM offsets and field-specific length units consistently across the
  native API and bindings, including absent-field validation.
- Add installable native and binding packages with one verified release
  inventory and package-consumer smoke tests (#156).
- Publish complete dependency metadata, configure automated dependency updates,
  and document private security reporting (#155, #157, #158).
- Add Java and Android JNI bindings and an Android library.
- Preserve JNI exception delivery in minified Android consumers (#141).
- Avoid undefined behavior in parameterized tests with empty parameter sets
  (#160).
- Harden build gates by installing the fuzz sanitizer runtime, compiling
  response FFI helpers only for enabled roles, treating parser initialization
  warnings as errors, and keeping the Rust transceive example unambiguous
  (#161, #162, #163, #164).
- Refresh the Android, .NET, Java, Python, and release-automation toolchains.
- Retry incomplete Android NDK downloads before archive and binding builds
  (#166).
- Remove dormant hosted formatting code from target common builds (#167).
- Use one reserved ISO file-ID policy throughout DER decoding (#168).
- Route WriteData through the canonical secure-messaging unwrap path while
  keeping already-clear payloads zero-copy (#170).
- Remove completed authentication challenge state from each emulator instance
  (#171).
- Calculate SDM MACs after the final mirrored response bytes are rendered
  (#169).
- Reuse the command response buffer while creating delegated applications
  (#172).
- Give emulator objects, response buffers, command chains, and transaction
  snapshots distinct allocation tags for static-storage ports (#175).
- Compact DER field indexes to reduce peak credential-decoder stack use
  (#173).
- Compact DER field indexing further and emit each constructed body once,
  reducing decoder stack and encoder work without changing canonical output
  (#217, #218).
- Consolidate reader authentication cleanup paths to reduce target code size
  while keeping secret wipes structurally enforced (#177).
- Pool key-set metadata only for applications that use it, reducing the full
  target credential by more than six KiB without reducing model capacity
  (#174).
- Store file-type-specific state in a tagged union and pack SDM presence flags,
  reducing each full target file slot by 52 bytes (#178).
- Journal only transactional files in the selected application and capture
  rollback data lazily, avoiding whole-pool snapshots and growth copies (#176).
- Keep minified Android instrumentation builds complete when AndroidX exposes
  Error Prone annotation metadata (#146).
- Add blocking Python bindings and safe Rust bindings for hosted and `no_std`
  target builds, with ABI-layout checks and caller-owned target storage.
- Use ABI 8 to verify the complete generated native layout and semantic-constant
  fingerprint before hosted bindings construct handles (#138, #140).
- Preserve Limited Credit Value when credentials cross the FFI and hosted
  binding models (#145).
- Keep session secrets out of ordinary binding snapshots, with a separate
  wipeable diagnostic boundary for conformance checks (#140).
- Support separately disabling PICC and delegated-application formatting, with
  protected configuration commands and scoped delegated formatting (#130).
- Add runnable transceive examples for .NET, Java, Android, Python, and Rust.
- Make semantic application-selection helpers consistently accept the
  human-readable application identifier order in every binding.
- Verify application identifier order end to end across command encoding,
  response decoding, card selection, and exported snapshots.
- Correct Java communication-mode values and Python reader FFI declarations,
  validate key-set storage widths at the FFI boundary, and enforce Rust 1.85
  compatibility in CI.
- Check formatting and documentation links across C and every binding.
- Bound encrypted clear-header lengths before reader state changes and cover the
  full byte-sized input domain across authenticated session families (#116).
- Validate binding integers before narrowing them to native field widths (#117).
- Stop Rust reader exchanges on terminal native statuses, preserve card status
  in Python and Rust, retry capacity failures, and verify both bindings' reader
  status constants against the C header (#136, #143).
- Make every credential decoder leave an empty, securely wiped credential after
  any failure, and enforce decoder coverage with a registry check and fuzz
  invariant (#115).
- Document and verify the 2.0 source-release process and artifacts.
- Generate target and Rust static libraries with the toolchain's native code
  model, and reserve position-independent objects for shared and JNI libraries.
- Add a reproducible Cortex-M4 footprint gate for code, static data, stack
  frames, model structures, and configured storage capacities.
- Refactor credential validation and serialization around explicit model invariants.
- Reject invalid communication settings, key references, transaction-MAC key
  types, and reserved access-right fields across credential codecs (#135).
- Require Full protection for key-gated ChangeFileSettings commands while
  retaining plaintext operation for free change access (#122).
- Support Full-protected ChangeKeySettings commands across D40, EV1, and EV2
  sessions (#125).
- Reject standard ISO file operations for Transaction-MAC applications and
  report EV1 short reads with the EOF warning (#120).
- Accept zero-initialized credentials with empty file and key pools.
- Make credential and file-pool updates transactional.
- Reuse prepared cipher contexts and stream segmented AES, DES, and TDEA MAC input,
  removing message-sized secure-messaging scratch buffers.
- Enforce explicit output capacities and initialization contracts across secure
  messaging operations (#124).
- Propagate cipher and MAC failures, reject overflowing or malformed inputs,
  and consistently wipe staged output, retired ISO-DEP requests, file-pool
  bytes, replay buffers, and secret scratch storage.
- Make reader, native, ISO, ISO-DEP, EV1, and EV2 retries state-atomic across
  authentication, response-capacity, chaining, and transport failures.
- Preserve the transaction identifier and establish a fresh command counter
  when EV2 NonFirst authentication changes the active key (#118).
- Distinguish valid zero-length D40 reads from authentication failure, reject
  MAC-only responses when a read requested data, and reject missing,
  truncated, or incorrect response MACs (#119).
- Report required JNI response lengths, wipe invalidated ISO-DEP responses,
  reset expired activations, and support ISO-DEP record commands.
- Roll back failed SDM, delegated-application, transaction-MAC, CommitReaderID,
  value, file-creation, and key-update operations.
- Preserve transactions across current-key changes while aborting them on
  application changes and terminal command failures.
- Correct transaction snapshots, rollback, Transaction-MAC lifecycle, and ISO
  update publication.
- Enforce file access rights and supported communication modes for ISO binary
  and record operations, including authenticated read CMACs (#120).
- Protect EV1 responses centrally, retain command-specific plain success
  responses, keep GetVersion continuation frames plain until the authenticated
  terminal response, and keep failures that retire authentication plain (#121).
- Apply the effective communication mode after access-right evaluation.
- Validate SDM counter keys, metadata-mirroring applicability, reset layouts,
  and reserved access-rights values, and reset the SDM read counter when its
  configuration changes.
- Reuse authenticated-session allocations and keep pending authentication identity
  separate from active authorization state.
- Reduce each secure-messaging and reader-session object by 2,256 bytes by
  eliminating message-sized scratch storage.
- Share mutually exclusive reader keys, pending authentication state, and
  command/response buffers, reducing persistent and per-exchange RAM while
  preserving configured capacities (#216, #219, #220).
- Reuse wiped exchange scratch across the Python, Rust, Java/JNI, and .NET
  bindings, and enforce one authentication boundary contract across them
  (#224, #225).
- Generate JNI packed-result layouts, split the flat FFI and JNI layers by API
  family, and enforce exact export ownership in the build (#223, #227, #228).
- Export the complete public FFI from every build role, with hygienic
  unsupported stubs and linked-symbol validation (#230).
- Report authentication in hosted and target PICC snapshots only while the
  corresponding authorization is active (#231).
- Consolidate AES wire-MAC, access-right, authentication, and little-endian
  helpers to reduce duplicate code and keep reduced profiles linkable
  (#226, #229).
- Enable function and data sections for target objects so firmware links can
  discard unreachable code (#221).
- Harden Python and .NET native-handle ownership across construction,
  closed-object access, callback reentry, disposal, finalization, and concurrent
  calls.
- Use constant-time authentication-secret comparisons and expand teardown and
  JNI secret-wipe verification.
- Wipe reader command storage at terminal exits and consume copied FFI response
  buffers promptly (#123).
- Standardize replay-random exhaustion across the hosted bindings.
- Make random providers fallible in ABI 5 and fail random-dependent operations
  atomically, distinguish retryable exhaustion from terminal backend failures,
  and propagate both consistently through every binding (#131).
- Propagate every native virtual-PICC status through the .NET binding (#139).
- Verify SDM random-padding failures leave counters, cached renders, and card
  sessions unchanged across native and ISO reads (#134).
- Enforce GetFileCounters file, access-key, command-MAC, and Full-response
  rules across D40, EV1, and EV2 sessions (#132).
- Make credential factory and blank initialization, and virtual-card
  anticollision, report random-source failures through boolean return values.
- Abort rejected ISO authentication handshakes and require a fresh challenge.
- Expand fault-injection, sanitizer, reduced-profile, teardown-wipe, capacity,
  long-transfer, and cross-binding corpus coverage.

## 1.2.1 (2026-10-01)

- Adapt the tiny-crypto-c backend to its split mode sources and buffer-based API.
- Document EV2 feature coverage.

## 1.2.0 (2026-09-25)

- Add a native reader, flat C interface, CMake build, and .NET library.
- Add build roles and smaller feature profiles for embedded targets.
- Correct command framing, secure messaging, and record transactions against physical card behavior.
- Expand native, managed, and conformance test coverage.

## 1.0.2 (2026-09-15)

- Fix DER parsing in optimized builds and expand crypto backend CI coverage.

## 1.0.1 (2026-09-15)

- Add selectable mbedTLS and tiny-crypto-c backends.
- Preserve emulator storage and improve ISO-DEP framing and recovery.

## 1.0.0 (2026-09-15)

- Initial release of the credential model, text and binary codecs, secure messaging, and virtual card.
