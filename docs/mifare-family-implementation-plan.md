# MIFARE Classic, Mini, and Ultralight family implementation plan

Status: planning and physical capture. Protocol behavior must be tied to a measured card and transport before implementation. Original PM3 traces are retained in `tests/vectors/`; Proxmark source is used only to learn commands and is not copied.

## Scope and ownership

| Card | Cryptography in tiny-crypto-c | Vectors and card implementation in dfc-core |
| --- | --- | --- |
| Classic 1K/4K and compatible cards | Add Crypto1 and parity/keystream behavior, with explicit session state and failure handling | Anticollision profile, sector/key access rules, read/write/value commands, access bits, state transitions |
| MIFARE Mini 0.3K | Reuse the gated Crypto1 implementation and Classic authentication state | Separate SAK `09` type, five four-block sectors, 20-block address limit, Classic access and value behavior, Mini-specific boundary and capacity tests |
| Ultralight | None beyond existing CRC/parity helpers | Page memory, READ/WRITE, OTP and static locks, rollover and NAKs |
| Ultralight C | Reuse existing 2-key 3DES CBC; add only a dedicated authentication transcript helper if needed | Two-pass challenge state, protected page ranges, key pages, read/write and lock behavior |
| Ultralight EV1 | None for PWD_AUTH; reuse existing ECC verification where applicable | Version/signature, 48/128-byte layouts, password/PACK, counters, tearing, dynamic locks, boundary behavior |
| **Ultralight AES** | **Reuse AES-128 CBC and AES-CMAC. Add session-key derivation and secure-messaging CMAC assembly/verification only after checking the existing APIs against NXP examples.** | **Three-pass authentication state, key selection, memory and counter protection, command counter, plain/CMAC modes, originality signature and UID modes, locks and negative responses.** |

The current code graph shows `TC_AES_CBC_encrypt`, `TC_AES_CBC_decrypt`, and `TC_AES_CMAC` in tiny-crypto-c. It shows `dfc_crc16_iso14443` in dfc-core. No Crypto1 symbol was found in tiny-crypto-c. Recheck public declarations, bindings, and build profiles before adding APIs.

## Build gates and dependency propagation

Add independent credential switches `DFC_ENABLE_MIFARE_CLASSIC`, `DFC_ENABLE_MIFARE_MINI`, `DFC_ENABLE_MIFARE_ULTRALIGHT`, `DFC_ENABLE_MIFARE_ULTRALIGHT_C`, `DFC_ENABLE_MIFARE_ULTRALIGHT_EV1`, and `DFC_ENABLE_MIFARE_ULTRALIGHT_AES`. Default them off until their capture and replay gates pass. Compile the shared Classic authentication and access code when either Classic or Mini is enabled, but compile each type's profile and dispatch only under its own switch. A shared Type A/page helper is compiled only when at least one consuming type is enabled; enabling one type must not implicitly include the others. Expose enabled types through the existing capability model and reject unsupported types at API boundaries.

Resolve these switches alongside the existing `DFC_FEATURE_DEFINITIONS` logic in `CMakeLists.txt`, before selecting sources. Append each card implementation source only when its switch is on, and guard any public declarations, FFI exports, binding wrappers, examples and tests consistently. Keep tests and vector data out of shipped libraries. Make dependencies explicit:

| dfc-core switch | tiny-crypto-c requirement |
| --- | --- |
| Classic | New `TC_ENABLE_CRYPTO1` and its source, public interface and tests; keep it independent of AES and DES |
| Mini | The same `TC_ENABLE_CRYPTO1` dependency as Classic; Mini alone must select it |
| Ultralight | CRC/parity support already required by the common transport |
| Ultralight C | `TC_ENABLE_DES`, 2-key TDES CBC; enable only needed DES modes |
| Ultralight EV1 | CRC/parity; optional originality verification gate must pull in its ECC dependency only when selected |
| Ultralight AES | `TC_ENABLE_AES`, AES-128 CBC and AES-CMAC; optional originality verification gate must pull in secp192r1 support only when selected |

Update `DFC_NEEDS_AES` and `DFC_NEEDS_DES` to include the new consumers, and add a `DFC_NEEDS_CRYPTO1` equivalent. Propagate each resolved need to tiny-crypto-c compile definitions **and** its source list; do not rely on a preprocessor flag while still compiling unused sources. Extend tiny-crypto-c's own CMake/source registry and feature validation for Crypto1 and any new card-specific crypto API. Keep the NXP authentication transcript and command-counter state in dfc-core unless a reusable, clearly cryptographic helper belongs in tiny-crypto-c. Preserve tiny-crypto-c's standalone profiles and clients when adding gates.

Test the build matrix with each credential type alone, including Mini alone, all types together, and all new types off, under both normal and target profiles. Assert advertised capabilities, successful enabled-type replay, and explicit rejection for disabled types. Inspect compile commands and the linked symbol/source inventory to prove disabled card code and Crypto1/AES/TDES dependencies are absent; include a footprint comparison for target builds. Add compile tests that reject inconsistent gate combinations and check that Classic or Mini enables Crypto1, while Ultralight C or AES enables its required tiny-crypto-c gates without pulling unrelated ciphers. Run the affected C/C++ and binding checks in both enabled and disabled configurations.

## Evidence gate

1. Preserve each physical exchange byte-exact, with card identity, reader, setup, operation, expected response, and failure state. Re-identify the card immediately before every destructive sequence, especially after a user turn, and reject any trace whose full UID differs from its batch. Convert validated traces into replay vectors in dfc-core.
2. Capture positive and negative command paths, including malformed length/CRC, unsupported opcode, invalid page or counter, wrong key, interrupted authentication, authentication retry, protected access, locks, and transitions between authenticated and unauthenticated states. Keep short-frame bit-length claims provisional until independently measured.

3. For Ultralight AES, obtain a factory-state card or known lab key. The current physical card `04C068CA7B2190` has a valid originality signature but rejects the all-zero DataProtKey and user reads. Its capture is `tests/vectors/ultralight-aes/hardware/20261224-01/`. It supplies negative authentication and access vectors, not a successful cryptographic session.
4. Replay NXP's worked AES authentication and secure-messaging examples transcribed in `tests/vectors/ultralight-aes/official/an13452-rev1.1.json`, then capture matching or explainably different real-card exchanges. Exercise all three key indices, session-key derivation, command-counter increments and resets, CMAC verification failure, command/response truncation, protected counter 2, random UID/traceability if a suitable card is available, key and configuration writes, lock states, and tear/failure transitions.
5. Add focused regression tests and replay plans before protocol code. Implement primitives in tiny-crypto-c, then dfc-core's card state machine and bindings. Verify C99/C++11 and exposed Rust, Python, .NET and Java boundaries as affected.

See [MIFARE hardware evidence](mifare-family-hardware-evidence.md) for the specimen inventory, provenance, trace limitations, and remaining physical capture gaps.

## NXP references

PDFs are in `~/Documents/Reference Library/06_Technical_Documentation/MIFARE/Ultralight/`:

- `MF0AES_H_20.pdf`, [MF0AES(H)20 product data sheet](https://www.nxp.com/docs/en/data-sheet/MF0AES%28H%2920.pdf), rev. 3.3 (2026). It defines page layout, commands, authentication, access control and secure messaging.
- `AN13452.pdf`, [Ultralight AES features and hints](https://www.nxp.com/docs/en/application-note/AN13452.pdf), rev. 1.1 (2022). Table 4 and section 4.1 contain worked authentication and secure-messaging values.
- `AN13454.pdf`, [Ultralight AES quick start guide](https://www.nxp.com/docs/en/application-note/AN13454.pdf), rev. 1.1 (2022). It points to the relevant NXP documents and tools.

Existing Ultralight PDFs in the same directory: `MF0ICU1.pdf`, `MF0ICU2.pdf`, and `MF0ULX1.pdf`.
