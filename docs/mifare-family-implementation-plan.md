# MIFARE Classic, Plus and Ultralight

Status: implemented, both as the card and as its reader. The Python, Rust, .NET and Java
wrappers do not expose them. MIFARE Plus EV1, Plus
EV2 and Plus security level 2 wait for captures.

Physical captures decide what is correct. Where none exists, the behavior follows
the public datasheet and is listed under [Not measured](#not-measured). Commands
with neither are refused.

The readers in `src/dfc_*_reader.h` are checked against the same recordings.
`tests/dfc_mifare_follower.c` asks them for what the recorded reader did, and they have to
send its frames bit for bit, CRYPTO1 and message counters included. No MIFARE Plus was
recorded, so its reader is held to the messages published in AN12706.

## Build switches

| Switch | Card | Brings in |
| --- | --- | --- |
| `DFC_ENABLE_DESFIRE` (on) | DESFire, as selected by the profile | AES, DES |
| `DFC_ENABLE_MIFARE_CLASSIC` | Classic 1K and 4K | Crypto1 |
| `DFC_ENABLE_MIFARE_MINI` | Mini | Crypto1 |
| `DFC_ENABLE_MIFARE_ULTRALIGHT` | Original Ultralight | |
| `DFC_ENABLE_MIFARE_ULTRALIGHT_C` | Ultralight C | DES |
| `DFC_ENABLE_MIFARE_ULTRALIGHT_EV1` | Ultralight EV1, 48 and 128 bytes | |
| `DFC_ENABLE_MIFARE_ULTRALIGHT_AES` | Ultralight AES | AES |
| `DFC_ENABLE_MIFARE_PLUS` | Plus S, X and SE, 2K and 4K | Crypto1, AES |
| `DFC_ENABLE_MIFARE_GEN4` | Ultimate Magic Card (Gen 4 GTU) | Crypto1, DES |

| `DFC_ENABLE_MIFARE_CLASSIC_CLONES` | Fudan's and unbranded Classic cards | |
| `DFC_ENABLE_MIFARE_GEN1A` | Gen 1a magic Classic | |
| `DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES` | Copies of Ultralight C and EV1 | |

The last four are for cards that are not NXP's. Without them a build does what NXP's
cards do and nothing else. A credential file or option that asks for more is refused as
unsupported, never treated as a genuine card. The codecs still read and write such a
file. `dfc_mifare_behaviors` in `src/dfc_mifare_file.h` lists the marks a build can
follow. The first two add to Classic or Mini and the third to Ultralight C or EV1, so
each needs one of those. The test suite replays all recordings with the four switched on,
and once more without them, where every clone must be turned away.

The MIFARE switches are off by default. Any combination with at least one card
builds, and no switch turns on another card. `src/dfc_build_config.h` derives the
shared parts, and `CMakeLists.txt` compiles only the sources a build needs. The
CI job `feature-gates` builds each card alone and all of them together.

## Where things are

| Part | Files | Used by |
| --- | --- | --- |
| Public interface | `src/dfc_mifare.[ch]`, `ffi/dfc_ffi_mifare.[ch]` | All MIFARE cards |
| Type A frames, anticollision, halt | `src/dfc_type_a.[ch]` | All MIFARE cards |
| Classic engine | `src/dfc_mfc.[ch]`, `src/dfc_crypto1.[ch]` | Classic, Mini, Plus level 1, Ultimate Magic Card |
| Ultralight engine | `src/dfc_mfu.[ch]` | All four Ultralight cards |
| Plus | `src/dfc_mfp.[ch]`, `src/dfc_iso_dep_card.[ch]` | Plus |
| Ultimate Magic Card | `src/dfc_gen4.[ch]` | That card. It runs its Classic logins on the Classic engine |
| Three-pass login | `src/dfc_challenge.[ch]` | DESFire, Ultralight C and AES, Plus |
| AES session key and MAC | `src/dfc_aes_session.[ch]` | DESFire EV2, Ultralight AES, Plus |
| CRC, wipe, compare, random | `src/dfc_base.[ch]` | Everything |

Crypto1 is here rather than in tiny-crypto-c, which does not have it.

DESFire and Plus share the ISO-DEP block helpers in `src/dfc_iso_dep.h` but not
the block state. DESFire's state is tied to its credential and response buffers,
so Plus keeps a small one of its own. Its block rules are the ones measured on
DESFire EV3. A rule changed in one place needs checking in the other.

## Evidence

`tests/test_dfc_mifare_replay.c` sends every recorded reader frame to the emulated
card and compares each reply, parity included. Each family's
`replay/sessions.txt` gives the starting state and order. A recording that is not
listed fails the test, and one that cannot be replayed is listed with its reason.
Reply
width is compared too: the recorder stores a short reply as an octet, but its
duration separates four bits from eight.

MIFARE Plus has no capture of our own yet. It is checked against the examples in
NXP AN12706, transcribed in [its vector directory](../tests/vectors/plus/README.md).

See the [hardware evidence](mifare-family-hardware-evidence.md) for specimens and
the [capture checklist](mifare-capture-checklist.md) for what is still needed.

## Not measured

| Card | Behavior that rests on a datasheet or an assumption |
| --- | --- |
| Classic | 4K, including the 16-block sectors; seven-byte UIDs |
| Mini | Writes and value commands |
| Ultralight | Writes, OTP and lock bits |
| Ultralight C | The exact moment written settings take effect |
| Ultralight EV1 | The torn-counter flag value (`00` is used); when written AUTH0 and PROT take effect |
| Ultralight AES | A correct login at exactly the failure limit; the step by which a success lowers the count; the end of the session MAC counter. Login with the OriginalityKey is refused |
| Plus, all levels | Default ATS, block chaining, PPS and retries |
| Plus level 0 | Personalization outside the AN12706 examples; whether level 2 may be skipped |
| Plus level 1 | The switch to level 3 writing `0F` to octet 5 of each trailer |
| Plus level 3 | Status codes; a refusal ending the session; following login; access without a reply MAC; value commands; trailer writes; key changes; the three-block limit |
