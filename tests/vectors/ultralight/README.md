# Original MIFARE Ultralight captures

[Batch 20261225-01](hardware/20261225-01/README.md) records a genuine NXP MF0ICU1 with a complete 16-page readout, READ rollover, boundary and unsupported-command responses, malformed CRC, and an accepted extra-byte READ. The card was preserved. Run `python3 -B tests/check_ultralight_captures.py` from the repository root to check its raw traces, TSV exports, and checksums.

Write, OTP, and static-lock transitions remain a separate physical capture gate. Every recorded short reply lasts as long as four bits; see the [hardware evidence](../../../docs/mifare-family-hardware-evidence.md).

## Replay

`tests/test_dfc_mifare_replay.c` replays the recordings of all four Ultralight types against the emulated card. Each type has a `replay/sessions.txt` beside its `hardware/` directory, giving the starting state and the order. It is assembled from the recordings and batch notes and is not itself a capture. The test fails when a recording is missing from the list.

| Entry | Meaning |
| --- | --- |
| `card <type> <uid> <atqa> <sak> [behaviour...]` | A new card with blank memory. Types are `original`, `c`, `ev1-48`, `ev1-128` and `aes`. The manufacturer pages follow from the UID. |
| `page <hex number> <octets>` | Memory known from the recordings, or changed outside them |
| `key <16 octets>` | The first login key, in the order a reader uses it |
| `version`, `signature` | What GET_VERSION and READ_SIG answer |
| `run <batch>/<session>` | Replay one recording in a new field |
| `except <batch>/<session> <frame,...> <reason>` | The same, but the answers to these frames must differ from the recording. Frames count from 0 |
| `prefix <session> <longer session>` | The recorder saved the same field session twice; the longer copy must contain this one |
| `expect <file>` | The memory must now equal this dump |
| `skip <session> <reason>` | Not replayed |

Some behaviours differ between specimens. NXP's Ultralight C refuses a command it does not have, and `ignores-unknown` marks the clones that stay silent instead. `refuses-failed-login` answers a wrong EV1 password with NAK 0, where NXP's cards stay silent. The USCUID-UL clone needs two of its own as an Ultralight C: `refuses-signature` answers READ_SIG with NAK 0, and `full-counter-takes-zero` accepts a zero step at `FFFF`. Memory carries over from one session to the next until the next card.

Where a key or protected setting was never seen, the scenario uses a placeholder and says so. A placeholder key reproduces the recorded challenge and refusal, but proves nothing about the real key.
