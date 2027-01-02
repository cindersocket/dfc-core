# FM11RF08S 0590 raw hardware capture, 2026-12-28

## Provenance and card

- Physical factory test card presented to a Proxmark3 RDV4 over USB CDC at `/dev/cu.usbmodem1101`; Iceman client and firmware `v4.23346-2603-g029c9b02d-suspect`.
- UID `54 77 CD 08`; ATQA `04 00` on wire (PM3 prints `00 04`); SAK `08`. `hf mf info` identified Fudan FM11RF08S 0590, weak PRNG, static encrypted nonce, and backdoor key `A396EFA4E24F`. It did not identify the card as a Gen1a magic tag.
- Initially all 16 normal sectors had keys `FFFFFFFFFFFF` and access bytes `FF078069`. `baseline-auth.bin/json` and `baseline-keys.bin` record that state. The other recovered keys and nonce observations are in the `hf-mf-5477CD08-*capture35*` files and PM3 session logs.
- The user authorized irreversible tests on this disposable card. This batch contains only physical observations, not fabricated expected tag replies. Another worker handles code and replay integration.

## Wire evidence

Each `.trace` is a PM3 binary RF trace of one raw command sequence; the matching `.tsv` preserves timestamps, direction, **measured bit length**, and the on-wire bytes. `raw-*.commands` and `raw-*.log` record command input and PM3 decoded replies. Authentication and later Crypto1 traffic are encrypted in the RF trace; the PM3 log shows decoded replies. Do not substitute the decoded `04` for the encrypted RF bytes when replaying the wire exchange.

Local home directory names in command and diagnostic text were replaced with `/Users/OPERATOR`. RF traces, card dumps, and nonce data were not altered by that redaction.

`FRAME_COUNTS.tsv` gives per-trace frame totals. The **738 traces contain 8,976 frames**. One-byte reader wakeup frames measured **7 bits at 992 or 1056 ticks**; one-byte tag ACK/NAK frames measured **4 bits at 576 or 640 ticks**. The trace parser rejects unknown one-byte timings. `ONE_BYTE_TIMING.tsv` has the counts. A missing tag frame means no reply, not a byte `00`.

## Baseline and backdoor profile

- Normal factory Key A and B read the 1K user blocks. Sector 32 authentication uses separate recovered A/B keys; its blocks `80`-`82` deny ordinary reads and writes with a four-bit `04`, while its trailer block `83` can be read. The backdoor key authenticates with `64 00` and reads all normal blocks and hidden blocks `80`-`87`.
- `hidden-baseline-80-87.bin/tsv` records the eight hidden blocks. `80` is `A55A3CC33CF000000000000000040888`, `83` is `00000000000000F0FF0F000000000000`, and the other six are zero.
- The complete backdoor read address sweep covers `40`-`FF`: exactly `80`-`87` return 16-byte data; every other address in that interval returns a four-bit `04`. The complete backdoor first-stage WRITE (`A0`) sweep over `40`-`FF` returns a four-bit `04` for every address, including all eight hidden blocks and bogus blocks.
- Hidden/bogus write attempts include correctly sized payloads, short payload, bad CRC, and an oversize payload under backdoor and normal sector-32 credentials. Every hidden write was refused at the `A0` command stage. Sending a data frame anyway did not mutate the card. `hidden-after-write-attempts.bin` and `final-backdoor-hidden.bin` equal the hidden baseline byte for byte. This card supplies **positive hidden READ** and **negative hidden WRITE** vectors; it does not supply an accepted hidden WRITE vector.
- The backdoor credential also reads normal sectors despite their invalid access bits, but `A0` under that credential is denied. It is a read bypass in these observations, not a general write bypass.

## Ordinary command and flow vectors

- Raw Key A and B authentication, nested authentication, wrong-key failure and recovery, cross-sector read denial, normal block write and readback, Key A/B rotation and restoration, and static encrypted nonce observations.
- `raw-misc-lifecycle-*` records HALT, an ignored seven-bit REQA, an accepted seven-bit WUPA, anticollision, SELECT, and a four-bit `04` on an unauthenticated READ. Authenticated block 0 READ succeeds; its WRITE command is denied under both a normal sector key and the backdoor credential. Bogus block `FF` READ and WRITE are denied under the backdoor credential.
- Malformed READ and WRITE command lengths, missing CRC, bad CRC, unknown opcode, and reserved opcode were sent under normal authentication. Bad CRC produced a four-bit `05`; valid-CRC reserved opcode and denied block 0 WRITE produced `04`; other malformed cases produced no reply. In `raw-recovery-*`, a valid READ in the same Crypto1 session after each failure produced no reply. A fresh sector-1 authentication and READ succeeded. This records the observed session break without assuming whether the tag or recorder discarded the session.
- A scratch block 4 full 16-byte WRITE gets both ACKs and persists; it was restored. Malformed second frames (short, oversize, omitted CRC, bad CRC, and command-shaped payload) produce no reply and do not change the block. These are separate from first-stage access denials.
- Value block increment, decrement, restore, and transfer successes and failures are in `raw-value-*`. The scratch blocks were restored.
- `pre-destructive-auth.bin/json` equals `baseline-auth.bin/json` before the irreversible access tests.

## Irreversible sector access tests

Sector 3 trailer block `0F` was programmed with `33CD2C69`. Key A and B reads still work. Block `0D` write is denied for both keys, and its increment under A is denied. Block `0E` write under A is denied and under B succeeds; the test pattern was read back and then restored to zero. Trailer rewrite under either normal key or the backdoor key is denied. The raw traces are `raw-locked-s3-*`.

Five separate sectors were programmed with malformed access bytes. Each trailer WRITE received both ACKs; fresh normal A/B auth ACKed, then normal READ and WRITE commands returned four-bit `04`. Backdoor READ retrieved the exact stored trailer, and backdoor WRITE command returned `04`:

| Sector | Trailer block | Stored access bytes |
| --- | --- | --- |
| 4 | `13` | `FE078069` |
| 5 | `17` | `FF068069` |
| 6 | `1B` | `FF078169` |
| 7 | `1F` | `00000069` |
| 8 | `23` | `FFFFFF69` |

`raw-invalid-*` contains before, write, normal after, and backdoor after sessions for each sector. `final-backdoor-normal-masked.bin` is a final raw backdoor read of blocks `00`-`3F`. The backdoor read masks sector key fields with zeros, so compare only data blocks and trailer access bytes against the authenticated baseline. Those comparisons found only the six intended trailer changes, and the final hidden image matches its baseline.

`final-info-hw-version.txt` confirms that after these tests the card still identifies as FM11RF08S 0590 with UID `5477CD08`, SAK `08`, the same backdoor key, and static encrypted nonce behavior.

## Limits

- This one specimen refused hidden WRITE before the payload phase. An accepted hidden sector write, if some other variant supports it, still needs a separate physical capture.
- The five malformed trailers are deliberately irreversible with the observed commands. Sectors 4-8 no longer permit ordinary data access. Their values remain readable through the backdoor credential.
- PM3 decoded logs and authenticated dump files supplement, but do not replace, the `.trace` files as RF evidence.
