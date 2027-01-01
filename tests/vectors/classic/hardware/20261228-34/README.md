# Fudan Gen 1a Classic 1K, static nonce, destructive and backdoor captures

    origin: physical-card
    capture-batch: 20261228-34
    capture-status: verified

## Specimen and recorder

Proxmark3 RDV4 identified a Fudan based MIFARE Classic 1K with Gen 1a magic capability. UID `5221C703`, ATQA `04 00` on the wire (PM3 displays `00 04`), SAK `08`, static nonce `009080A2`, and manufacturer block `5221C703B70804006263646566676869`. The nonstandard bytes after the header spell `bcdefghi` and were preserved in the baseline. All 16 sector trailers initially contained keys A/B `FFFFFFFFFFFF` and `FF 07 80 69`; other blocks were zero. `baseline-magic.bin` and the independently authenticated `hf-mf-5221C703-dump-capture34.bin` match exactly. The 192-byte key file contains both keys for every sector.

Recorder: PM3 client and RDV4 bootrom/OS `Iceman/master/v4.23346-2603-g029c9b02d-suspect`, built 2026-12-28; FPGA HF image dated 2026-12-23. The full `hw version` output and command transcripts are retained in `pm3-logs/`. Commands generated for the long batches are also in `*.commands`, with their PM3 output in matching `*.log` files. All writes below were made to this disposable specimen.

## Wire evidence

The batch has **266 binary RF traces, 3,531 frames, and 1,073 short frames**. Each `.trace` has a matching `.tsv`; `FRAME_COUNTS.tsv` records per-session counts and `ONE_BYTE_TIMING.tsv` records the timing distribution. Bit lengths were classified from the PM3 binary trace's recorded RF duration: reader 7-bit frames last 992 or 1056 ticks, reader 8-bit frames 1248 or 1312 ticks, and tag 4-bit ACK/NAK frames 576 or 640 ticks. Full-byte frames use eight bits per byte. Thus the ACK/NAK rows are recorded as **4 bits**, including encrypted ciphertext values other than `0A` and `05`. The duration-to-bit interpretation uses this recorder's demodulated timing; no separate oscilloscope capture was made. Every frame was checked for complete binary framing, timing order, and a recognized short duration before export.

The `raw-*` and `backdoor-*` sessions made with consecutive `hf 14a raw` calls retain the complete selection, authentication or unlock, command, response, and follow-up flow. PM3 helpers can reset their trace buffer before a final operation. `ndef-format-final-operation.trace`, `ndef-write-final-operation.trace`, and the NDEF read traces therefore represent the last helper operation, while the full application state is preserved in the 1,024-byte image snapshots and PM3 logs. Likewise, `value-set100-readback.trace` must be interpreted with its PM3 transcript and subsequent raw value sessions.

For access control, key rotation, block-zero denial, and Gen 1a behavior, **the `raw-*` sessions are the primary tag evidence**. PM3's `--crypto1` shortcut constructs the reader authentication exchange, then each `hf 14a raw` call sends the named command over RF; the `.trace` retains the tag's actual ciphertext and four-bit replies. Helper-driven sessions remain as comparison points, not the basis for claims about a helper error or guard.

## Classic and Crypto1 behavior

Factory Key A and B authenticate and read blocks 0 and 4. A wrong key fails authentication; an unauthenticated READ returns a short `05`. Two independent authentication attempts return the identical nonce `009080A2`. `raw-auth-read-block04.trace` contains a complete authenticated READ. `crypto1-halt-reqa-wupa-reselect.trace` shows an authenticated READ, HALT, ignored REQA, accepted WUPA, and new SELECT. PM3 decrypts the tag response to raw authenticated block 0 WRITE as `05` under both keys, and a raw READ confirms unchanged content. The PM3 `wrbl --force` helper agrees. The Gen 1a backdoor acknowledges the same-data write and the subsequent ordinary read confirms unchanged content.

In `raw-keys-*`, sector 1 Key A was changed to `A0A1A2A3A4A5` and Key B to `B0B1B2B3B4B5` under factory access bits. Both old keys then failed, both new keys worked, the normal trailer READ masked Key A, and the magic READ returned the actual key bytes. A later normal trailer write restored factory keys. The full baseline was checked byte for byte before NDEF formatting.

The raw value sessions include the operation itself, rather than only a PM3 readback. Block 4 was set to 100, incremented by 10 and transferred to 110, then decremented by 3 and transferred to 107. RESTORE required its four-byte second phase; omitting that phase made the following TRANSFER fail, while including it copied 107 to block 5. INCREMENT without TRANSFER left block 4 at 107 after RF reset. TRANSFER without pending data returned a short `05`. INCREMENT on a non-value block returned `05`; a bad second-phase CRC returned `01`. Blocks 4 and 5 were restored to zero.

## Access control and invalid trailers

A valid `33 CD 2C` trailer was written into sector 1 using raw backdoor packets. It allowed reads, denied block 5 writes with either key and its INCREMENT, denied block 6 write with Key A while allowing it with Key B, and denied trailer rewrites with either key. The trace set includes denied commands, allowed controls, readbacks, magic inspection, magic repair, and a final normal read. The earlier unforced write was stopped by the PM3 client guard, as recorded in `acl.log`; its subsequent factory-condition probes were excluded from the verified RF trace set.

Invalid trailer complements were then written through the backdoor and repaired one at a time:

| Sector | Access bytes | Normal Key A/B behavior | Backdoor result |
| --- | --- | --- | --- |
| 1 | `00 00 00` | READ and WRITE denied under A/B | Read and repaired |
| 2 | `FE 07 80` | READ and WRITE denied | Read and repaired |
| 3 | `FF 06 80` | READ and WRITE denied | Read and repaired |
| 4 | `FF 07 81` | READ and WRITE denied | Read and repaired |
| 5 | `00 00 00` | READ and WRITE denied | Read and repaired |
| 6 | `FF FF FF` | READ and WRITE denied | Read and repaired |

For sectors 1–6, each pattern has separate `raw-invalid-*` sessions for backdoor WRITE and READ, authenticated A/B READ and WRITE, authenticated trailer READ, backdoor repair, and authenticated recovery READ. For all six invalid patterns, PM3 decrypted the tag response as `05` for each of five authenticated commands while authentication itself succeeded; every repair READ returned the original zero data. Earlier helper-driven traces are retained as independent controls. The normal failure is a correctly authenticated command denied under malformed access bits, not a key-authentication failure.

## Gen 1a unlock, malformed writes, and identity

The manual backdoor path is a **7-bit `40`** followed by an **8-bit `43`**, each acknowledged by a 4-bit response. `43` without `40`, an 8-bit `40`, and a wrong second step were probed. An unlocked READ can repeat across blocks without Crypto1; HALT ends that exchange. A complete raw backdoor WRITE to block 8 was read through both the backdoor and normal authentication, then restored.

The isolated payload-size matrix is material to this specimen. After an acknowledged backdoor `A0 08`, a valid CRC on only eight data bytes produced a 4-bit ACK and stored `0011223344556677B5D3` followed by six zero bytes. Fifteen data bytes plus valid CRC stored the fifteen bytes and the **first CRC byte** (`35`) as byte 16. A four-byte frame that looked like `READ 08` plus CRC was likewise accepted as WRITE data and stored `30084A24` followed by zeros. The backdoor treats the next received frame as data, even if it looks like another command. Sixteen data bytes with valid CRC wrote the intended block. Sixteen bytes without CRC, sixteen with bad CRC, and seventeen bytes with valid CRC did not alter the block. These cases were isolated with RF field release, an immediate backdoor read, repair, and second read. Earlier exploratory commands that left the RF field on were removed from the verified trace set.

The backdoor address wraps within the 1K image: reads of block 64 returned block 0, and reads of 127 and 255 returned block 63. A backdoor WRITE to block 68 changed block 4; magic and normal reads confirmed the data, then block 4 was repaired. In contrast, an authenticated normal READ of block 64 returned a short denial.

Changing the UID to `11223344` through `csetuid` worked; anticollision and an authenticated manufacturer-block read reflected the new UID, after which the original block was restored. Writing an invalid BCC (`00` rather than `B7`) made PM3's high-level reader abort. A raw anticollision exchange exposed the invalid BCC and raw SELECT still returned SAK `08`; the backdoor then repaired it. Attempts to change SAK/ATQA bytes to `18 02 00`, both through `csetuid` and a direct magic block write, were acknowledged or reported by the client but **did not persist** on readback. Those are negative device-specific observations, not a 4K capability claim.

## Application mode and final state

The blank card had no readable MAD. PM3 NDEF formatting produced MAD v1 with AID `E103` in sectors 1–15. A deliberately malformed text TLV with an overlong record length included the terminator in PM3's parsed payload; a corrected `0309D101055402656E6869FE` TLV parsed as UTF-8 `en, hi`. The formatted and populated 1,024-byte images are retained. The `raw-mad-*` and `raw-ndef-*` traces show authenticated MAD and text-block bytes, a rejected old key, and a successful factory-key read after restoration. The two `ndef-image-backdoor-*` traces retain the full 64-block RF load sequences. `hf mf cload` restored the original full image.

`final-magic.bin`, `final-auth.bin`, `final-after-interrupted-write.bin`, `final-after-raw-matrix.bin`, `final-auth-after-raw-matrix.bin`, and `final-after-raw-ndef.bin` each match `baseline-magic.bin` **byte for byte**. Final `hf mf info` still reports UID `5221C703`, ATQA `00 04`, SAK `08`, Gen 1a capability, static nonce `009080A2`, and factory keys. No AES or 3DES command set applies to this Classic Crypto1 specimen. This batch contains capture evidence only; replay integration is being handled separately.
