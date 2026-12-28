# Genuine NXP Ultralight C, broad and destructive capture

    origin: physical-card
    capture-batch: 20261228-29
    capture-status: verified

UID 04456732C27B80, ATQA wire bytes 4400, final SAK 00. Captured
28 December 2026 with Proxmark3 RDV4, client and firmware commit
029c9b02d6d71fd0ec0e506289f33fa95dfe744a. PM3 identified a genuine
NXP MF0ICU2. The physical behavior of this specimen is the evidence source;
the MF0ICU2 rev. 3.5 datasheet supplies the documented comparison.

The [ordered inventory](inventory.csv) lists 853 sessions and 12,583 frames.
Each session has an original PM3 `.trace` and a byte-exact `.tsv`. The
[SHA256SUMS](SHA256SUMS) manifest covers all 1,706 raw and exported files.
No earlier capture was altered. Every named session starts with a fresh
selection. Later commands in a session may be silent after a NAK; associate
frames using order in the TSV before assigning a response to a command.

## Baseline, application data and access modes

- `map-start`, `read-*`, `ranges`, `authentication`, `halt` and
  `partial-select` cover the 48-page memory map, manufacturer data,
  144-byte user region, configuration pages, key-page read refusals,
  out-of-range requests, rollover, both cascade levels and default-key
  authentication. Page 04 initially held 02000010, with data continuing
  into pages 05 and 06. That user image was saved and restored after
  reversible cases.
- `err-*`, `auth-*`, `flow-*` and `keyfail-*` record malformed CRC and
  lengths, unsupported operations, wrong key and byte order, interrupted
  authentication, an invalid continuation, HALT and recovery. The NXP
  specimen returned short NAKs to unsupported commands where the earlier
  USCUID variant often gave no response.
- `write-*` and `compat-*` include successful page writes, the two-stage
  compatibility write, an interruption between its stages, readback and
  restoration. `auth0-03-*` includes protected OTP. `auth1-*` covers
  write-only protection, refused plain writes and successful authenticated
  writes.
- `profile-<AUTH0>-<AUTH1>-*` covers AUTH0 03, 04, 0A, 10, 27, 28, 2A
  and 30, each with AUTH1 0 and 1. In 564 sessions it probes pages below,
  at and above the boundary, user, lock, counter, configuration, key and
  out-of-range addresses. It also compares plain and authenticated writes
  at page 10. Every profile ends with restored page 10, AUTH0 30 and
  AUTH1 00, confirmed in its `verify` session. A refusal is captured in
  its own field session so it cannot hide the next case.
- `ndef-*` covers a Type 2 capability container, empty, text, URI and
  maximum-size NDEF storage, plus an update whose final page-04 write
  makes the new length visible. Each image was checked by READ and the
  original user pages were restored. The container on OTP page 03 was
  permanent. These are tag storage vectors; phone parsing was not tested.

## Keys, counter and irreversible locks

- `key-test-*` rotates all four key pages to a known lab 3DES key, then
  `key-default-*` restores the factory key. `parity-*` changes a DES parity
  bit without losing authentication. `effective-*` changes an effective
  bit, rejects the old reader key, accepts the adjusted key and restores
  the original. `des-degenerate-*` uses identical 8-byte halves as a
  DES-equivalent fixture. `des-default-*` restores both original halves.
  This tag does not implement AES authentication.
- `counter-*` initializes at FFF0, records zero below maximum, a small
  increment, ignored upper operand bytes, RF reset, FFFE and FFFF.
  At FFFF, **both zero and positive increments returned four-bit 00**,
  preserving FFFF. The USCUID batch returned 0A for zero at maximum.
- `otp-*` adds two bits after the Type 2 container and attempts to clear
  them. `static-lock-*` covers every page lock from 03 through 0F,
  followed by refused writes and all three static block locks.
  `high-lock-*` covers the six high page groups and refused writes.
  `config-lock-*` sets the individual counter, AUTH0, AUTH1 and key locks
  before `high-block-*` sets the block locks. Subsequent same-value
  attempts to rewrite those pages are refused. `high-block-frozen` and
  `frozen-static` capture final lock behavior.
- `nonce-00` through `nonce-63` contain **64 distinct** encrypted challenge
  responses. This sample does not establish the full generator algorithm.

## Exact short-frame lengths

The [short-reply export](analysis/short-replies.tsv) lists all **645**
recorded ACK and NAK frames with RF start/end ticks. PM3 stores a padded
byte in each binary trace, while its ISO 14443-A Manchester decoder records
the last data-bit timestamp. A four-bit frame ending in 1 lasts 576 carrier
ticks. One ending in 0 lasts 640. An eight-bit frame would require at
least 1,088 ticks. All **432** `0A`, **212** `00` and one `01` replies
match the four-bit timing. Fresh [NAK](rf-short-nak.tsv),
[ACK](rf-short-ack.tsv) and [full READ](rf-full-control.tsv) controls
confirm that separation. This measurement comes from the PM3 RF
demodulator. No second RF instrument was used.

## Validation and final state

Run `python3 tests/vectors/ultralight-c/hardware/20261228-29/verify.py`
for manifest, binary-to-TSV, UID, CRC and bit-timing checks. Run
`python3 tests/vectors/ultralight-c/hardware/20261228-29/verify_crypto.py`
with OpenSSL for nine complete 3DES handshakes and nonce rotations. Both
passed, including **2,996** CRC-bearing tag frames. The shared Ultralight C
checker and replay integration are maintained separately.

[Final PM3 information](final-info.txt) reports static locks FFFF, OTP
E7101200, high locks FFFF, counter FFFF, AUTH0 30, AUTH1 00 and the
restored default key. `final-verified` contains the authenticated wire
readback. The tag cannot return to its factory state. Exact behavior under
RF tearing and across other NXP production lots remains open.
