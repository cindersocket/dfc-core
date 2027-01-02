# Disposable USCUID-UL variant 2 with Ultralight C authentication

    origin: physical-card
    capture-batch: 20261228-28
    capture-status: verified

UID 048A2A6AE3C480, ATQA wire bytes 4400, SAK 00. Captured on
28 December 2026 with Proxmark3 RDV4, client and firmware
029c9b02d6d71fd0ec0e506289f33fa95dfe744a. PM3 identified the chip as
"USCUID-UL with ULC authentication, variant 2", vendor unknown. Treat its
behavior separately from NXP MF0ICU2. This is the one disposable factory
sample supplied by the operator, with existing page-04 data 02000010.

[Inventory](inventory.csv) lists 217 sessions in capture order, 3,154 frames.
Every session has its original PM3 `.trace` and a matching `.tsv`. All 434
binary and text hashes are in [SHA256SUMS](SHA256SUMS). The TSV contains the
stored byte length, except for seven-bit REQA and WUPA. The separate
[short-reply export](analysis/short-replies.tsv) gives measured bit lengths for every
ACK and NAK. Silence means no tag frame was
recorded in that reader window. Inspect adjacent frames before inferring
which command got a reply. The original captures have not been edited.

## RF bit-length evidence

The PM3 binary trace stores a padded byte and RF start and end ticks for
each short reply. Its ISO 14443-A Manchester decoder in firmware commit
029c9b02d6d71fd0ec0e506289f33fa95dfe744a timestamps the last data
bit. At 16 carrier ticks per decoder tick, a four-bit reply ending in 1
has duration 576 carrier ticks, while one ending in 0 has duration 640.
An eight-bit reply would require at least 1,088 ticks. All 118 recorded
one-byte tag replies fit the four-bit durations exactly. The 74 `0A`
replies measure 576 ticks. The 43 `00` and one `01` replies measure 640.
The fresh [NAK](rf-short-nak.tsv) and [ACK](rf-short-ack.tsv) controls
repeat those durations, and [the full READ control](rf-full-control.tsv)
separates short-frame timing from an ordinary response. These bit lengths
come from the PM3's RF demodulator timestamps. No second instrument was used.

## Baseline and reversible stages

- `map-start`, `read-*`, `ranges`, `authentication` and `partial-select`
  capture the page map, rollover, both cascade levels, 3DES authentication,
  HALT and unsupported commands. Pages 04–06 contain existing bytes. This
  initial content was retained through reversible writes.
- `err-*` and `auth-*` cover bad lengths, CRC, addresses, unsupported
  opcodes and recovery. `compat-interrupted` captures the first ACK followed
  by an unrelated READ. `compat-completed` captures both ACKs and its
  four-byte result. Page 04 was restored to 02000010.
- `auth0-03-*` protects OTP and the user region. `auth1-*` covers write-only
  protection. Both configuration bytes returned to 30 and 00. Plain and
  authenticated behavior are separate sessions.
- `counter-*` covers zero before initialization, initialization at FFF0,
  zero below maximum, an increment, an operand with ignored upper bytes,
  RF reset, FFFE, FFFF, zero at FFFF and positive overflow. The latter
  returned short 00 and retained FFFF. Zero at FFFF returned 0A. This
  differs from the prior NXP specimen's zero-at-maximum observation.
- `key-test-*` changes all four pages to reader-order key
  000102030405060708090A0B0C0D0E0F. `auth-test` succeeds. Four subsequent
  writes restore the default 49454D4B41455242214E4143554F5946, and
  `auth-default` succeeds. Card storage reverses each eight-byte component.

## Irreversible stages and variant checks

- `otp-*` sets bits 0 and 2 on page 03. The attempted clear returns ACK
  with the bits still set.
- `lock-static-*` captures page-level locks for OTP and pages 04, 08, 09,
  0A and 0F. `locked-static-write-*` records refusals. `block-static-*`
  sets the three block-lock bits. `lock-high-*` captures six high page
  groups with immediate refused writes. `block-high-*` applies each bit of
  the second high-lock byte and reads back the result. The low four bits
  set. Attempts to set upper bits in that sequence did not change readback.
  `frozen-high` then set additional first-byte bits while retaining the
  second byte at 0F. The precise lock interaction should be derived from
  these recorded frames, not the operation names.
- `flow-*` records interrupted, restarted and invalid confirmation flows
  after locking. `locked-*` checks affected pages. `keyfail-*` contains
  zero, page-order and wrong 3DES keys. The correct default key still
  authenticates.
- `nonce-00` through `nonce-63` contain 64 encrypted challenge responses.
  There were 63 distinct responses and one repeated value. This is a
  sample, without a claim about the chip's full random generator.
- `parity-byte-*` changes only a DES parity bit. The original reader key
  still works. `effective-byte-*` changes an effective bit, rejects the
  old key and accepts the corresponding adjusted key. The original stored
  byte and key were restored.
- `des-degenerate-*` writes an equal-half 3DES key
  0123456789ABCDEF0123456789ABCDEF. It authenticates successfully and
  behaves as a DES-equivalent fixture. `des-default-*` restores the two
  original halves and reauthenticates. This tag has no AES command.

## Final state and validation

The final static locks were 1F87, OTP 05000000, high locks FF0F,
counter FFFF, AUTH0 30 and AUTH1 00. The original key works. Page 04
remains 02000010. `final-verified` precedes the equal-half key test, while
`des-default-auth` confirms the restored default key afterward. The
irreversible lock and counter state remains on this tag.

Run `python3 tests/vectors/ultralight-c/hardware/20261228-28/verify.py` to
check all hashes, raw-to-TSV rows, UID, CRC-A and short-frame timing. Run
`python3 tests/vectors/ultralight-c/hardware/20261228-28/verify_crypto.py`
with OpenSSL to verify nine complete handshakes, including the equal-half
key. Both checks passed. The 64-challenge sample had 63 distinct ciphertexts.
The shared `tests/check_ultralight_c_captures.py` also covers this batch and
passed. Client and tag replay are being handled separately. Another
specimen's lock outcome and RF tearing remain open physical evidence.
