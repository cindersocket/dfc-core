# Ultralight AES 0454A3F2F02190 after configuration lock

    origin: physical-card
    capture-batch: 20261229-05
    capture-status: provisional

Proxmark3 recorded 240 sessions and 3,520 frames on December 29, 2026.
Continue [batch 04](../20261229-04/README.md) in [inventory order](inventory.csv)
without replacing the card. Each session starts a new field with Random ID.
Authenticated writes use secure messaging and a same-field READ 00 to
confirm the physical UID. Protection starts at page 10 hex. The initial
[map](resume.tsv) matches the preceding batch.

* All 36 user pages received individual write requests and fresh-field
  readbacks. Pages 0E, 12–13, 1A–1D and 24–25 returned four-bit 00.
  The other 27 accepted markers. Restoring those pages reproduced the
  [starting memory contents](restored-map.tsv).
* Both keys started at zero. The data key remained unchanged.
  The UID retrieval key changed to 102132435465768798A9BACBDCEDFE0F
  and back to zero. Both roles authenticated after each change.
* Counters started at 8, 0, 0. Each series includes zero, carries at
  FF and FFFF, an overflow from FFFFFE, the final increment and zero
  and one at FFFFFF. Each update has an independent three-counter read.
  Both roles received secure responses for zero at maximum and four-bit
  04 for one at maximum. All three counters stayed at FFFFFF.
* Signature writes repeated only the original last four bytes. The card
  accepted them before reversible locking and after reopening. It refused
  them while locked. After [permanent locking](sig-permanent.tsv), the
  card also refused repeat lock, reversible lock and open with four-bit 00.
  Both roles read the original 48 bytes throughout. Public reads returned
  48 zero bytes. The [last map](terminal-map.tsv) preserves the original
  page contents and signature.

[SHA-256 checksums](SHA256SUMS) cover all 480 raw and TSV files.
All 2,057 CRC-bearing frames after selection passed CRC-A. There were
14 short 00 and nine short 04 replies. No session ended without a reply.
