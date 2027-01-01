# Ultralight AES 04B951F2F02190, permanent locks under plain Random ID

    origin: physical-card
    capture-batch: 20261229-07
    capture-status: provisional

Proxmark3 recorded 789 sessions and 11,414 frames on December 29, 2026.
Continue [batch 06](../20261229-06/README.md) in [inventory order](inventory.csv)
with a fresh field per session. The [starting map](resume.tsv) and signature
matched that batch. Random ID, plain messaging, write protection from 10
hex and page 2D value 20000000 persisted. Authenticated writes include
a same-field check of the full UID.

* 1–239. The UID retrieval role wrote markers on pages 04–0F and received
  00 on 10–27. The data role wrote distinct markers on all 36 pages.
  Public reads followed each request. All three roles have READ and
  single-page FAST_READ at all 60 addresses, including rollover, plus
  a full read and signature. Clearing the markers restored the initial map.
* 240–365. Each increment has a fresh read of all counters. The series
  covers zero, carries at FF and FFFF, crossing 7FFFFF, overflow from
  FFFFFE and the last increment to FFFFFF. At maximum, the data role got
  0A for zero and 04 for one. The UID role got 00 for both on counter 2.
* 366–439. Each write requested one OTP bit, alternating roles from
  the data role. Every bit accumulated in the fresh readback. Zero writes
  after each completed byte returned 0A and retained the set bits.
* 440–624. Each static, dynamic and group lock was set separately with
  a fresh full map. All 36 user pages retain page-specific markers.
  Clearing the OTP page and those 36 pages after locking returned 00.
  Zero writes to the lock fields returned 0A but retained FFFF in the
  static lock bytes and FF0F3F00 on page 28.
* 625–749. Each of 12 signature blocks received only its original bytes.
  All returned 0A initially and after reopening, and 00 under temporary
  and permanent locks. Each attempt has a complete authenticated readback.
* 750–789. Both keys rotated independently and returned to zero, with
  both roles recorded after each change. The [final map](final-map.tsv)
  includes the original signature. [Counters](end-0z-counts.tsv) stayed full.

Six wake captures end at reader anticollision after HALT and WUPA with
a recorded tag response. The exports preserve 280 four-bit 0A, 110
four-bit 00 and eight four-bit 04 replies. All 6,258 CRC-bearing frames
in the command sequences before the separate wake exchanges passed CRC-A.
[Checksums](SHA256SUMS) cover 1,578 raw traces and TSV exports combined.
