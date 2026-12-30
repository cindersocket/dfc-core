# Ultralight AES idle reads and permanent configuration

    origin: physical-card
    capture-batch: 20261229-03
    capture-status: provisional

Proxmark3 recorded 339 sessions and 5,496 frames on December 29, 2026.
The [first map](resume.tsv) matches the [last map](../20261229-02/final-map.tsv)
of the preceding batch on UID 04AAD4F2F02190. Preserve that state across
the batch boundary. Follow [inventory order](inventory.csv) with a new
field per session. The [checksums](SHA256SUMS) cover 678 trace and TSV files.

## Before the permanent changes

* The [24 paired reads](intervals.csv) cover both key roles and all four
  combinations of fixed or random ID with plain or secure messaging.
  The reader kept the field on. Requested pauses were 0, 100 and 1,000 ms.
  Observed gaps run from the end of the first reply to the start of the
  next request in 13.56 MHz ticks. All 16 payload bytes matched within
  each pair. The comparison excludes CRC and any MAC. Fresh selections
  and explicit HALT recordings are separate controls.
* FAST_READ from 00 through 3B returned 242 bytes plain or 250 with
  secure messaging, including CRC. Extending through 3C yielded a short
  refusal in all 12 mode and role combinations, including public reads.
* Counter 2 advanced from 010000 to 010010 over 16 increments. Changing
  the high operand byte among 00, 01, 7F and FF gave the same increment
  of one. The secure series captured FFFFFE, overflow by two, the last
  increment, zero and overflow by one. All three counters ended at FFFFFF.

## Lock order

* The last signature block was written with its existing value before,
  during and after reversible locking. The permanent lock then refused
  another same-value write. The final 48 bytes match the initial signature.
* Page 2D changed from 00000000 to 80000000 to A0000000. Requesting E0
  returned 00 and left A0 in place. The [page 34 request](key-freeze-same-34.tsv)
  was refused while [page 30](key-freeze-same-30.tsv) accepted the same value.
* The configuration lock retained 02000010 on 29 and CC710000 on 2A.
  VCSL returned 71 before and after the refused change. The final profile
  uses fixed UID, secure messaging and read/write protection from page 10.
* After configuration lock, the data key changed from zero to the lab
  key 000102030405060708090A0B0C0D0E0F and back. Both roles authenticated
  after each change. The [final map](retained-map.tsv) matches the one
  recorded before this rotation. The UID retrieval key remained zero.

The post-selection frames include 2,383 valid CRC-bearing frames and
99 four-bit replies. There are 28 sessions ending without a recorded
reply, including HALT. No emulator replay was run.
