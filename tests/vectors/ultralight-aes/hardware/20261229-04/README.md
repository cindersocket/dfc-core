# Ultralight AES 0454A3F2F02190, Random ID and data-key-first locking

    origin: physical-card
    capture-batch: 20261229-04
    capture-status: provisional

Proxmark3 recorded 1,126 sessions and 16,731 frames on December 29, 2026.
Follow the [inventory](inventory.csv) in acquisition order. Each trace
starts a new field. The [checksums](SHA256SUMS) cover 2,252 trace and TSV
files. The [factory map](base.tsv) and [identity](identity.tsv) preceded
all changes. Both assigned keys were zero and worked. Version was
0004030104000F03. Wire ATQA was 4400 in 666 fixed-UID sessions and 0400
in 460 Random ID sessions. Final SAK was 00.

## Reversible profiles

* Sessions 1–46 include the [18 wake-up comparisons](wake.csv). In plain
  and secure modes, the activation UID stayed the same after HALT and
  WUPA in a held field. It changed after the next field reset in all
  18 pairs. Each comparison ends at anticollision after wake-up.
* Sessions 47–732 mark all 36 user pages and move AUTH0 through every
  page from 04 to 28 inclusive. The [222 comparisons](boundaries.csv)
  show payloads without CRC or MAC, or the single stored 00 for a
  four-bit refusal. Mode 0 was fixed and plain. Mode 3 used Random ID
  and secure messaging after login. Roles active, 1z and 0z denote
  public, UID retrieval and data access. All 74 settings per role
  refused READ at AUTH0 and FAST_READ crossing it for active and 1z.
  Both reads succeeded with 0z. The original map was restored.
* Sessions 733–770 set AUTH_LIM to 1, 2, 3 and back to zero with both
  profiles. Both roles authenticated successfully at each setting.
  These captures establish configuration and successful operation only.
  They do not establish the failed-login threshold.

## Permanent changes

* Sessions 771–847 pair eight successive OTP additions with counter 0
  increments in separate field sessions. Each pair has a readback
  between the two updates and another after the increment. The locked
  OTP value was 000000FF. Static locks ended at 0F40 and page 28 at
  62043F00. The series includes setting a page lock before its group
  lock, setting both together and freezing a group with clear bits.
* Sessions 848–1050 compare public fixed-UID writes and authenticated
  Random ID writes under secure messaging. Both sweeps refused pages
  0E, 12–13, 1A–1D and 24–25. The remaining 27 accepted markers and
  were restored. All page addresses here are hexadecimal.
* Sessions 1051–1078 locked the data key first. Page 2D progressed from
  00000000 to 40000000 to 60000000. The [request for both locks](lock-both.tsv)
  returned 00. The UID retrieval key remained writable. It was changed
  to the lab value 102132435465768798A9BACBDCEDFE0F and restored to zero.
  Both roles authenticated after each update. Compare the [opposite
  key order](../20261229-03/README.md).
* Sessions 1079–1126 locked Random ID, secure messaging and read/write
  protection from page 10. The card refused both [changing the routing
  identifier](request-vctid.tsv) and [requesting fixed UID](request-fixed.tsv).
  The [final map](final-map.tsv) shows pages 29/2A at 03000010/CC270300,
  VCTID 27, AUTH_LIM 3 and counters 8, 0, 0. The signature matches the
  original readback. No signature changes were made.

The TSV records four bits for 288 short 0A and 348 short 00 replies.
All 6,591 CRC-bearing frames in the command sequences after selection
passed CRC-A, excluding the separate wake-up sequences. In 25 sessions
the last reader frame has no recorded reply. Earlier refusals can
affect later commands in a session. No emulator tests were run.
