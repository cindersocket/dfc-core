# Ultralight C field resets and write persistence

    origin: physical-card
    capture-batch: 20261229-38

Proxmark3 recorded UID 048C7F32C27B80, ATQA 4400 on the wire and SAK 00
on December 29, 2026. This is a second specimen with Ultralight C behavior.
Its production lot and authenticity were not independently established.

The [inventory](inventory.csv) orders 106 sessions and 1,346 frames.
Each session begins with a new selection. The next session reads back
the effects of a write after the field was removed. A stage-one session
ends after the tag acknowledges A0, before the reader sends data.
Completed writes end after the reply. No capture measures a power cut
during internal programming.

* On pages 04, 0F, 10 and 27, stage one alone preserved both the original
  data and a replacement written with A2. A complete compatibility write
  stored the first four payload bytes. The restored map matched the
  original across all 44 readable pages.
* The counter advanced from 00FE to 00FF to 0100. A zero increment
  preserved 0100. OTP accumulated 01000080. Writing zeros left it set.
* Static lock bytes 0080 and high lock page 02000000 survived attempted
  clearing. Pages 0F through 13 refused both A2 and A0. Pages 0E and 14
  remained writable and were restored. The final user data matches the
  initial data. No keys or authentication settings were changed.

The [checksums](SHA256SUMS) cover the original traces and TSV exports.
The 43 short 0A replies lasted 576 ticks and the ten short 00 replies
lasted 640 ticks. Both are four-bit frames. Replay has not been run.
