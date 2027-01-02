# Ultralight AES 04B951F2F02190, both keys writable after locking

    origin: physical-card
    capture-batch: 20261229-06
    capture-status: provisional

Proxmark3 recorded 1,727 sessions and 28,502 frames on December 29, 2026.
Use [inventory order](inventory.csv) and start a fresh field per session.
The [version](identify.tsv) was 0004030104000F03. Both factory keys were
zero and worked. Compare the [initial map](factory-map.tsv) and
[original signature and counters](factory-public.tsv) with the final reads.
The reader checked the real UID in the same field before writes.

## Reversible captures

* Sessions 1–691 cover setup and 74 read/write protection profiles.
  Markers distinguished all 36 user pages. AUTH0 moved from 04 through
  28 hex in Random ID/plain and fixed ID/secure modes. All 74 resets
  reproduced the marked map. The [222 comparisons](boundaries.csv)
  complement modes 0 and 3 in [batch 04](../20261229-04/README.md).
  Public and UID retrieval reads at the boundary and FAST_READ across
  it returned four-bit 00. The data role returned page contents.
* Sessions 692–1439 cover write-only protection at the same 37 boundaries
  in all four modes. In [write-only.csv](write-only.csv), modes 0 and 2
  use fixed ID, 1 and 3 use Random ID, and 2 and 3 use secure messaging
  after authentication. Active means public, 1z means UID retrieval and
  0z means data protection. Read columns omit CRC and any MAC. Write
  columns show the short reply or MAC for an eight-byte response plus CRC.
  Blank cells indicate omitted writes outside user memory or public
  Random ID sessions where the real UID was hidden. These writes used
  existing zero bytes. Each profile has a separate full map readback.
* Sessions 1440–1558 rotate both keys under Random ID with AUTH0 at 29,
  rehearse the final profile and restore the initial map. Key pair labels
  give the data key then UID key using Z, D and U from the
  [capture plan](../../../../../docs/ultralight-aes-capture-plan.md).
  Eight role1 sessions end with unanswered commands following refusal
  of READ 29. The isolated sessions repeat reads in fresh fields.

## Permanent sequence

* Sessions 1559–1650 repeat the profile and [lock configuration](lock-config.tsv)
  before any key lock. Pages 29 and 2A retained 01000010 and 40050000.
  This selects Random ID, plain messaging and write protection from 10.
  Requests to change VCTID, UID mode, messaging and read protection
  each returned 00. Both keys could still change independently.
* Sessions 1651–1727 set [only the key block lock](block-only.tsv).
  Page 2D retained 20000000. Requests for the data lock, UID lock and
  both locks returned 00. Both roles authenticated after each key change
  and after restoration to zero. Marker writes at 0F, 10 and 27 have
  fresh readbacks and accepted changes were cleared.
* The [last map and signature](final-map.tsv) match the initial values
  outside pages 29, 2A and 2D. [All counters](final-counts.tsv) remain
  zero. Public and UID retrieval reads of counter 2 returned 00.
  No signature, OTP or user-page lock writes were made.

[Checksums](SHA256SUMS) cover 3,454 trace and TSV files. All 13,591
CRC-bearing frames after selection passed CRC-A. The exports preserve
665 four-bit 0A and 572 four-bit 00 replies.
