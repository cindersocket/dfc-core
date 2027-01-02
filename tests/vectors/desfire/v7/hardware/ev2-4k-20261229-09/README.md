# DESFire EV2 4K, value and record operations through storage exhaustion

    origin: physical-card
    capture-batch: ev2-4k-20261229-09
    capture-status: provisional

Continue [batch 08](../ev2-4k-20261229-08/README.md) on 04456E02861690.
Proxmark3 recorded 190 activations, 8,990 frames and 3,367 APDU exchanges
on December 29, 2026. The [inventory](inventory.csv) gives acquisition order.
The [full transcript](../hardware_physical_ev2_4k_04456e_more_full.vec)
and 19 excerpts are capture-only pending emulator qualification. Excerpts
omit the initial identity reads where indicated by their starting command.
The [checksums](SHA256SUMS) cover 190 raw traces and 190 TSV exports.
The radio files include 36 waiting-time extension frames.

## Reversible operations

* Sessions 1–33. Value file flags 00 and 02 returned 919D for limited
  credit. Flags 01 and 03 accepted 10 after a committed debit of 10.
  The signed series includes zero, negative operands and both signed
  32-bit endpoints. The transfer series begins with two values of 50.
  Compare field loss, abort, reselection and commit. After the committed
  transfer, [crediting 4](transfer-07-c7.tsv) raised 40 to 44. The
  [next request for 6](transfer-08-c7.tsv) returned 91BE. Read the value
  and settings separately before commit and after the next selection.
* Sessions 34–71. Linear and cyclic files with a configured count of
  three retained three and two eight-byte records respectively after
  repeated commits. Each has 25 offset/count combinations, clear with
  field loss, abort and commit, and partial writes.
* Sessions 72–127. Compare ISO APPEND RECORD and READ RECORD with
  fresh native reads. A seven-byte append stored a trailing zero.
  The nine-byte request returned 6985. The read series includes six
  P2 values and six requested lengths for each record number 0–5.
* Sessions 128–150. The allocation comparisons delete alternate files
  or the last eight of 16, then attempt reuse with both standard and
  backup layouts. After the configuration control, the combine series
  isolates successive writes within one transaction. Full writes to
  the same record left the second marker. Disjoint writes populated
  different bytes of the same record. See [linear](combine-c1.tsv)
  and [cyclic](combine-c0.tsv) captures.

## Permanent operations

* Sessions 151–159. A committed backup and value survived disabling
  format. Authenticated format returned 911C before and after requesting
  default settings. The fixed UID was still visible.
* Sessions 160–174. With 3,104 bytes reported free, a 3,073-byte file
  failed and a 3,072-byte file succeeded. The last byte was writable.
  [FreeMemory](fill-remainder.tsv) reached zero. A one-byte file and
  another application returned 910E. Existing files still allowed
  in-place updates. Compare field loss, abort, commit and the audit
  of all 31 files.
* Sessions 175–190. Random ID reduced selection to one cascade and
  masked the UID in GetVersion. The authenticated UID matched the
  original on each new field. Access settings could still change.
  Deleting a standard file, a backup file and the large file did not
  restore space for a one-byte file. Deleting application 560801
  succeeded. [Recreation](rid-empty.tsv) returned 910E. The
  [final activation](rid-last.tsv) shows 911C for authenticated format,
  no applications, zero free bytes and key settings 0F01.

These observations apply to this card and operation order. No emulator
or client tests were run.
