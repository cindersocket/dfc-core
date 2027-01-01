# DESFire EV2 4K, UID 04456E02861690

    origin: physical-card
    capture-batch: ev2-4k-20261229-08
    capture-status: provisional

Proxmark3 captured 171 activations, 7,404 frames and 2,646 APDU exchanges on
December 29, 2026. Follow [acquisition order](inventory.csv). The
[full transcript](../hardware_physical_ev2_4k_04456e_full.vec) includes
the initial selection, partial version request, field changes and resets.
Each TSV retains frame direction, timing, bit count and bytes including CRC
where present. The 60 waiting-time extension frames remain in the traces
and exports. [SHA-256](SHA256SUMS) covers both forms of every session.

The directory was initially empty. Hardware and software version bytes
were 04010112001805 and 04010102011805. All changes used a disposable
test application with wire AID 560801. Authenticated cleanup used the
assigned zero factory key. The [last format](limit-format.tsv) ended
with no applications and 001400 free, 5,120 bytes in little-endian order.

## Findings

* Allocation and reuse. In this sequence FreeMemory stayed at 832 bytes
  after authenticated application deletion. Recreating the application
  left 768. A 512-byte standard file succeeded after 4096 and 1024 failed.
  Formatting restored 5120. With a fresh application, a standard file
  of 4993 bytes failed with 910E and 4992 succeeded. The backup file
  pair was 2497 and 2496. Both accepted sizes left zero reported free.
* Transactions. The mixed sessions include standard, backup, value, linear
  and cyclic files. Compare the paired-empty and paired-one sessions.
  After staging a backup write, reading the empty linear file returned
  91BE, commit returned 910C and the old bytes remained. With one record,
  the read and commit succeeded. A read beyond the backup file or from
  a missing file also preceded 910C. Successful reads preceded 9100.
* Linear and cyclic files both accepted 620, 160, 155 and 150 records at
  widths 8, 31, 32 and 33 respectively. Each next larger count failed.
  In records-c1-31, GetFileSettings interrupted a chained read with 91CA.
  The other multi-frame record reads include their continuations.
* Chaining. The chain series uses 16 payload lengths per file type, from
  47 through 257 bytes. A field drop after one or two write fragments
  left 47 or 101 bytes in the standard file. After the same interruption
  the backup file retained the previous committed bytes.
* NFC Type 4. The ndef series varies text length from 1 to 500 bytes.
  The limit series fills the 512-byte file with two length bytes and
  a 510-byte NDEF message. ISO reads at offset 511 with length 2 returned
  one byte and 9000. Offset 512 returned 6700. Both overrun writes
  returned 6700 and the full file was unchanged. Fresh-field reads
  cover zero length, partial replacement, completed data with zero
  length and publication. These are card exchanges only.

The identity excerpt masks manufacturing fields for replay. The original
bytes remain in the full transcript. Identity and originality follow the
existing replay format. The other excerpts and full transcript are
capture-only pending emulator qualification. No emulator runs were made.
