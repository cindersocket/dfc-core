# Ultralight AES 04AAD4F2F02190, mixed locks and protected page boundaries

    origin: physical-card
    capture-batch: 20261229-02
    capture-status: provisional

Proxmark3 captured 1,949 sessions and 30,218 frames from a disposable
Ultralight AES on December 29, 2026. The [inventory](inventory.csv) orders
sessions by acquisition. Each file begins with a fresh field. Changes
persist into the next session. The [checksums](SHA256SUMS) cover 1,949
original binary traces and their TSV exports. Wire ATQA was 4400 with
fixed UID and 0400 with Random ID. Final SAK was 00.

The [base map](base.tsv) and [identity](identity.tsv) precede all writes.
Version was 0004030104000F03. Both assigned lab keys were initially zero.
Key pages are masked on read. The PM3 AES helper may repeat reader inputs.
The recordings do not establish uniqueness of reader challenges.

## Acquisition order

| Sessions | What was recorded |
| --- | --- |
| 1–130 | Factory roles, markers on all 36 user pages, every READ start and single-page FAST_READ, plus selected ranges |
| 131–818 | 48 access profiles with distinct page data, three access states and full map restoration after each profile |
| 819–958 | Five-stage changes spanning pages 0F and 10 with a new field after each write |
| 959–1032 | Protected key updates with both roles after each change, then restoration of keys and all markers |
| 1033–1215 | Random ID counter permissions, VCTID values 00/01/7F/80/FF and one through four completed writes before reopening |
| 1216–1375 | Public NDEF capacity of 48 bytes, private lab data beginning at 10, eight protection profiles |
| 1376–1477 | Counter carries, saturation, overflow, zero at maximum and protected commands at maximum |
| 1478–1545 | Clear lab records, empty NDEF, mixed static and dynamic locks, read-only indication |
| 1546–1944 | All 36 user pages under four combinations of messaging and UID mode, with fresh reads and marker restoration |
| 1945–1949 | Both key roles, public identity, counters and final page map |

## Reading the captures

Addresses and on-card data below are hexadecimal. Modes 0 and 2 use
fixed UID, 1 and 3 use Random ID. Modes 2 and 3 use secure messaging
after authentication. The labels a or active, 1z and 0z indicate no
login, UIDRetrKey and DataProtKey respectively. Key update labels use
the Z, D, U and R lab values in the [capture plan](../../../../../docs/ultralight-aes-capture-plan.md).
Both plain and secure updates followed ZZ, DZ, DU, RU, ZU, ZZ.

* Read/write protection began at 05, 0F, 11, 27, 28, 2A, 2D, 30, 34
  and 3B. Write-only protection began at 05 and 27. Compare the
  [READ window](m0-rw-0f-a-edge.tsv) and [FAST_READ range](m0-rw-0f-a-range.tsv)
  with [data access](m0-rw-0f-0z-edge.tsv). A refused command can end
  the exchange. A later missing response in that field is not a separate
  refusal. There are 112 sessions ending with an unanswered reader frame.
* The staged records show persistence between completed writes. The
  [full public record](full-final.tsv) fits entirely in 04–0F. Compare
  [public](public-0-8c-active-public.tsv), [private](public-0-8c-active-private.tsv)
  and [authenticated](public-0-8c-0z-private.tsv) reads. The fob was
  returned to an empty NDEF record before setting the read-only indication.
* [Static mixed](static-mixed-persist.tsv) and [dynamic mixed](dynamic-all-persist.tsv)
  show the effect of freezing some clear bits. An acknowledgment alone
  does not establish that a lock changed. Dynamic groups 0 and 3 had a
  pair locked first, 1 and 4 had pair and group locks set together,
  and 2 and 5 were frozen with neither pair locked.
* All four sweeps refused writes on 05, 07, 0B, 10–11, 16–17, 1E–1F
  and 20–21. Each of the other 25 pages accepted a distinct marker.
  Readback and restoration followed. Mode 0 used public writes. The
  other sweeps used data authentication with protection starting at 10.

The TSV records four bits for short replies. The 548 acknowledgments
lasted 576 ticks. The 414 responses of 00 and 12 of 04 lasted 640 ticks.
All 12,678 CRC-bearing post-selection frames passed CRC-A. These are
capture integrity checks only. No emulator replay, phone interoperability
or power interruption during programming was attempted.

## Final state

The [public readback](final-visible.tsv) and [final map](final-map.tsv)
show static locks A708, dynamic page 89013F00, OTP E110060F and page 04
0300FE00. Counters 0 and 1 are FFFFFF. Counter 2 is 010000. The original
signature was preserved. Configuration returned to fixed UID, plain mode
and pages 29/2A of 0000003C/8C050000. Both zero keys still work.
Key locks, configuration lock and failure limits were left untouched.
