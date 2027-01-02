# Classic-compatible 1K layout, UID 6424CD08

    origin: physical-card
    capture-batch: 20261229-45
    capture-status: verified

Proxmark3 recorded 1,167 sessions and 16,437 frames on December 29, 2026.
The [inventory](inventory.csv) follows acquisition order. The [checksums](SHA256SUMS)
cover all 2,334 binary traces and TSV exports. Verification covers the
recordings and exports. Neither manufacturer nor emulator compatibility
has been established.

Wire ATQA was 0400 and SAK was 08. The 3C00 request returned four-bit
04. Command 60 without a block argument drew no reply. All 47 user
blocks initially read as zero using factory Key A. All 16 trailers
showed FF078069 before reconfiguration. Block 0 was never written.

## Reading the inventory

Block and target numbers and operands are decimal. Read rows report the
16 bytes returned by the client. Write rows report the requested bytes
even on failure. For inc, dec and res (restore then transfer), compare
the target readback with the source value. Host results describe the
whole command. A failed transfer alone does not identify which phase
failed. Raw encrypted RF bytes are separate from the host values.
The TSV counts payload bits without parity and treats short tag
acknowledgements as four bits. Keep the binary for framing and timing.

## Capture order

* 1–58. Selection, HALT recovery, initial reads and a transfer from
  block 4 to 5. Incrementing 100 by 7 left the source at 100 and put
  107 at the destination with the original address bytes.
* 59–297. Every user block received a distinct value marker. Each
  sector has a copy, increment and decrement, with the decrement
  transferring to the next sector and wrapping from 15 to 0.
  All 48 operations succeeded. Each has separate source and target reads.
* 298–451. Signed endpoint cases used a destination marker of 123456.
  Incrementing the maximum and decrementing the minimum failed and
  retained the marker. Fifteen in-place increments and decrements
  cover byte carries and address patterns. The client refused zero
  operands in cases 00, 01 and 05 before sending them. It returned
  stale copies of the preceding write traces, which are excluded.
* 452–599. All user blocks were cleared and read back. Sector 1 first
  used reversible data permissions 000, 001, 110 and trailer condition
  001. The original permissions were restored. The client declined the
  first permanent request locally. Its stale trace is excluded.
* 600–1079. Each of sectors 1–15 received a different arrangement of
  data permissions and trailer condition 010. Session labels c0, c1,
  c2 and c6 denote 000, 001, 010 and 110. With Key A only c0 accepted
  increment and direct write. All except c2 accepted decrement.
  Each copy targeted the next block within the sector. Every trailer
  retained its settings after a request to restore factory permissions.
* 1080–1167. All 64 blocks were read before the final sector 0 changes.
  Blocks 1 and 2 retained 65536 and 65537 with read-only permissions.
  The [final manufacturer read](retained-id.tsv) matched the original.
  No key changes were requested. Other sectors retain mixed permissions,
  so the card is not globally read-only.

The replay list uses the 1K layout as a starting fixture. No emulator
tests were run. Reader-only refusals are excluded from the session count.
