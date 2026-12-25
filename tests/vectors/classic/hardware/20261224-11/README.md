# Fudan specimen 02, sector 1

    origin: physical-card
    capture-batch: 20261224-11
    capture-status: provisional

Same card and RDV4 as [10](../20261224-10/README.md). The operator identified Fudan and confirmed factory A and B keys. Use the [batch 04 format](../20261224-04/README.md). Each session authenticates to block 4. The card presented the factory access bytes FF0780 and GPB 69. All commands here are ordinary Classic operations.

## Observed difference

With the factory trailer, specimen 02 returned data on Key B reads of both block 4 and the visible trailer. Block 4 reads returned nonzero test values of 37 and 42, then zeros after factory restoration. The final trailer read used Key A. Contrast specimen 01 batch 04 t1d0-b-read and t1d0-b-trailer, which returned 04. The two factory keys have identical bytes. The traces distinguish the requested key type, without establishing internal key selection. Retain this observation at specimen scope.

## Value semantics

Both signed boundaries rejected an outward step at the operand. Decrementing zero produced minus one. RESTORE followed by a field reset lost the staged value, while a same-session transfer copied minus one to block 5. With data 110 and trailer 011, increment failed for A and succeeded for B. With data 001 and trailer 011, B increment was rejected and A decrement committed. Each transition includes readback.

The final trailer write restored transport conditions. Blocks 4–6 read zero and the visible trailer matched the starting image. No other sector was written.
