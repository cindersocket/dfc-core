# Classic specimen 01, command coverage

    origin: physical-card
    capture-batch: 20261224-02
    capture-status: provisional

Same RDV4 configuration and specimen as [batch 01](../20261224-01/README.md). Each pair is a separate run with continuous field between the frames shown. No authenticated data, key material or memory writes in this batch. The binary preserves device metadata. TSV timing uses carrier periods. A missing tag row means no response was recorded before the next reader frame or end of capture.

## Coverage by command

Scope follows NXP MF1S70YYX_V1 Table 9. The observed single cascade level does not establish capacity, revision or authenticity.

* REQA and WUPA. reqa-select and the initial selections in the reselect series cover normal activation. active-reqa and active-wupa show no reply to the first short request after selection, then WUPA and full reselection. read-data ends with WUPA after a successful REQA. No subsequent tag frame was recorded.
* Anticollision CL1. prefix-select-1 through -4 supply one to four matching UID bytes and record the remaining bytes through BCC followed by successful selection. prefix-other records no reply to a different prefix followed by WUPA recovery. prefix-match records a matching suffix followed by an interrupted selection sequence with no further recorded replies.
* SELECT CL1. ready-other-uid addresses a different UID with consistent BCC and CRC. No SAK was recorded until the correct selection after WUPA.
* Anticollision and SELECT CL2. ready-cl2 records a level-two request at level one followed by recovery. Positive CL2 and rejection at the correct cascade stage need a double-size UID card.
* HALT. halt-wakeup records HLTA, WUPA and full reselection. See batch 01 wake for REQA while halted.
* READ, WRITE, DECREMENT, INCREMENT, RESTORE and TRANSFER. Each corresponding -reselect trace records the first command for block 4 without authentication, a four-bit 04 and complete REQA reselection. No second phase was accepted or sent. Additional reads cover blocks 0, 7, 63, 64 and 255. All return the same nibble. These are authorization outcomes only.

## Capture required

* Authentication A and B with assigned lab keys, protected reads, permission denials, reauthentication across sectors, loss of field and successful recovery. Keep production secrets and credentials outside fixtures.
* READ and WRITE with known contents, trailer visibility, protected blocks, capacity boundaries, interrupted write before data and persistence after a field cycle.
* INCREMENT, DECREMENT and RESTORE on valid and invalid value blocks, denied operations, pending versus committed values, TRANSFER with and without staged data, interruption and readback.
* Authenticated HALT and reset. Separate 1K and 4K evidence including the small-to-large sector boundary and separate UID variants.
* PERSONALIZE UID USAGE and SET_MOD_TYPE need confirmed applicable silicon and dedicated samples. Keep identity and authenticity data on this specimen intact.

Verify both manifests from their own directories with shasum -a 256 -c SHA256SUMS. These files are capture evidence pending integration with a bit-aware replay runner.
