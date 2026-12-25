# Protected Ultralight C and corrected compatibility-write capture

    origin: physical-card
    capture-batch: 20261224-05
    capture-status: provisional

UID 049A7D64291589, wire ATQA `44 00` and SAK `00`. Proxmark3 RDV4 identified MF0ULC and the `GT23SC4489` client fingerprint. Initial lock and OTP bytes were zero. Pages 04–06 held `02 00 00 10`, `00 06 01 10`, and `11 FF 00 00`, the same values observed on batch 20261224-04. The NXP key's page-order bytes `425245414B4D454946594F5543414E21` failed when supplied directly as PM3's argument; PM3 expects `49454D4B41455242214E4143554F5946`. The client also reported failures for its swapped-byte option and built-in defaults, but their complete attempts are not retained as byte-verifiable traces. `builtin-key-check.trace` contains only the final attempt, since each firmware operation resets the trace buffer; the client log reported eight failed attempts. The later READ boundary and AUTH-1 challenge were captured. No credential data was recovered.

The pre-fix PM3 client called `hf mfu wrbl -b 4 -d` with 16 bytes and reported success. `client-16byte-write-last-page7.trace` shows only the final ordinary `A2` WRITE to page 07, while subsequent readback showed all four pages 04–07 overwritten. Source inspection confirmed the old client loop sent four separate `A2` commands, resetting the trace for each. All four pages were restored individually and readback matched the original values. This is a client operation, **not** card-level COMPATIBILITY_WRITE.

An exploratory raw `C2` command and 16-byte follow-up received no card response and changed no memory. `C2` was the wrong opcode for Ultralight C COMPATIBILITY_WRITE, so that trace is retained only as an unsupported-command/failure vector.

After patching and rebuilding the PM3 client, its 16-byte `wrbl` path sent a single genuine `A0` COMPATIBILITY_WRITE. `corrected-client-compat-write.trace` contains both command phases and both ACKs: `A0 04` then 16 data bytes. Readback showed **only page 04** changed to `11 22 33 44`; pages 05–07 retained their original data. Page 04 was restored to `02 00 00 10`, verified by the final READ. The Proxmark3 RDV4 firmware was reflashed to the matching client version before this corrected capture.

The 24 sessions contain 296 frames. Raw PM3 binary traces, TSV byte exports and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement. The card's user memory, lock bytes, OTP and authentication material were left in their initial state.
