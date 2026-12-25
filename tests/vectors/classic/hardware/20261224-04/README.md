# Reversible access conditions on sector 1

    origin: physical-card
    capture-batch: 20261224-04
    capture-status: provisional

Same RDV4 and specimen 01 as batch 03. Factory keys A and B remained in place throughout. See NXP MF1S50YYX_V1 revision 3.2 tables 7 and 8. Command replies are measured on this specimen. Do not infer a card revision from this matrix.

## Files

sessions.tsv contains four tab-separated fields without a header. They give the session name, authentication key type, comma-separated client inputs after authentication, and comma-separated client outputs starting with the authentication status. Each session starts with selection and authentication for block 4. A dash means no positive output line from the client for that step. The first 0A is a client status. Data replies omit the client's bracketed CRC. A command sequence can continue after a rejection. Score the first rejection independently and do not count follow-on frames as accepted operands.

Each session has the original PM3 .trace and a TSV of frames in carrier ticks. Direction, displayed bit length and frame data follow the PM3 list output. Preserve the binary for parity. The device reports some short encrypted responses as three bits. The client output supplies the application result. Treat the physical bit count as provisional pending independent observation. Traces are for offline conformance checks. Authentication exchanges contain fresh randomness.

## Cases

The digits in t{trailer}d{data} are the integer value of C1 C2 C3, C1 most significant. The target is block 4. Blocks 5 and 6 retain condition 000. Block 5 supplies the source value for transfer. Trailer 001 makes Key B readable, so a B session can be rejected before reaching the target command. These cases do not establish an independent permission on the target block.

Each of 24 configurations has a trailer write and a fresh readback. Both keys exercise READ, WRITE, INCREMENT, DECREMENT, RESTORE and TRANSFER. A WRITE repeats a known valid value. Arithmetic sessions stop before transfer. The transfer case stages block 5 first. Distinguish an initial 04 rejection from 00 at the destination after successful staging. With data condition 000, both keys also attempt to read and rewrite the current trailer.

balance1 and balance6 commit real changes. Both keys debit 100 to 97. Only B under 110 raises 97 to 102. The other three credit attempts leave 97. RESTORE from block 5 followed by TRANSFER returns 100. The switch sessions cover all six directed transitions among 001, 011 and 101. The last four reads confirm blank blocks 4–6 and transport trailer FF078069, with the usual masked Key A.

Run python3 tests/check_classic_access.py from dfc-core to check both access batches.
