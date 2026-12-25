# Four-byte UID Classic 4K specimen

    origin: physical-card
    capture-batch: 20261224-14
    capture-status: provisional

UID 19B61A5A, wire ATQA 02 00, SAK 18. Proxmark3 RDV4 identified the same card in the previous session. The card was given a standard wipe before this batch. The wipe reported a failed sector 1 trailer write, so this batch makes no full-factory-reset claim. No backdoor commands were used.

The trace recordings show successful Key A authentication and reads at block 127 (small-sector trailer), block 128 (first large-sector data block), block 143 (large-sector trailer) and block 255 (last trailer). The Key B read at block 128 was rejected. The displayed factory data at block 128 started as zeros. A standard write of `00112233445566778899AABBCCDDEEFF` succeeded, readback matched, and a second standard write restored zeros. The final read matched the starting value. The encrypted on-wire bytes and the client's decrypted block values are distinct evidence. The original Proxmark session logs retain the client output.

Each binary trace is paired with a TSV export and a SHA-256 entry. As in earlier batches, the PM3 binary retains byte containers for short replies. Independent RF measurement is still needed for exact encrypted short-frame bit lengths.
