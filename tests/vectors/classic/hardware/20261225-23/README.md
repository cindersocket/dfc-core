# Repeat observation of Fudan based Classic 1K Onity UID

    origin: physical-card
    capture-batch: 20261225-23
    capture-status: verified

The presented card reported UID `44F967C7`, ATQA `04 00`, SAK `08`, weak PRNG, and the same Fudan based Onity fingerprint as batch `20261225-21`. PM3 autopwn recovered all keys and dumped all 64 blocks. Both the full dump and complete key file compare byte-for-byte equal to batch `20261225-21`. The user indicated the card may not have been switched, so this batch is a repeat observation, not evidence of a second physical specimen.

Three wire sessions repeat successful sector 1 Key A and Key B reads and a failed factory-key authentication. The card was not written or wiped. Raw `.trace` files, `.tsv` exports, full dump, key file, JSON, PM3 log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
