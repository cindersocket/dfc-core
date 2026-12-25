# Fudan based Classic 1K Onity credential, complete read-only dump

    origin: physical-card
    capture-batch: 20261225-21
    capture-status: verified

Proxmark3 RDV4 identified UID `44F967C7`, ATQA `04 00`, SAK `08`, weak PRNG, and a Fudan based Classic 1K fingerprint. PM3's hotel-key classifier identified Onity. Autopwn recovered both keys in all 16 sectors, including nonfactory Key A and Key B `8A19D40CF2B5` in sector 1. It saved the complete 64-block dump, key file, JSON, and recovery transcript. Blocks 4–6 contain the only nonzero user data. The card was preserved intact under the user's instruction to wipe only HID credentials.

Eleven wire sessions capture Key A and Key B reads of populated sector 1 blocks, the sector trailer, a wrong-key authentication failure, factory-key reads elsewhere, and a final unchanged sector 1 read. The PM3 dump contains decrypted bytes while `.trace` files preserve encrypted RF exchanges. No write or wipe was attempted.

The 11 wire sessions contain 139 frames. Raw `.trace` files, `.tsv` exports, complete dump, key file, JSON, PM3 log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
