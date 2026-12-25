# Second Fudan based Classic 1K Onity specimen, complete read-only dump

    origin: physical-card
    capture-batch: 20261225-25
    capture-status: verified

Proxmark3 RDV4 identified UID `580C31CC`, ATQA `04 00`, SAK `08`, weak PRNG, and a Fudan based Classic 1K fingerprint. PM3's hotel-key classifier identified Onity. Autopwn recovered both keys in all 16 sectors and saved the complete 64-block dump, key file, JSON, and recovery transcript. Sector 1 uses Key A and B `8A19D40CF2B5`, matching the earlier Fudan and NXP Onity specimens. Its blocks 5–6 differ from the earlier Fudan card, establishing distinct card data.

Ten wire sessions capture successful Key A and Key B reads of populated sector 1 blocks, the trailer, a failed factory-key authentication, factory-key reads elsewhere, and a final unchanged sector 1 read. The successful Key B reads provide an independent control for the Fudan behavior that differs from the genuine NXP Onity specimen. No write or wipe was attempted.

The 10 wire sessions contain 126 frames. Raw `.trace` files, `.tsv` exports, complete dump, key file, JSON, PM3 log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
