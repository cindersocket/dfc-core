# NXP Classic EV1 1K Onity credential, complete read-only dump

    origin: physical-card
    capture-batch: 20261225-22
    capture-status: verified

Proxmark3 RDV4 identified UID `00A51ABD`, ATQA `04 00`, SAK `08`, hard PRNG, and an NXP Classic EV1 originality signature that verified successfully. PM3's hotel-key classifier identified Onity. Autopwn recovered both keys in all 16 user sectors and the two originality sectors, then saved all 72 blocks, the key file, JSON, and recovery transcript. Sector 1 uses Key A and B `8A19D40CF2B5`, the same key bytes found on the Fudan Onity specimen `20261225-21`. Blocks 4–6 contain the nonzero user data. This card was preserved intact.

Sixteen wire sessions capture correct-key and wrong-key authentication, populated reads, trailer reads, and recovery after a denied read. On this genuine NXP card, Key A reads sector 1 blocks 4–6, while authentication with the correct Key B followed by READ returns a short encrypted denial. The Fudan Onity specimen accepted Key B reads of the same sector with the same key and `FF 07 80 69` trailer access bytes. These traces make the silicon-dependent behavior explicit; the failed Key B READ is not evidence of a wrong key. Sector 0 shows the same A-allowed/B-denied read pattern. No write or wipe was attempted.

The 16 wire sessions contain 198 frames. Raw `.trace` files, `.tsv` exports, complete dump, key file, JSON, PM3 log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
