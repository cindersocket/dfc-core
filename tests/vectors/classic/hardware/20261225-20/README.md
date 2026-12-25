# Second NXP Classic EV1 1K hotel application, complete read-only dump

    origin: physical-card
    capture-batch: 20261225-20
    capture-status: verified

Proxmark3 RDV4 identified UID `8BC07635`, ATQA `04 00`, SAK `08`, hard PRNG, and an NXP Classic EV1 originality signature that verified successfully. Its MAD v1 lists Vingcard, ENKOA, and Timelox hotel applications, matching the previous specimen. This is not identified as HID; the card's contents and keys were preserved.

PM3 autopwn recovered both keys in every sector and dumped all 72 blocks, including two originality sectors, into `hf-mf-8BC07635-dump-capture20.bin` and JSON. The 216-byte key file and full PM3 recovery log are retained. Sector 1 and sector 6 have nonfactory keys distinct from the preceding specimen. Blocks 20–21 contain text data; blocks 24–25 contain binary data.

Fourteen wire sessions capture authentication and reads with both keys across sectors 0, 1, 2, 5, and 6; the wrong-key failure; correct-key access denials; and trailer reads. The dump contains decrypted bytes while the `.trace` files retain encrypted RF exchanges. No write or wipe was attempted.

The 14 wire sessions contain 175 frames. Raw `.trace` files, `.tsv` exports, full dump, key file, JSON, PM3 log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
