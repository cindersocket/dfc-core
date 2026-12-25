# Third NXP Classic EV1 1K Vingcard hotel specimen, complete read-only dump

    origin: physical-card
    capture-batch: 20261225-24
    capture-status: verified

Proxmark3 RDV4 identified UID `BB797D35`, ATQA `04 00`, SAK `08`, hard PRNG, and an NXP Classic EV1 originality signature that verified successfully. PM3 classified its hotel application as Vingcard. The MAD v1 contains the Vingcard, ENKOA, and Timelox application layout seen on two earlier specimens. Autopwn recovered every key and dumped all 72 blocks, including both originality sectors. The dump, key file, JSON, and full PM3 transcript are retained.

Sector 1 and sector 6 use nonfactory keys distinct from the earlier Vingcard cards. Blocks 20–21 contain text data, and blocks 24–25 contain binary data. Fourteen wire sessions capture authentication and reads with both keys across sectors 0, 1, 2, 5, and 6, a wrong-key failure, correct-key access denials, and trailer reads. The decrypted PM3 dump and encrypted RF traces are retained separately. No write or wipe was attempted.

The 14 wire sessions contain 175 frames. Raw `.trace` files, `.tsv` exports, full dump, key file, JSON, PM3 log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
