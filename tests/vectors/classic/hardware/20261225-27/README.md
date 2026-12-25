# Fourth NXP Classic EV1 1K Vingcard hotel specimen, complete read-only dump

    origin: physical-card
    capture-batch: 20261225-27
    capture-status: verified

Proxmark3 RDV4 identified UID `00D77D90`, ATQA `04 00`, SAK `08`, hard PRNG, and an NXP Classic EV1 originality signature that verified successfully. PM3 classified its hotel application as Vingcard. The MAD v1 lists Vingcard, ENKOA, and Timelox applications. Autopwn recovered every key and saved all 72 blocks, including originality storage, the key file, JSON, and a full transcript. The card was preserved intact.

This specimen has nonzero data in sectors 3, 5, and 6, including a populated block 12 absent in the preceding Vingcard captures. Fifteen wire sessions cover Key A and Key B authentication and reads in the relevant sectors, wrong-key failure, correct-key access denials, and trailer reads. The decrypted dump and encrypted RF traces are retained separately. No write or wipe was attempted.

The 15 wire sessions contain 188 frames. Raw `.trace` files, `.tsv` exports, full dump, key file, JSON, PM3 log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
