# NXP Classic EV1 1K hotel application, complete read-only dump

    origin: physical-card
    capture-batch: 20261225-19
    capture-status: verified

Proxmark3 RDV4 identified UID `10272D08`, ATQA `04 00`, SAK `08`, hard PRNG, and an NXP Classic EV1 originality signature that verified successfully. The MAD v1 CRC passed. Its application directory identifies Vingcard hotel sectors 1 and 3–5, ENKOA sector 2, and Timelox sector 6. The card is **not** identified as HID. Per the user's instruction, its contents and keys were left intact.

PM3 autopwn recovered both keys in every sector and dumped all 72 blocks, including the two originality sectors, into `hf-mf-10272D08-dump-capture19.bin` and JSON. The matching 216-byte key file contains 18 Key A values followed by 18 Key B values. PM3's full recovery and dump transcript is `autopwn.log`. The dump contains a valid MAD, data in blocks 20–21 and 24–25, and factory keys in most remaining sectors. Sector 1 and sector 6 use nonfactory keys. The originality sectors were read only.

Twenty independent wire sessions cover Key A and Key B authentication and reads in sectors 0, 1, 2, 5, and 6, a wrong-key authentication attempt, correct-key reads denied by access conditions, trailer reads, and a denied originality-trailer read. The PM3 dump provides decrypted block bytes; the `.trace` files preserve the encrypted RF exchanges. No write or wipe was attempted.

The 20 wire sessions contain 250 frames. Raw `.trace` files, `.tsv` exports, the full dump, key file, JSON, PM3 log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
