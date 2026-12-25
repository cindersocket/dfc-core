# Genuine NXP MF0ICU2, verified default-key rejection

    origin: physical-card
    capture-batch: 20261224-12
    capture-status: verified

Proxmark3 RDV4 identified UID `046921F2EF7B80` as genuine NXP MF0ICU2, ATQA `44 00`, SAK `00`. Initial static lock bytes and OTP were zero. READ from page `04` returned `02 00 00 10 00 06 01 10 11 FF 00 00 00 00 00 00`; READ from page `08` included a UID copy. READ from configuration pages `28` and `2B` returned short `00`.

The NXP default key was supplied in PM3's required byte order, `49454D4B41455242214E4143554F5946`. Authentication failed with short `00` at the final step. Unlike earlier page-order-key failures, this directly establishes rejection of the default key on this card. The current key and access configuration remain unknown. No card data was changed.

With the field kept on after another failed authentication, a READ command sent without reselect received no card response. Reselecting the same UID restored the normal page-04 READ response. This captures the failed-session transition and recovery without changing memory.

Nine sessions contain 115 frames. Raw `.trace` files, byte-export `.tsv` files, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.
