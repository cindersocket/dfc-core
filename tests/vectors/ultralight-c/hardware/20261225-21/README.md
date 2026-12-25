# Genuine NXP MF0ICU2 with zero page 04 contents

    origin: physical-card
    capture-batch: 20261225-21
    capture-status: verified

Proxmark3 RDV4 identified UID `0468C9A2AC7B80`, ATQA `44 00`, SAK `00`, genuine NXP MF0ICU2, and a genuine PRNG fingerprint. Static locks and OTP were zero. The READ window beginning at page `04` contained sixteen zero bytes. READ from page `09` returned pages `09` through `0C` and a UID copy; READ from `0A` and `28` returned short `00`, making `0A` the first rejected READ start. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication. A fresh selection then read page `04` with unchanged bytes.

Seven sessions contain 86 frames. Raw `.trace` files, `.tsv` byte exports, and SHA-256 checksums are retained. No write was attempted. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.
