# Genuine NXP MF0ICU2 control for Feiju challenge reuse

    origin: physical-card
    capture-batch: 20261224-16
    capture-status: verified

Proxmark3 RDV4 identified UID `041C83CAB67680`, ATQA `44 00`, SAK `00`, as genuine NXP MF0ICU2 and reported a genuine PRNG fingerprint. Static lock bytes and OTP were zero. READ at page `04` returned `0A D5 B9 C8 08 50 80 73 58 13 FA 00 00 00 00 00`; a later page window contained a UID copy. READ at configuration page `28` returned short `00`. GET_VERSION and FAST_READ returned short `00`. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication.

The 64 `nonce-00` through `nonce-63` sessions used the same PM3 `1A 00` command, CRC, fresh Type A selection, and trace-save sequence as the Feiju batch `20261224-15`. All 64 encrypted challenge responses were distinct, compared with 52 distinct responses in 64 on the Feiju specimen. This control documents the observed difference under matched commands; 64 unique values alone do not prove a particular random-number generator or its full entropy. No write or wipe was attempted.

Seventy-one sessions contain 854 frames. Raw `.trace` files, `.tsv` byte exports, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.
