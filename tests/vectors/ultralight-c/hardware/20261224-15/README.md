# Feiju FJ8010 Ultralight C compatible, repeated challenge captures

    origin: physical-card
    capture-batch: 20261224-15
    capture-status: verified

Proxmark3 RDV4 identified UID `04DA2C08B92A81`, ATQA `44 00`, SAK `00`, as an Ultralight C compatible card and fingerprinted the silicon as Feiju FJ8010. Static lock bytes were `0F 00`, OTP was `53 4C 54 4F` (`SLTO`), and the user area and configuration reads returned short `00`. GET_VERSION and FAST_READ received no card response. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication.

The 64 `nonce-00` through `nonce-63` sessions each sent `1A 00` with CRC after a fresh Type A selection and captured the returned `AF` plus eight encrypted challenge bytes and CRC. Only 52 distinct challenge responses appeared. Ten values repeated, including `AF6A97B1E8B4E26AE0895D` and `AFBA3816D820052D0500BE` three times each. Since the card and key remained constant and 2TDEA encryption is a permutation, repeated ciphertext blocks imply repeated plaintext challenges. This is direct evidence of nonce reuse on this specimen; the traces alone do not establish the generator's internal algorithm. No write or wipe was attempted.

Seventy sessions contain 840 frames. Raw `.trace` files, `.tsv` byte exports, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.
