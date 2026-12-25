# Genuine NXP MF0ICU2 SALTO control for Feiju comparison

    origin: physical-card
    capture-batch: 20261224-14
    capture-status: verified

Proxmark3 RDV4 identified UID `045ADFEA027C80`, ATQA `44 00`, SAK `00`, as genuine NXP MF0ICU2. PM3 reported a genuine PRNG and NXP silicon fingerprint. Static lock bytes were `0F 00`; OTP was `53 4C 54 4F` (`SLTO`). The protected layout matches the PM3-fingerprinted Feiju FJ8010 SALTO specimen in batch `20261224-13`.

READ at pages `00` and `03` returned manufacturer, lock, and OTP bytes. READ at pages `04`, `28`, `2C`, and `30` returned short `00`. GET_VERSION and FAST_READ also returned short `00`; the Feiju specimen gave no card response to those two requests under the same reader and commands. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication at the final step. After re-identifying the UID, unauthenticated WRITE to page `04` and WRITE to locked OTP page `03` returned short `00`. OTP and static locks read back unchanged. No credential erasure or data change is established; the user area remains inaccessible without the current key.

Twelve sessions contain 146 frames. Raw `.trace` files, byte-export `.tsv` files, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.
