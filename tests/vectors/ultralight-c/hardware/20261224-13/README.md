# Feiju FJ8010 Ultralight C compatible, SALTO fingerprint

    origin: physical-card
    capture-batch: 20261224-13
    capture-status: verified

Proxmark3 RDV4 identified UID `045A2C08B92A81`, ATQA `44 00`, SAK `00`, as an Ultralight C compatible card and fingerprinted the silicon as Feiju FJ8010. The UID begins with `04`, but that manufacturer byte alone does not establish NXP silicon. PM3 also recognized a SALTO Systems fingerprint. Static lock bytes were `0F 00` and OTP was `53 4C 54 4F` (`SLTO`), matching the observed values on genuine NXP SALTO specimen `20261224-09`.

READ at pages `00` and `03` returned manufacturer, lock, and OTP bytes. READ at pages `04`, `27`, `28`, `2B`, `2C`, and `30` returned short `00`. GET_VERSION and FAST_READ produced no card response in these PM3 sessions. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication with short `00` at the final step. After re-identifying the UID, an unauthenticated page-04 WRITE and an OTP WRITE returned short `00`; page 04 remained unreadable and OTP/locks read back unchanged. The protected user area could not be inspected or erased without the current key.

Fifteen sessions contain 180 frames. Raw `.trace` files, byte-export `.tsv` files, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames. The silicon attribution is PM3's fingerprint, not a destructive die identification.
