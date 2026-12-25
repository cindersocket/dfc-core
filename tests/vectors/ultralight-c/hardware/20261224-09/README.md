# Genuine NXP MF0ICU2 with SALTO fingerprint and read protection

    origin: physical-card
    capture-batch: 20261224-09
    capture-status: verified

The Proxmark3 RDV4 identified UID `04C84EE2027C80` as a genuine NXP MF0ICU2 and recognized a SALTO Systems fingerprint. ATQA was `44 00` and SAK `00`. Static lock bytes were `0F 00`; OTP was `53 4C 54 4F` (`SLTO`). These pre-existing bits were left alone.

READ from page `00` and page `03` succeeded. READ from pages `04`, `05`, `28`, and `2B` returned short `00`. The NXP key's page-order bytes `425245414B4D454946594F5543414E21` failed when supplied directly as PM3's argument. PM3 expects `49454D4B41455242214E4143554F5946`, which was not tested on this card. After re-identifying this UID, an unauthenticated WRITE of zeroes to page `04` returned short `00`; a subsequent READ still returned `00`. Thus no credential erasure or data change is established. The protected user area could not be inspected without its current key.

Nine sessions contain 110 frames. The `.trace` files are raw PM3 binary captures; `.tsv` files are byte exports, with SHA-256 values in `SHA256SUMS`. The TSV short-frame bit count is an exporter convention and requires independent RF measurement for exact bit lengths.
