# Genuine NXP MF0ICU2 with readable user data

    origin: physical-card
    capture-batch: 20261224-10
    capture-status: verified

The Proxmark3 RDV4 identified UID `041983CAB67680` as a genuine NXP MF0ICU2. ATQA was `44 00`, SAK `00`, static lock bytes `00 00`, and OTP `00 00 00 00`. READ at page `04` returned `0A D5 B9 C8 08 50 80 73 58 13 FA 00 00 00 00 00`; READ at page `08` returned two zero pages followed by a UID copy. READ at pages `28` and `2B` returned short `00`. The NXP key's page-order bytes `425245414B4D454946594F5543414E21` failed when supplied directly as PM3's argument. PM3 expects `49454D4B41455242214E4143554F5946`, which was not tested on this card. No credential format was established from the readable bytes, and no data was changed.

Six sessions contain 74 frames. The `.trace` files are raw PM3 binary captures; `.tsv` files are byte exports, with SHA-256 values in `SHA256SUMS`. The TSV short-frame bit count is an exporter convention and requires independent RF measurement for exact bit lengths.
