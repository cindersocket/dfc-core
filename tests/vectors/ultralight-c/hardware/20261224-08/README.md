# Genuine NXP MF0ICU2, protected read boundary

    origin: physical-card
    capture-batch: 20261224-08
    capture-status: verified

The Proxmark3 RDV4 identified UID `04B841A2FA7B80` as a genuine NXP MF0ICU2. ATQA was `44 00`, SAK `00`, static lock bytes `00 00`, and OTP `00 00 00 00`. Page 04 held `02 00 00 10`; pages 05–07 held `00 06 01 10 11 FF 00 00 00 00 00 00`. The NXP key's page-order bytes `425245414B4D454946594F5543414E21` failed when supplied directly as PM3's argument. PM3 expects `49454D4B41455242214E4143554F5946`, which was not tested on this card. The key was sent only to the local test card.

The captured READ command succeeded at page `04` and returned short `00` for starts `28`, `2B`, `2C`, `2F`, `30`, `3F`, `40`, and `FF`. The tested upper addresses therefore have the same observed NAK response; the traces alone do not distinguish a protected page from an out-of-range page. No write was made to this card. It was identified again before considering a write, and further writes were skipped because the existing corpus already contains these transitions on other genuine MF0ICU2 cards.

Eleven sessions contain 134 frames. The `.trace` files are raw PM3 binary captures; `.tsv` files are byte exports, with SHA-256 values in `SHA256SUMS`. The TSV short-frame bit count is an exporter convention and requires independent RF measurement for exact bit lengths.
