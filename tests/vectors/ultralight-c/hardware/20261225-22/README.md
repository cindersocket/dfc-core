# Second genuine NXP MF0ICU2 specimen with D7 C8 page data

    origin: physical-card
    capture-batch: 20261225-22
    capture-status: verified
    credential-vendor: Saflok (user classification by supplied-key success)

Proxmark3 RDV4 identified UID `0487D2CA737A80`, ATQA `44 00`, SAK `00`, genuine NXP MF0ICU2, and a genuine PRNG fingerprint. Static locks and OTP were zero. The READ window beginning at page `04` began `02 D7 C8 00`, matching batch `20261225-20`. READ from page `09` returned pages `09` through `0C` and a UID copy; READ from `0A` and `28` returned short `00`, making `0A` the first rejected READ start. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication. A fresh selection then read page `04` with unchanged bytes.

13 sessions contain 269 frames. Raw `.trace` files, `.tsv` byte exports, and SHA-256 checksums are retained. No write was attempted. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.

The user supplied UID-specific 3DES key `0EB44A3C88A6D02AC26A524E6EAE32DA`. PM3 authenticated successfully, confirming Saflok under the user’s classification rule. An authenticated 248-byte PM3 dump reports AUTH0=`0A`, AUTH1=`00`; authenticated READ at `0A` and `28` succeeded, a direct authenticated READ at key page `2C` returned short `00`, and a fresh unauthenticated READ at `0A` returned short `00`. The saved dump substitutes the supplied key into pages `2C`–`2F`; those bytes are not a direct card read. The dump and JSON have separate SHA-256 checksums in `DUMP_SHA256SUMS`. No key-page write was attempted.
