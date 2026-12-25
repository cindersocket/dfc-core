# Third genuine NXP MF0ICU2 first rejected READ start 0A specimen

    origin: physical-card
    capture-batch: 20261225-19
    capture-status: verified
    credential-vendor: Saflok (user classification by supplied-key success)

Proxmark3 RDV4 identified UID `044590FACE7C80`, ATQA `44 00`, SAK `00`, genuine NXP MF0ICU2, and a genuine PRNG fingerprint. Static locks and OTP were zero. Page `04` began `02 00 00 10`; page `09` READ returned pages `09` through `0C` and a UID copy. READ from page `0A`, `27`, and `28` returned short `00`, confirming the same first rejected READ start, `0A`, seen on two prior genuine NXP specimens. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication. A fresh selection then read page `04` successfully with unchanged bytes.

15 sessions contain 293 frames. Raw `.trace` files, `.tsv` byte exports, and SHA-256 checksums are retained. No write was attempted. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.

The user supplied UID-specific 3DES key `2A908660A208AED646FEC8E6164A9C1E`. PM3 authenticated successfully, confirming Saflok under the user’s classification rule. An authenticated 248-byte PM3 dump reports AUTH0=`0A`, AUTH1=`00`; authenticated READ at `0A` and `28` succeeded, a direct authenticated READ at key page `2C` returned short `00`, and a fresh unauthenticated READ at `0A` returned short `00`. The saved dump substitutes the supplied key into pages `2C`–`2F`; those bytes are not a direct card read. The dump and JSON have separate SHA-256 checksums in `DUMP_SHA256SUMS`. No key-page write was attempted.
