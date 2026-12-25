# Genuine NXP MF0ICU2 writable and protected pages

    origin: physical-card
    capture-batch: 20261225-18
    capture-status: verified
    credential-vendor: Saflok (user classification by supplied-key success)

Proxmark3 RDV4 identified UID `040EB26ACF7C80`, ATQA `44 00`, SAK `00`, genuine NXP MF0ICU2, and a genuine PRNG fingerprint. Static locks and OTP were zero. Page `04` initially contained `02 00 00 10`. A READ from page `09` returned pages `09` through `0C`; READ from `0A` returned short `00`, placing the first rejected READ start at `0A`; AUTH0 is not known without authenticated configuration access. GET_VERSION and FAST_READ returned short `00`. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication.

After fresh UID confirmation, unauthenticated WRITE of `11 22 33 44` to page `04` returned `0A`; READ confirmed the changed bytes. WRITE of the original `02 00 00 10` returned `0A`; READ confirmed restoration. After another UID confirmation, unauthenticated WRITE of `11 22 33 44` to page `0C` returned short `00`; a READ covering that page remained unchanged. The protected page was not altered by the observed command.

24 sessions contain 401 frames. Raw `.trace` files, `.tsv` byte exports, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.

The user supplied UID-specific 3DES key `46B432660A5CC054702CC49A584AD6C6`. PM3 authenticated successfully, confirming Saflok under the user’s classification rule. An authenticated 248-byte PM3 dump reports AUTH0=`0A`, AUTH1=`00`; authenticated READ at `0A` and `28` succeeded, a direct authenticated READ at key page `2C` returned short `00`, and a fresh unauthenticated READ at `0A` returned short `00`. The saved dump substitutes the supplied key into pages `2C`–`2F`; those bytes are not a direct card read. The dump and JSON have separate SHA-256 checksums in `DUMP_SHA256SUMS`. A transient card-selection failure on the first authenticated page `0A` read is preserved in `diagnostic/`; fresh UID selection and retry succeeded. No key-page write was attempted.
