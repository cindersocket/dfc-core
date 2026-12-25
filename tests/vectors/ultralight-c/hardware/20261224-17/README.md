# Genuine NXP MF0ICU2 with protected page boundary

    origin: physical-card
    capture-batch: 20261224-17
    capture-status: verified

Proxmark3 RDV4 identified UID `044C648A487880`, ATQA `44 00`, SAK `00`, genuine NXP MF0ICU2, and a genuine PRNG fingerprint. Static locks and OTP were zero. A READ from page `09` returned pages `09` through `0C`, including a UID copy, while READ from page `0A` and higher returned short `00`. This places the first rejected READ start at `0A`; AUTH0 is not known without authenticated configuration access. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication.

After a fresh UID check, unauthenticated WRITE to page `0C` with `11223344` returned short `00`. The following READ of pages `09` through `0C` was unchanged. A WRITE of zero to page `0C` likewise returned short `00`, and the following READ was unchanged. An unauthenticated WRITE of zero to page `0D` returned short `00`; READ from `0A` remained denied. Thus these captures show rejection and unchanged readable data, not a successful write or restore transition. No card data was changed by the observed commands.

Eighteen sessions contain 218 frames. Raw `.trace` files, `.tsv` byte exports, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.
