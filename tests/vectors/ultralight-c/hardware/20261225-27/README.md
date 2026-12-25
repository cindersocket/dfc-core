# Confirmed Saflok genuine NXP MF0ICU2 with authenticated page 0A protection

    origin: physical-card
    capture-batch: 20261225-27
    capture-status: verified
    credential-vendor: Saflok (user classification by supplied-key success)

Proxmark3 RDV4 identified UID `048F4382217A80`, ATQA `44 00`, SAK `00`, genuine NXP MF0ICU2, and a genuine PRNG fingerprint. Static locks and OTP were zero. The READ window at page `04` contained sixteen zero bytes. READ starting at `09` returned pages `09`–`0C` with a UID copy; starts at `0A`, `0B`, `0C`, and `28` returned short `00`. The first rejected unauthenticated READ start is `0A`; a READ starting at `09` still returns pages through `0C`. The authenticated configuration reports AUTH0=`0A` and AUTH1=`00`, so access is checked against the READ start, and pages `0A`–`0C` are visible in the overlapping window despite being protected as start addresses.

The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication. GET_VERSION and FAST_READ returned short `00`. The final page `00` READ matched the initial response. No write was attempted. The user classified the card as Saflok when their matching 3DES key authenticated successfully.

Twenty-one sessions contain 365 frames. The successful authentication, authenticated full dump, authenticated READs at pages `0A` and `28`, rejected authenticated READ at key page `2C`, and a fresh unauthenticated page `0A` rejection are captured. The dump reports AUTH0=`0A` and AUTH1=`00`. PM3 inserts the provided key into pages `2C`–`2F` of its saved dump; those page bytes are not a direct card read, as the separate page `2C` READ fails. Raw `.trace` files, `.tsv` byte exports, the 248-byte PM3 dump and JSON, and separate SHA-256 manifests are retained. The TSV exporter represents short frames using byte width; their exact RF bit lengths require independent measurement.

The user supplied UID-specific 3DES key `6E129AC446CC22D818D864C0548E2E78`. PM3 authenticated successfully, confirming Saflok under the user’s classification rule. An authenticated 248-byte PM3 dump reports AUTH0=`0A`, AUTH1=`00`; authenticated READ at `0A` and `28` succeeded, a direct authenticated READ at key page `2C` returned short `00`, and a fresh unauthenticated READ at `0A` returned short `00`. The saved dump substitutes the supplied key into pages `2C`–`2F`; those bytes are not a direct card read. The dump and JSON have separate SHA-256 checksums in `DUMP_SHA256SUMS`. No key-page write was attempted.
