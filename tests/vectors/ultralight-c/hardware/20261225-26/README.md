# Second genuine NXP MF0ICU2 READ rejected from page 03

    origin: physical-card
    capture-batch: 20261225-26
    capture-status: verified
    credential-vendor: not Saflok by supplied-key test

Proxmark3 RDV4 identified UID `04C414DA287A80`, ATQA `44 00`, SAK `00`, genuine NXP MF0ICU2, and a genuine PRNG fingerprint. Static lock bytes are `00 00`. OTP is `04 C4 14 5C`, a copy of the first cascade UID bytes. This resembles batch `20261225-25` but does not establish Saflok or SALTO provenance.

READ starts `00`–`02` returned four-page windows, exposing pages `00`–`05`. READ starting at `03` and every tested later page returned short `00`, locating the first rejected READ start at `03`; the actual AUTH0 remains unknown without authenticated configuration access. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication. GET_VERSION and FAST_READ each returned short `00`. The final page `00` READ matched the initial response. No write was attempted.

Eighteen sessions contain 222 frames. Raw `.trace` files, `.tsv` byte exports, and SHA-256 checksums are retained. The TSV exporter represents short frames using byte width; their exact RF bit lengths require independent measurement.

The user supplied candidate key `868A50FA084EA4F872D2987C10FC4EEE`. PM3 rejected authentication in normal and `-l` swapped byte orders. Both 14-frame failures are retained as `provided-key-attempt` and `provided-key-swapped-attempt`. Under the user’s key-test rule, this card is classified not Saflok.
