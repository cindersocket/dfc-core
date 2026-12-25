# Genuine NXP MF0ICU2, READ rejected from page 03

    origin: physical-card
    capture-batch: 20261225-25
    capture-status: verified
    credential-vendor: not Saflok by supplied-key test

Proxmark3 RDV4 identified UID `04FA90CA287A80`, ATQA `44 00`, SAK `00`, genuine NXP MF0ICU2, and a genuine PRNG fingerprint. Static lock bytes are `00 00`. OTP is `04 FA 90 E6`, a copy of the first cascade UID bytes. These observations alone do not establish Saflok provenance.

READ starting at pages `00`, `01`, and `02` returned full four-page windows. Together they expose pages `00`–`05`, including a mirror of the first three pages in pages `03`–`05`. READ starting at page `03` and every tested later start returned short `00`. Because READ covers four pages, this locates the first rejected READ start at `03`; the actual AUTH0 remains unknown without authenticated configuration access. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication. GET_VERSION and FAST_READ each returned short `00`. A final page `00` READ matched the initial response. No write was attempted.

Eighteen sessions contain 222 frames. Raw `.trace` files, `.tsv` byte exports, and SHA-256 checksums are retained. The TSV exporter represents short frames using byte width; their exact RF bit lengths require independent measurement.

The user later supplied candidate 3DES key `36C6607440C468386C7AC28CB2B86C46` for this UID and authorized storing it in the corpus. PM3 `hf mfu cauth` rejected it in normal and `-l` swapped byte orders. Both 14-frame authentication failures are retained as `provided-key-attempt` and `provided-key-swapped-attempt`. The batch now has 18 sessions and 222 frames. The key's origin and intended encoding are unverified.
