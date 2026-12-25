# Genuine NXP MF0ICU2 with populated readable pages

    origin: physical-card
    capture-batch: 20261225-24
    capture-status: verified

Proxmark3 RDV4 identified UID `04E086729F7880`, ATQA `44 00`, SAK `00`, genuine NXP MF0ICU2, and a genuine PRNG fingerprint. Static locks and OTP were zero. Unlike the preceding mostly blank specimens, pages `04`–`09` contain nonzero application data. READ windows from `04`, `08`, and `09` cover all of those pages and the UID copy in pages `0A`–`0C`. READ from `0A`, `0C`, and `28` returned short `00`, showing `0A` as the first rejected READ start; the actual AUTH0 requires authenticated configuration access. The correctly byte-ordered NXP default 3DES key `49454D4B41455242214E4143554F5946` failed authentication. Fresh selection and a final READ confirmed unchanged page `04` bytes.

Ten sessions contain 122 frames. Raw `.trace` files, `.tsv` byte exports, and SHA-256 checksums are retained. No write was attempted, and protected pages were not dumped. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.
