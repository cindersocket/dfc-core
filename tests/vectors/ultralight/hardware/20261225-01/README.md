# Genuine NXP MIFARE Ultralight MF0ICU1, complete read-only dump

    origin: physical-card
    capture-batch: 20261225-01
    capture-status: verified

Proxmark3 RDV4 identified UID `04D6D62A413680`, ATQA `44 00`, SAK `00`, and genuine NXP MF0ICU1 silicon. Static locks were zero; OTP was `B6 03 76 1D`. PM3 saved a complete 16-page, 64-byte memory dump in its 56-byte-header `.bin` format plus JSON and a dump log. The user pages contain nonzero data. No write was attempted.

Nineteen wire sessions cover READ windows throughout the card. READ starting at pages `0D`, `0E`, and `0F` wraps into manufacturer pages; READ from page `10` and `FF` returns short `00`. GET_VERSION, FAST_READ, and Ultralight C authentication produce no response. READ with no CRC produces no response; an incorrect CRC returns short `01`. READ with one extra byte after its address and before a valid CRC returns the normal page data. A final READ confirms unchanged page `04` bytes after these failures.

The 19 sessions contain 222 frames. Raw `.trace` files, `.tsv` byte exports, full dump, JSON, PM3 log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.
