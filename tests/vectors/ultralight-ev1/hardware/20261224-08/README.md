# Second EV1-identifying card with failed originality signature

    origin: physical-card
    capture-batch: 20261224-08
    capture-status: provisional

UID 04F74351BD2A81, wire ATQA `44 00`, SAK `00`. GET_VERSION returned `00 04 03 01 01 00 0B 03`, identifying the 48-byte Ultralight EV1 profile. READ_SIG returned 32 zero bytes and Proxmark3 RDV4 reported failed signature verification. Authenticity and exact silicon identity are unverified. Static lock bytes are `08 00`, OTP bytes `53 0E 07 18`, and user data is nonzero.

Ten sessions record version, signature, start and user READ, final-page rollover, rejected READ at page `0x10`, FAST_READ across `0x0F`–`0x10`, factory PWD_AUTH, counter and tearing status. Factory password `FF FF FF FF` returned short `00`. The boundary and password responses corroborate the preceding specimen in batch 20261224-07. No memory was changed.

Raw PM3 traces, TSV byte exports, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
