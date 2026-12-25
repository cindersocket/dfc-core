# EV1-identifying card with failed originality signature

    origin: physical-card
    capture-batch: 20261224-07
    capture-status: provisional

UID 048EEE5BBC2A81, wire ATQA `44 00`, SAK `00`. GET_VERSION returned `00 04 03 01 01 00 0B 03`, identifying the 48-byte Ultralight EV1 profile. READ_SIG returned 32 zero bytes and Proxmark3 RDV4 reported failed signature verification. Authenticity and exact silicon identity are therefore unverified. Static lock bytes are `08 00`, OTP bytes `DE 04 3E 1D`, and user data is nonzero.

Twenty-two sessions include version, signature, several READ and FAST_READ boundaries, PWD_AUTH with `FF FF FF FF` and `12 34 56 78`, counter, tearing status, and positive and negative WRITE cases. Both password attempts returned short `00`. READ at page `0x0F` rolled over into UID data; READ at `0x10` and FAST_READ across `0x0F`–`0x10` returned short `00`. WRITE to page `0x10` also returned short `00`.

WRITE to page 04 returned ACK `0A`, and readback showed `11 22 33 44`. A second WRITE restored the original `DC 9F 73 2D`, confirmed by readback. The lock, OTP and reported signature data were left alone.

Raw PM3 traces, TSV byte exports, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
