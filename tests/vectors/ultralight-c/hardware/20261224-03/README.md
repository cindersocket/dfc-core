# Protected Ultralight C specimen

    origin: physical-card
    capture-batch: 20261224-03
    capture-status: provisional

UID 044A4662291589, wire ATQA `44 00` and SAK `00`. Proxmark3 RDV4 identified MF0ULC and reported an NXP wafer record. Lock bytes and OTP bytes are all zero. The client also showed a `GT23SC4489` fingerprint; its meaning has not been independently verified.

Nine sessions capture READ at pages 00, 04, 10, 27 and 2C, the first 3DES authentication challenge, unsupported GET_VERSION and FAST_READ, and a full authentication attempt using the NXP key's page-order bytes `425245414B4D454946594F5543414E21` directly as the PM3 argument. Page 04 returned data. The later and out-of-range reads returned short `00` responses. AUTH-1 returned `AF` and eight challenge bytes. AUTH-2 received short `00`. PM3 expects each 8-byte DES component reversed (`49454D4B41455242214E4143554F5946`), so the actual factory key was not tested. No memory was changed.

Raw PM3 traces, TSV byte exports, and SHA-256 checksums are included. Exact short-frame bit lengths require independent RF measurement.
