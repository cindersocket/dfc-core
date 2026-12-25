# Protected Ultralight C specimen

    origin: physical-card
    capture-batch: 20261224-02
    capture-status: provisional

UID 049D5042067280, wire ATQA 44 00 and SAK 00. Proxmark3 RDV4 identified MF0ULC, with lock bytes `0F 00` and OTP bytes `53 4C 54 4F`. The client suggested a SALTO Systems card fingerprint. That fingerprint is a heuristic, not a verified issuer identification.

Eight sessions record READ from the start and from user, later and out-of-range pages, an initial 3DES challenge, and unsupported GET_VERSION and FAST_READ requests. Without authentication, READ at pages 04, 10 and 27 returned short `00` replies. AUTHENTICATE step one returned `AF` followed by eight challenge bytes. No keys were supplied and no card data was changed. The reply alone does not separate protection from an out-of-range condition for every address.

Original PM3 traces, TSV byte exports and checksums are included. Exact short-frame bit lengths need independent RF measurement.

The `factory-key-check` session supplied the NXP key's page-order bytes `425245414B4D454946594F5543414E21` directly to PM3. AUTH-1 returned a challenge, AUTH-2 returned short `00`, and the client failed to read page 4. PM3 expects each 8-byte DES component reversed (`49454D4B41455242214E4143554F5946`), so this trace does not test the actual factory key. No memory was changed.
