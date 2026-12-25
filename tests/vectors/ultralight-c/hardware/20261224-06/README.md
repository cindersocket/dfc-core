# Genuine NXP MF0ICU2 protected specimen

    origin: physical-card
    capture-batch: 20261224-06
    capture-status: provisional

UID 041E5F1A0C7B80, wire ATQA `44 00` and SAK `00`. The Proxmark3 RDV4 identified MIFARE Ultralight C MF0ICU2 and reported a genuine PRNG/NXP fingerprint. Lock and OTP bytes were all zero. The card contains nonzero user data and has a protected readable boundary. The NXP key's page-order bytes `425245414B4D454946594F5543414E21` failed when supplied directly as PM3's argument; PM3 expects `49454D4B41455242214E4143554F5946`. The current key and access configuration remain unknown.

Twenty-one sessions cover initial manufacturer and user READs, the last readable four-page window, short `00` responses when a READ window crosses protection, AUTH-1 challenge, failed page-order-key AUTH-2, malformed AUTH-2, unsupported GET_VERSION and FAST_READ, a positive `A0` COMPATIBILITY_WRITE, and negative write cases. Unlike the earlier Giantec specimens, this NXP card returned short `00` for GET_VERSION and FAST_READ rather than no client response. The malformed AUTH-2 had no client reply.

The corrected PM3 client sent one `A0 04` command and a 16-byte data phase; both phases received `0A` ACK. Readback showed that only page 04 changed to `11 22 33 44`, while pages 05–07 retained their original contents. A normal WRITE restored page 04 to `0A D5 91 CC`, confirmed by a fresh READ. A short second compatibility-write phase received no client reply; a first phase with bad CRC returned short `01`. Unauthenticated WRITE to a protected page and out-of-range WRITE returned short `00`. The final READ confirmed the original user data.

Raw PM3 traces, TSV byte exports and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement. No irreversible memory was changed.
