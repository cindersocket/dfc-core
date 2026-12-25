# Protected NXP Ultralight AES specimen

    origin: physical-card
    capture-batch: 20261224-01
    capture-status: provisional

UID 04C068CA7B2190, wire ATQA `44 00` and SAK `00`. GET_VERSION returned `00 04 03 01 04 00 0F 03`. Proxmark3 RDV4 identified MIFARE Ultralight AES and successfully verified its 48-byte originality signature. Lock bytes are `0F 00`; OTP bytes are `55 9B 8D DF`.

Eight sessions record GET_VERSION, READ_SIG, manufacturer READ, protected user READ, READ at pages `0x28` and `0x29`, FAST_READ across that boundary, and a DataProtKey authentication attempt using the all-zero default key. The default key failed in the observed exchange. The unprotected manufacturer pages returned data; the other reads returned short `00`. This specimen's current key and configuration are unknown. No memory was changed.

Raw PM3 traces, TSV byte exports, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
