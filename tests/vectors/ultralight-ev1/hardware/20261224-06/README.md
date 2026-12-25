# Fifth small NXP Ultralight EV1 specimen

    origin: physical-card
    capture-batch: 20261224-06
    capture-status: provisional

UID 04B24B1A7F1D90, wire ATQA `44 00`, SAK `00`, GET_VERSION `00 04 03 01 01 00 0B 03` (MF0UL1101). Proxmark3 RDV4 verified the originality signature. Lock and OTP bytes are zero, counters are zero, and configuration pages 16 and 17 read `00 00 00 FF` and `00 05 00 00`.

Nine sessions cover GET_VERSION, READ_SIG, the final user page, configuration-page READ, an out-of-range READ at page 20 (`0x14`), factory and wrong-password PWD_AUTH, READ_CNT, and CHECK_TEARING_EVENT. The out-of-range READ returned short `00`. Factory password `FF FF FF FF` returned PACK `00 00`; incorrect password `12 34 56 78` produced no reply. No memory was changed.

Raw PM3 traces, TSV byte exports, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
