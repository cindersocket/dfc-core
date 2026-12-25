# Fourth small NXP Ultralight EV1 specimen

    origin: physical-card
    capture-batch: 20261224-05
    capture-status: provisional

UID 048AB7BA7E1191, wire ATQA `44 00`, SAK `00`, GET_VERSION `00 04 03 01 01 00 0B 03` (MF0UL1101, 48-byte user memory). Proxmark3 RDV4 reported a valid originality signature. Configuration pages 16 and 17 read `00 00 00 FF` and `00 05 00 00`.

Eight sessions cover GET_VERSION, READ_SIG, last-page READ, configuration-page READ, factory PWD_AUTH, wrong-password PWD_AUTH, counter READ_CNT, and CHECK_TEARING_EVENT. Factory password `FF FF FF FF` returned PACK `00 00`; incorrect password `12 34 56 78` produced no reply in this capture. The factory password was tested as a state check, and no memory was changed.

Raw PM3 traces, TSV byte exports, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
