# Third small NXP Ultralight EV1 specimen

    origin: physical-card
    capture-batch: 20261224-04
    capture-status: provisional

UID 04FA3EBA7E1190, wire ATQA 44 00 and SAK 00. Proxmark3 RDV4 returned version `00 04 03 01 01 00 0B 03`. Its originality signature differs from the other EV1 specimens and the client reported successful verification. Eight sessions cover GET_VERSION, READ_SIG, last-page rollover, out-of-range READ, FAST_READ for the final two pages and across the boundary, counter zero and tearing status. READ at page 10 and FAST_READ 0F–10 returned short `00` replies. No memory was changed.

Raw PM3 traces, TSV byte exports and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
