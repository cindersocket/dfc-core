# Second small NXP Ultralight EV1 specimen

    origin: physical-card
    capture-batch: 20261224-03
    capture-status: provisional

UID 0467111A2F1C94, wire ATQA 44 00 and SAK 00. Proxmark3 RDV4 returned version `00 04 03 01 01 00 0B 03`. The client reported successful verification of this card's distinct originality signature. Eight sessions record GET_VERSION, READ_SIG, the final page, out-of-range READ, FAST_READ for the last two pages and across the boundary, counter zero and tearing status. READ at page 0F rolled over to UID pages. READ at 10 and FAST_READ 0F–10 returned short `00` responses. No memory was changed.

Original binary traces, TSV byte exports and checksums are retained. Client signature verification is a reported result, while the signature bytes themselves are in the raw capture.
