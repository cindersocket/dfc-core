# NXP Ultralight EV1 small variant

    origin: physical-card
    capture-batch: 20261224-02
    capture-status: provisional

UID 04432C222F1C91, wire ATQA 44 00 and SAK 00. Proxmark3 RDV4 reported version `00 04 03 01 01 00 0B 03`, the smaller Ultralight EV1 variant. The client reported successful signature verification. The signature bytes and all memory bytes are retained in the original binary traces and TSV exports. The user authorized keeping card data in the corpus.

Sixteen sessions cover GET_VERSION, READ_SIG, first and final pages, FAST_READ through the last accessible page, reads crossing and beyond the boundary, counters 0–2, invalid counter index, tearing status, and an unsuccessful all-zero password attempt. READ at page `0F` returned 16 bytes with rollover into UID pages. READ at `10` and FAST_READ spanning `0F` to `10` returned a short `00`. FAST_READ `0E` through `0F` returned eight bytes. The password attempt had no client response. No write operation was sent.

Every binary trace has a TSV byte export and SHA-256 checksum. Exact short-frame bit lengths need independent RF measurement.
