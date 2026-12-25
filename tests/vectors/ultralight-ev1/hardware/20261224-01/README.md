# NXP Ultralight EV1 specimen

    origin: physical-card
    capture-batch: 20261224-01
    capture-status: provisional

UID 044F092A911E94, wire ATQA 44 00, SAK 00. Proxmark3 RDV4 identified the 128-byte Ultralight EV1 variant. GET_VERSION returned `00 04 03 01 01 00 0E 03`. The client reported a successful originality signature check using its NXP Ultralight EV1 public key. This is a client result and does not establish an independent verification implementation.

The fourteen sessions include GET_VERSION, READ_SIG, READ at the first and last areas, FAST_READ in and beyond the mapped range, three counters, invalid counter index, tearing status and an unsuccessful PWD_AUTH with an all-zero password. The explicit short `00` replies to out-of-range READ and invalid counter index are retained. PWD_AUTH produced no client response in the observed run. These commands did not write card memory.

Each raw device trace has a TSV byte-level export and SHA-256 checksum. Exact short-frame bit lengths require independent RF measurement. The exporter is shared with the Classic corpus until a Type A format is added to dfc-core.
