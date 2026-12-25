# Ultralight C specimen

    origin: physical-card
    capture-batch: 20261224-01
    capture-status: provisional

UID 048FDCB6021589, wire ATQA 44 00 and SAK 00. Proxmark3 RDV4 identified MF0ULC and reported an NXP wafer record. The exact chip revision is unverified. The eleven sessions cover READ of early, user and later pages, out-of-range response, the first 3DES authentication challenge, and unsupported GET_VERSION and FAST_READ requests. The latter two yielded no client response. Authentication step one returned `AF` plus eight challenge bytes. No completed authentication was attempted.

Page 4 initially read `0B D0 61 68`. A standard four-byte WRITE stored `11 22 33 44`, confirmed by readback. A second WRITE restored the original four bytes, confirmed by a fresh read. Protected or inaccessible later reads returned a short `00` response. This does not by itself distinguish access control from the memory boundary.

Original PM3 binary traces and TSV byte exports have SHA-256 checksums. The user authorized retaining card data in this corpus. Exact short-frame bit lengths require independent RF measurement.
