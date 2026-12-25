# Second Classic 4K specimen

    origin: physical-card
    capture-batch: 20261224-15
    capture-status: provisional

UID 899D0A94, wire ATQA 02 00 and SAK 18. Proxmark3 RDV4, same capture setup as batch 14. Four-byte UID and 4K layout are observed. Exact manufacturer and revision are unknown.

The initial Key A reads show factory trailer bytes at block 127, block 143 and block 255, and zero data at block 128. The Key B read of block 128 was denied. Block 128 was then seeded with a valid value block of 100 and address 128. A staged increment by five was followed by a fresh field and read. The value remained 100. A fresh increment and transfer committed 105. The final write restored block 128 to zeros, confirmed by a new read. The trailer at block 143 was still factory configured.

Original PM3 binary traces and byte-level TSV exports have SHA-256 checksums. Client output is recorded in the PM3 session logs. Encrypted short-frame bit lengths require independent RF measurement.
