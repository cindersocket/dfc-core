# NXP Classic EV1 1K test card

    origin: physical-card
    capture-batch: 20261224-17
    capture-status: provisional

UID 300A5D00, wire ATQA 04 00 and SAK 08. Proxmark3 RDV4 reported MIFARE Classic EV1 and successfully verified its originality signature with the NXP MFC1C14_x public key. The recovered prewipe sector 1 keys matched the HID keys supplied by the user. The owner authorized removing test credentials. A standard wipe cleared user sectors and reset their keys. Manufacturer block 0 and the EV1 signature storage were outside the wipe range.

The batch retains prewipe failed factory authentication and a sector 15 trailer read. Postwipe captures include the manufacturer block, zero block 4, factory sector 1 trailer, and `hf mf info` selection and signature exchange. The client reports sector 0 and sector 1 factory keys after the wipe. Manufacturer block 0 read `300A5D0067880400C851002000000023`. The signature bytes remain in the raw trace. This batch does not establish that every user sector was read back after wiping.

Raw PM3 traces, TSV byte exports and SHA-256 checksums are retained. No protected credentials are claimed from the exported postwipe capture.
