# Specimen 03, selection and recovery

    origin: physical-card
    capture-batch: 20261224-12
    capture-status: provisional

Proxmark3 RDV4 on the same bench as [01](../20261224-01/README.md). The four-byte UID 4AF3626B, wire ATQA 04 00 and SAK 08 are consistent with a Classic 1K profile. Manufacturer and generation are unconfirmed.

The unauthenticated READ of block 4 returned a four-bit 04. A new REQA and selection succeeded. After HALT the reader recorded no reply to REQA and received 04 00 after WUPA. This adds an independent specimen for the same activation and rejection cases.
