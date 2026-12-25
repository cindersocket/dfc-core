# Fudan specimen 02, selection and rejection

    origin: physical-card
    capture-batch: 20261224-10
    capture-status: provisional

Operator-identified Fudan card C196C6B4, exact model unspecified. Proxmark3 RDV4 client and OS 9ce8a4b6c. Same recorder and [trace format](../20261224-01/README.md) as specimen 01. The single cascade response (ATQA 04 00 on wire, SAK 08) is consistent with a 1K profile. These fields alone do not identify the manufacturer.

READ, WRITE and TRANSFER at block 4 before authentication each returned four bits with value 04. REQA and full selection succeeded afterward without field removal. Compare the corresponding reselect sessions in batch 02.
