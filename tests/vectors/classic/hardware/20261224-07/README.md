# SET_MOD_TYPE at the existing setting

    origin: physical-card
    capture-batch: 20261224-07
    capture-status: provisional

Same RDV4 and specimen as [batch 04](../20261224-04/README.md), using sector 0 authentication. NXP MF1S50YYX_V1 section 11, Figure 14 and Table 19 identify byte 11 of block 0 as the modulation status. The original 20 hex denotes strong modulation. Requesting that same mode gave 04 after Key B and 0A after Key A. Fresh Key A reads after each command matched all 16 bytes of the baseline. No mode transition or RF amplitude measurement is claimed.
