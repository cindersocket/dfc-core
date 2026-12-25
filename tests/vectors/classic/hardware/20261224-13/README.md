# Locked sector 1 after standard wipe

    origin: physical-card
    capture-batch: 20261224-13
    capture-status: provisional

Specimen 03, UID 4AF3626B, Proxmark3 RDV4. An authorized standard wipe succeeded on most blocks but failed on sector 1 trailer block 7. Both recovered sector 1 keys authenticated and read its visible trailer as `00 00 00 00 00 00 70 FF 08 69 00 00 00 00 00 00`. Access bytes decode to condition 100 for the data blocks and 110 for the trailer. Both standard attempts to write the factory trailer were rejected. A fresh read confirmed unchanged access bytes.

`sector1-a.trace` is an incomplete earlier attempt and has only an authentication exchange. `wrong-key.trace` records failed factory-key authentication. The other traces show data and trailer reads or the rejected trailer write. Raw binary recordings and byte-level TSV exports are checksummed. The client displayed four-bit rejection annotations for short replies. The binary format stores a byte container, so the TSV conservatively records eight bits for those replies. Exact short-frame length needs an independent RF recorder. Do not infer that the wipe restored this sector.

`auth-recovery.trace` accompanies a client sequence that returned `04` for factory Key A, then `0A` for the recovered Key A and zero bytes for block 4. The device recording contains the later encrypted exchange. It does not independently establish the intermediate selection and recovery sequence, so use the client result only for that claim.
