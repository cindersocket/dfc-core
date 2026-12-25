# NXP Classic EV1 1K DORMA/KABA hotel specimen, complete preserved dump

    origin: physical-card
    capture-batch: 20261225-30
    capture-status: verified

Proxmark3 RDV4 identified UID `6BA9925C`, ATQA `04 00`, SAK `08`, hard PRNG, and an NXP Classic EV1 originality signature that verified successfully. Autopwn recovered both keys in all sectors and saved 72 of 72 blocks, including originality storage. MAD v1 has a valid CRC and assigns sectors 1–2 to AID `9051`, which PM3's application directory identifies as DORMA/KABA hotel access. Sector 1 contains nonzero application data and uses Key A `F60EADCC27A0`, Key B `58FFBF49BDA8`, and access bytes `78 77 88 04`. This is a non-HID hotel credential and was preserved intact.

Twelve wire sessions capture Key A and Key B reads of sector 1, a wrong-key authentication failure, reads from factory and keyed sectors, a failed direct read of originality block 69, and an unchanged final block 4 read. The complete binary dump, key file, JSON, PM3 autopwn and MAD transcripts, raw `.trace` files, `.tsv` exports, and SHA-256 checksums are retained. The sessions contain 151 frames. Exact short-frame bit lengths require independent RF measurement.
