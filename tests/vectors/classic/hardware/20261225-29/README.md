# Second NXP Classic EV1 1K Onity specimen, complete read-only dump

    origin: physical-card
    capture-batch: 20261225-29
    capture-status: verified

Proxmark3 RDV4 identified UID `DB60FB70`, ATQA `04 00`, SAK `08`, hard PRNG, and an NXP Classic EV1 originality signature that verified successfully. PM3's hotel-key classifier identified Onity. Autopwn recovered both keys in every sector and saved all 72 blocks, including originality storage, the key file, JSON, and a recovery transcript. Sector 1 uses Key A and B `8A19D40CF2B5` with `FF 07 80 69` access bytes, matching the earlier NXP and Fudan Onity specimens. This card has distinct application data and was preserved intact.

Ten wire sessions capture successful Key A reads of populated blocks and the trailer, correct Key B authentication followed by short encrypted READ denials, a wrong-key authentication failure, and a final unchanged Key A read. This independently confirms the NXP Key B denial behavior observed on UID `00A51ABD`, while the Fudan Onity specimens return block data under the same key and access bytes. No write or wipe was attempted.

The 10 wire sessions contain 123 frames. Raw `.trace` files, `.tsv` exports, complete dump, key file, JSON, PM3 log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
