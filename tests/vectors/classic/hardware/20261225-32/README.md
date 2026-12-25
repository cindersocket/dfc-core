# Third NXP Classic EV1 1K Onity specimen, complete preserved dump

    origin: physical-card
    capture-batch: 20261225-32
    capture-status: verified

Proxmark3 RDV4 identified UID `FB58FB70`, ATQA `04 00`, SAK `08`, hard PRNG, and an NXP Classic EV1 originality signature that verified successfully. Autopwn recovered both keys in every sector and saved all 72 blocks, including originality storage. PM3 classified the hotel credential as Onity. Sector 1 uses Key A and B `8A19D40CF2B5` with `FF 07 80 69` access bytes, matching earlier NXP and Fudan Onity specimens, while its application data is distinct. The card was preserved intact.

Ten wire sessions capture successful Key A reads of populated blocks, correct Key B authentication followed by encrypted READ denials on blocks 4 and 5, a wrong-key authentication failure, and a final unchanged Key A read. This corroborates the NXP Key B denial behavior seen on earlier genuine NXP specimens and contrasts with Fudan Onity cards that return data under the same key and access bytes.

The 10 sessions contain 124 frames. Raw `.trace` files, `.tsv` exports, complete dump, key file, PM3 JSON and log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
