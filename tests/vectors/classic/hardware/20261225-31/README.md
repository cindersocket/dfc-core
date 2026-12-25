# Fourth Fudan based Classic 1K Onity specimen, complete preserved dump

    origin: physical-card
    capture-batch: 20261225-31
    capture-status: verified

Proxmark3 RDV4 identified UID `F9B1994A`, ATQA `04 00`, SAK `08`, weak PRNG, and a Fudan based Classic fingerprint. Autopwn recovered both keys in every sector and saved all 64 blocks. PM3 classified the hotel credential as Onity. Sector 1 has populated application data, Key A and B `8A19D40CF2B5`, and access bytes `FF 07 80 69`, matching earlier Fudan Onity specimens but with distinct data. The card was preserved intact.

Ten wire sessions capture successful Key A and Key B reads of populated blocks, a wrong-key authentication failure, a factory-sector read, and an unchanged final sector 1 read. The sessions contain 126 frames. Raw `.trace` files, `.tsv` exports, complete dump, key file, PM3 JSON and log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
