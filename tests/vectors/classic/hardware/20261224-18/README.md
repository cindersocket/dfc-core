# Fudan based Classic 1K, Saflok credential and verified wipe

    origin: physical-card
    capture-batch: 20261224-18
    capture-status: provisional

Proxmark3 RDV4 observed UID `F5C41D45`, ATQA `04 00`, SAK `08`, a weak PRNG, a Fudan based fingerprint, and a dormakaba Saflok guest-key fingerprint. The UID was reported as re-used. PM3 decoded an expired guest credential with a valid checksum. The user authorized retaining card data in the corpus and erasing PACS credentials. No manufacturer block or authenticity storage was changed.

`prewipe-dump.bin` and `.json` are the complete 64-block dump produced after PM3 recovered all sector keys. `prewipe-keys.bin` preserves the matching key file. Key B was `FFFFFFFFFFFF` in every sector. Key A was `216266CDE4DB` in sector 0 and sectors 4–15, `2A2C13CC242A` in sector 1, and `FFFFFFFFFFFF` in sectors 2–3. All trailers had factory access bits `FF 07 80 69`. Credential data was present in blocks 1–2, 4–5, 8–9, and 16–18 and 20. The prewipe trace sessions show representative Key A and Key B reads across those sectors and a failed factory-Key-A attempt in sector 1.

After re-identifying UID `F5C41D45`, PM3's standard `hf mf wipe` command used the recovered key file. `wipe.log` records success for blocks 1–63 and explicitly skips block 0. A fresh PM3 key recovery found factory Key A and B in every sector and dumped all 64 blocks again. `postwipe-dump.bin` is independently checked against the factory pattern: block 0 exactly matches the prewipe dump, every other data block is all zero, and every trailer is `FF FF FF FF FF FF FF 07 80 69 FF FF FF FF FF FF`. Twenty-four blocks changed. Postwipe traces include factory-key reads, zero data, and rejection of the removed sector-1 Key A. The complete prewipe and postwipe PM3 summaries are retained as `.log` files.

The 20 wire sessions contain 252 frames. Raw `.trace` files, `.tsv` byte exports, complete card dumps, recovered key files, PM3 JSON, logs, and SHA-256 checksums are retained. Encrypted Classic wire data is distinct from PM3's decrypted dump bytes. Exact short-frame bit lengths require independent RF measurement.
