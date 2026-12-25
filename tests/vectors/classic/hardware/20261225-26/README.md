# MIFARE Mini 0.3K Saflok credential, complete read-only dump

    origin: physical-card
    capture-batch: 20261225-26
    capture-status: verified

Proxmark3 RDV4 identified UID `EE9900BD`, ATQA `04 00`, SAK `09`, MIFARE Mini 0.3K, and a weak PRNG. PM3 recognized a dormakaba Saflok credential with a valid checksum. The card has five four-block sectors, blocks `00`–`13` hex. Autopwn with `--mini` recovered both keys in all five sectors and saved the complete 20-block dump, 60-byte key file, JSON, and recovery transcript. The credential was preserved intact under the user's instruction to wipe only HID credentials.

Fourteen wire sessions capture Key A reads of populated blocks, correct Key B authentication followed by access-denied READ, a wrong-key authentication failure, trailer reads, the final valid trailer at block `19`, an out-of-range block `20` attempt, and a final unchanged block 1 read. The out-of-range attempt produced an authentication error in PM3; it is a protocol-boundary observation, not a decrypted card response. No write or wipe was attempted.

The 14 wire sessions contain 172 frames. Raw `.trace` files, `.tsv` exports, complete dump, key file, JSON, PM3 log, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
