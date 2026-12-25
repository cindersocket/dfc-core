# Factory blank Fudan based Classic 1K with static nonce and restored value transitions

    origin: physical-card
    capture-batch: 20261225-33
    capture-status: verified

Proxmark3 RDV4 identified UID `EDE1BC1A`, ATQA `04 00`, SAK `08`, a Fudan based Classic fingerprint, and static nonce `01200145`. Autopwn recovered factory Key A and B `FFFFFFFFFFFF` in every sector and saved all 64 blocks. All user blocks were zero and every sector trailer had factory access bits before testing.

Scratch blocks 4 and 5 were used. Wire sessions capture Key A and Key B reads, a wrong-key authentication failure, a successful pattern write and readback, restoration to zero, and final zero writes. The PM3 operations log reports value set to 100, increment to 110, decrement to 107, and restore/transfer of 107 to block 5. The corresponding `value-*.trace` files contain only PM3’s final encrypted READ, because the client resets the trace before that read; they are value-state readbacks, not byte-verifiable value-command exchanges. A final autopwn saved all 64 blocks; its complete binary dump and key file match the initial files byte for byte. The card is back in factory state.

Seventeen wire sessions contain 225 frames. Raw `.trace` files, `.tsv` exports, pretest and posttest dumps and key files, PM3 logs, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement.
