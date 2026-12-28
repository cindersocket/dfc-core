# MIFARE Ultralight EV1 captures

Eight [physical batches](hardware/) contain NXP small-variant Ultralight EV1 specimens and two EV1-identifying cards whose originality signatures failed verification. The batch READMEs distinguish those identities and record page reads, password/PACK outcomes, counters, locks, and rejected commands. Run `python3 -B tests/check_ultralight_ev1_captures.py` from the repository root to verify the raw traces, TSV exports, inventories, and checksums.

Keep failed originality signatures distinct from genuine NXP attribution. Every recorded short reply lasts as long as four bits; see the [hardware evidence](../../../docs/mifare-family-hardware-evidence.md).

[Replay order](replay/sessions.txt) drives the emulated card through these recordings. The [Ultralight README](../ultralight/README.md#replay) explains the entries.
