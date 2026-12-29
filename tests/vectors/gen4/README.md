# Ultimate Magic Card vectors

The Ultimate Magic Card, also sold as Gen 4 GTU, poses as a MIFARE Classic or an
Ultralight. Commands that start with `CF` and a password set its UID, ATQA, SAK, ATS and
more. It has a [profile of its own](../../../src/dfc_gen4.h), which repeats its faults.

[Physical batch 20261229-40](hardware/20261229-40/README.md) has 322 sessions and 41,074
frames of version 03A0. `python3 -B tests/check_gen4_captures.py` checks hashes, exports,
frame counts and order.

[Replay order](replay/sessions.txt) drives the emulated card through them in
`tests/test_dfc_mifare_replay.c`. Its first lines explain the entries.
