# MIFARE Ultralight C captures

[Physical batches](hardware/) include genuine NXP MF0ICU2 cards, Feiju FJ8010 compatible specimens, positive and negative 3DES authentication, protected reads, writes, key rotation, locks, counters, and failure responses. The [hardware evidence index](../../../docs/mifare-family-hardware-evidence.md) summarizes coverage and known limits. Run `python3 -B tests/check_ultralight_c_captures.py` from the repository root.

[Batch 20261228-28](hardware/20261228-28/README.md) adds verified USCUID-UL variant 2 captures, including 118 four-bit ACK/NAK replies established from RF timing. Its batch-local integrity and cryptographic checks cover 217 sessions and nine complete 3DES handshakes. The shared inventory checker also covers this batch.

[Batch 20261228-29](hardware/20261228-29/README.md) records a genuine NXP MF0ICU2 through 16 protection profiles, key changes, Type 2 storage, counter saturation and complete static and high locks. It contains 853 physical sessions, with 645 four-bit ACK/NAK timings and nine independently checked 3DES handshakes.

[Batch 20261228-37](hardware/20261228-37/README.md) returns to that card once it is fully locked, for everything that does not need writable memory: damaged and misshapen frames in each state, anticollision stopped at every bit, every opcode, page and key number, and halted cards. It holds 234 sessions and 49,075 frames.

[Batch 20261229-38](hardware/20261229-38/README.md) covers field resets between compatibility write stages, counter carry, OTP and the boundary between static and high page locks on a second specimen.

[Batch 20261229-39](hardware/20261229-39/README.md) continues with paired direct and compatibility counter increments, partial lock updates and readback of every user page.

[Batch 20261229-40](hardware/20261229-40/README.md) compares an unidentified compatible fob with the NXP and USCUID specimens through counter saturation and mixed locks.

The user supplied candidate 3DES keys for eleven NXP cards. [Five authenticated and are classified Saflok](saflok/confirmed.csv); [two failed in both PM3 byte orders](saflok/not_saflok_by_key.csv); [four await hardware testing](hardware/PROVIDED_ULC_KEYS.csv). The [provenance index](hardware/ULC_PROVENANCE_REVIEW.csv) records every UID and observed unauthenticated READ boundary. Failed key tests establish only the user’s exclusion rule for Saflok. The full UID/key list is retained because the user authorized publishing these test-card keys.

An authenticated dump’s pages `2C`–`2F` contain PM3’s inserted input key, not card-observed bytes. Direct authenticated READ of page `2C` failed on the confirmed specimens. The authenticated configurations observed so far report AUTH0=`0A`, AUTH1=`00`. The first rejected unauthenticated READ start is `0A`, although a READ starting at `09` exposes bytes through `0C`.

[Replay order](replay/sessions.txt) drives the emulated card through these recordings. The [Ultralight README](../ultralight/README.md#replay) explains the entries.
