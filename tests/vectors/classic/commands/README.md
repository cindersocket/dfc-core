# Commands to a genuine MIFARE Classic EV1 1K

Fifteen short captures from one blank NXP card, UID `40CA4FC9`. They came from an
earlier conformance project and record commands and answers, not the frames on air.
That keeps them out of `../hardware`, whose traces hold every bit.
`ev1_1k_capture.log` is the session they were taken from.

`tests/test_dfc_mfc.c` runs them, `/mfc/genuine-ev1`, against a blank card.

| Line | Meaning |
|---|---|
| `raw <hex> => <answer>` | Octets sent without a session. `/7` gives the bits of a short frame, and `raw crc` adds the CRC |
| `block<n>: <hex>` | A block of the card beforehand |
| `auth <A or B> <block> <key> => open` or `refused` | A login. A login that succeeds but leaves every command refused counts as `refused` |
| `send <hex> => <answer>` | A command inside the session, in plain text |
| `field-off` | The field goes away. The memory stays |
| `assert image.block[<n>] = <hex>` | A block of the card afterwards |

An answer is octets, `ack`, `nak` or `silent`. A `nak` is 4, as everywhere in the log.

The log sums the session up and leaves some steps out. Seven steps of these files are not
in it: the reads of blocks 5, 6 and 8 in a blank sector, the read after a refused increment,
and the value blocks written before a decrement and a restore.
`tests/test_classic_vectors.py` lists them and checks every other step against the log.

One step is unconfirmed. In `hardware_ev1_1k_activation.vec` the card ignores a second
REQA and then answers anticollision without another wake-up. The emulator goes back to
IDLE after the ignored REQA, as ISO/IEC 14443-3 has it, so the test wakes it again first.
A trace from a genuine card would settle it.
