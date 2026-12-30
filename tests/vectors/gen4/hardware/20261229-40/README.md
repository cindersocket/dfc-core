# Ultimate Magic Card 03A0, 2026-12-29

    origin: physical-card
    capture-batch: 20261229-40
    capture-status: verified

## Card

One card, sold as Ultimate Magic Card or Gen 4 GTU, whose function `CC` reports version
`00000003A0`. It arrived with UID `04223344`. Most sessions have UID `A1B2C3D4`, a pattern
in the blocks and factory keys. Captured with a Proxmark3 RDV4, client and firmware commit
`029c9b02d6d71fd0ec0e506289f33fa95dfe744a`. The owner authorized destructive tests. The
password was changed and set back to `00000000`. Function `F1`, which fixes the settings
for good, was never sent.

The [ordered inventory](inventory.csv) lists 323 sessions and 41,124 frames, each with an
original PM3 `.trace` and a `.tsv` of it. [SHA256SUMS](SHA256SUMS) covers both. The `bits`
column is as in the [FM11RF08S batch](../../../classic/hardware/20261228-39/README.md).

These are 323 of 604 recorded sessions. The others repeated one of these or only prepared
the card. [sessions.txt](../../replay/sessions.txt) states what they had changed.

## What was sent

| Sessions | Content |
| --- | --- |
| `identify`, `backdoor-*`, `states`, `direct-*`, `functions-*` | Settings commands in each state, and unknown codes |
| `lengths-*`, `password-*` | Settings commands of every length, wrong passwords, a password change |
| `limit-*`, `login-range-*`, `ultralight-*-limit-*` | The last block a reader may use, and when a change counts |
| `shadow-*`, `ultralight-shadow-*` | Each shadow mode, written by a reader and by the settings commands |
| `identity-*`, `ultralight-ntag-uid-*` | UIDs of 4, 7 and 10 octets |
| `ats-*` | RATS and ISO 14443-4 with several ATS and SAK values |
| `ultralight-*`, `at-once-*`, `odd-*` | Ultralight modes, both types set with `F0`, values out of range |
| The rest | The frames of the FM11RF08S batch, all opcodes, nested logins, values and access bits |

## What the card does

- **A settings command** works as soon as the card is selected. A wrong password or an
  unknown code leaves it deaf until the field goes. After a login or a page read it
  overlooks one such command.
- **The report** (`C6`) sets the last block back to `6B` and ends the selection.
- **New settings** count from the next wake-up.
- **SELECT** needs no UID and no CRC. The card goes by the bit count alone.
- **A login answer** is checked for its parity only, so one wrong answer in 256 gets in.
- **An Ultralight C login** succeeds with any key and guards nothing.
- **As a DESFire** it has the SAK and an ATS. Every command gets `6D00`.
- **Ultralight modes** 0, 1 and 3 behave alike.

## Not reproduced

Eight sessions are replayed whole, but for the frames where one of these shows. There the
emulated card must answer differently. The `except` lines of the list name the frames and
the reason.

- After a report the card is deaf for up to 14 ms. Now and then it sends a stray `9000`,
  or is still selected.
- In four sessions the recorder merged a command with the wake-up after it.
- A login answer with extra bits, and a second command to the ISO layer, drew replies that
  no other session explains.
