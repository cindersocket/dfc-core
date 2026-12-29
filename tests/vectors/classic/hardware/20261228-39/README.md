# FM11RF08S 0590, frames it cannot use, 2026-12-28

    origin: physical-card
    capture-batch: 20261228-39
    capture-status: verified

## Card

The specimen of batches [20261228-35](../20261228-35/README.md) and [36](../20261228-36/README.md), UID `5477CD08`, factory keys. Captured with a Proxmark3 RDV4, client and firmware commit `029c9b02d6d71fd0ec0e506289f33fa95dfe744a`. The owner authorized destructive tests. Blocks 4 and 5 were written and restored. The `state-*` sessions read blocks 0, 4 and 5 before and after each part, and agree.

The [ordered inventory](inventory.csv) lists 76 sessions and 8,117 frames, each with an original PM3 `.trace` and a `.tsv` of it. [SHA256SUMS](SHA256SUMS) covers both.

The `bits` column is exact. A frame sent with parity of the reader's choosing, as every encrypted one is, is stored as it went: eight data bits, one parity bit, and so on. So is its reply, unless that has four bits. For such a request the column counts the parity bits too.

Most entries of a session end with a probe: a login, then REQA and WUPA for as long as nothing answers. It shows whether the card is still selected, idle or halted.

## What was sent

| Sessions | Content |
| --- | --- |
| `ready-*`, `ready-after-uid-*` | Commands before the card is selected |
| `select-damaged-*`, `anticollision-*` | SELECT with wrong parity, CRC and UID; anticollision stopped at every bit |
| `wake-*`, `*-from-halt` | Idle and halted cards |
| `damaged-HLTA`, `damaged-LOGINB`, `lengths-HLTA-*`, `lengths-LOGIN*`, `lengths-WRITE-*`, `malformed-*` | Selected, with no login |
| `login-*` | Damaged, short, wrong and interrupted answers to the challenge, and 256 parity patterns on a wrong answer |
| `damaged-*` and `lengths-*` in lower case, `partial-read`, `plain-in-session` | After a login |
| `data-replaced`, `value-operand-*` | Between the two halves of a write or a value command |

Damaged login, READ and WRITE commands with no login are missing. They were sent, but not kept.

## What the card does

- **A login answer** counts even when all eight of its parity bits are wrong. A wrong answer gets silence with every parity pattern, so this card gives no hint about its keys.
- **A command** with a good opcode and address but a damaged CRC gets a four-bit `05`. Wrong parity in the CRC counts as damage to it. Wrong parity in the opcode or address gets silence, as does any wrong length.
- **A damaged login command** gets silence in every case.
- **Damaged data** of a write gets `05` whether the parity or the CRC is wrong. Any other length gets silence.
- Each of these ends the session, and the card must be selected again.
- **Anticollision** that stops inside an octet is answered from that bit on. The parity bit that follows covers all eight bits of the octet except the last one the reader sent. NXP's Ultralight cards cover all eight.
