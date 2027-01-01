# Genuine NXP Ultralight C, frames it cannot use

    origin: physical-card
    capture-batch: 20261228-37
    capture-status: verified

UID 04456732C27B80, ATQA wire bytes 4400, final SAK 00: the card of
[batch 20261228-29](../20261228-29/README.md), as that batch left it, with every
lock set, the counter full and the delivered key in place. Captured 28 December
2026 with a Proxmark3 RDV4, client and firmware commit
029c9b02d6d71fd0ec0e506289f33fa95dfe744a. Nothing in this batch changes the card.
`final-state` reads it back.

The [ordered inventory](inventory.csv) lists 234 sessions and 49,075 frames, each
with an original PM3 `.trace` and a `.tsv` of it. [SHA256SUMS](SHA256SUMS) covers
both. `python3 -B tests/check_ultralight_c_captures.py` verifies them, and the
replay suite reproduces every session.

## Reading the frames

Most sessions repeat one pattern: bring the card to a state, send one frame, then
READ page 0, REQA and WUPA until one is answered. That shows whether the card is
still active, in IDLE or in HALT.

`bits` counts the data bits on air, from the frame's duration. Unlike the older
batches it gives a short reply its four bits. A frame that ends inside an octet
has fewer bits than its octets hold.

To send wrong parity the reader needs raw mode, and then stores data and parity as
one run of nine-bit groups. For such a request `bits` counts the whole run, and
[parity-errors.tsv](analysis/parity-errors.tsv) lists its octets and the wrong
parity bits. The reply, except for a four-bit one, is stored the same way:
`04B45D04` in `select-1-damaged-1` is SAK 04 with its CRC, and `048A9C71…` in
`ready1-read-damaged` is page 0. After anticollision that stops inside an octet, the reply starts with the rest
of that octet, and is stored from its first bit on.

The recorder's 16-bit duration stops at 65,535, so the 64-octet frame of
`long-frames` has its length from the stored octets.

## What the sessions cover

| Sessions | Content |
|---|---|
| `malformed-*`, `lengths-*`, `long-frames` | Frames without a CRC, with a wrong CRC or parity, too short, too long, or ending inside an octet |
| `codes-*` | All 256 opcodes with one, two and six octets, and some with 17 |
| `read-pages-*`, `write-pages-*`, `compatible-write-pages-*`, `login-numbers-*` | All 256 page and key numbers |
| `write-*`, `compatible-write-*` | Damaged writes, and what may follow the first step of COMPATIBILITY_WRITE |
| `login-*` | Second, interrupted, replayed and reflected logins, and wrong answers to the challenge |
| `ready1-*`, `ready2-*` | Commands before the card is selected, and the READ of page 0 that selects it |
| `anticollision-*`, `select*` | Anticollision stopped at every bit, wrong bits, damaged SELECT |
| `halt-*`, `wake-*`, `*-from-halt` | HLTA in every form, and cards woken from HALT |
| `other-protocols` | RATS, blocks, and commands of other cards |

## Findings

- **Unknown commands.** With a good CRC they get NAK 0, otherwise NAK 1. This holds
  for any length from two octets on, so `6363`, the CRC of nothing, gets NAK 0. One
  octet alone gets silence.
- **Known commands.** At the right length, a wrong CRC or parity gets NAK 1. At any
  other length they get silence. `1A` is known only when `00` follows, and is
  unknown once a login has begun or succeeded.
- **HLTA** works with wrong parity. A wrong CRC gets NAK 1 and `5001` gets NAK 0;
  neither halts the card.
- **After a challenge** READ, both writes and HLTA are recognised but not run: they
  get silence, or NAK 1 when damaged.
- **COMPATIBILITY_WRITE** to a page that cannot be written gets NAK 0 at the first
  step. Pages 02 and 28 still take writes that add nothing to full locks.
- **Before selection** the card overlooks a wrong CRC, and wrong parity over it, in
  SELECT and in READ of page 0. Any other command sends it back to waiting.
- **After any error** the card waits in IDLE, or in HALT if it had been halted
  earlier in the same field.
- **After a refusal** the card hears nothing for about 1.37 ms. The latest wake-up it
  missed came after 1,383 µs, and the earliest it answered after 1,364 µs.

The MF0ICU2 data sheet, revision 3.5, documents the NAK codes and the return to
IDLE or HALT. "BREAKMEIFYOUCAN!" (IACR ePrint 2026/100, appendix B) tabulates
similar tests of this chip and of its clones.
