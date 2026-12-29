# FM11RF08S 0590 command decoder, 2026-12-28

    origin: physical-card
    capture-batch: 20261228-36
    capture-status: verified

## Card

The specimen of batch [20261228-35](../20261228-35/README.md), UID `5477CD08`, ATQA `04 00` on the wire, SAK `08`. Captured with a Proxmark3 RDV4, client and firmware `v4.23346-2603-g029c9b02d-suspect`. The owner authorized destructive tests. Blocks 4, 5 and the trailer of sector 2 were changed and restored: `final-backdoor-normal-masked.bin` and `final-backdoor-hidden.bin` equal the final images of batch 35.

Each `.trace` is one session. The matching `.tsv` gives its frames with their measured bit length. The `.commands` files are the exact input, in order, and the `.log` files the client's output. Home directory names read `/Users/OPERATOR`, and the traces' temporary folder was removed from the paths.

## What was sent

| Sessions | Content |
| --- | --- |
| `raw-opcode-*` | Every opcode `00` to `FF` on block 4, then a READ: with Key A, with the backdoor key, and with no login |
| `raw-login-variant-*` | Logins `60` to `6F` with Key A, Key B and the backdoor key, all different, then as nested logins |
| `raw-login-block-*` | Logins `60` and `64` for all 256 block numbers |
| `raw-write-variant-*`, `raw-write-length-*`, `raw-denied-*` | `A0` to `AF` with data; `A1`, `A2`, `A8` and `AF` with 1 to 18 octets; writes the card denies |
| `raw-value-variant-*`, `raw-transfer-*` | `B0` to `EF` on value blocks |
| `raw-silent-address-*`, `raw-after-*` | `50` and `FF` for all 256 block numbers; REQA and WUPA after silence and refusals |
| `raw-final-block-*` | The whole card through the backdoor at the end |

## What the card does

- A command for a block that does not exist gets a four-bit `04`, HALT included. Blocks `00` to `3F` and `80` to `87` exist. A login for any other block gets no reply.
- Otherwise the first digit of the opcode selects the command.
- `3x` reads. `5x` halts, with any existing block number.
- `6x` is a login. Bit 0 selects Key B and bit 2 the backdoor key. Bits 1 and 3 have no effect.
- `Ax` is a write. `A1` to `AF` are acknowledged when `A0` would be, but the data gets no reply and is not stored, at any length tried.
- `Bx` is a transfer. With a value pending, `B1` to `BF` get no reply and store nothing. With none, they get `04` as `B0` does.
- `Cx` is a value command: the low two bits select decrement (0), increment (1) or restore (2 and 3).
- `Fx` gets no reply. The card returns to idle, where REQA wakes it.
- Every other opcode gets `04` and also returns the card to idle.
