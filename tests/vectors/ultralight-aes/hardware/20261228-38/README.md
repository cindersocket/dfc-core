# Ultralight AES 048997F2F02190, frames it cannot use

    origin: physical-card
    capture-batch: 20261228-38
    capture-status: verified

The card of [batch 20261228-01](../20261228-01/README.md), as that batch left it:
keys 0 and 1 locked out, configuration and signature locked, every counter full.
Captured 28 December 2026 with a Proxmark3 RDV4, client and firmware commit
029c9b02d6d71fd0ec0e506289f33fa95dfe744a. Pages 09, 26 and 27 can still be written.
`write-*` stores a value in each and restores the zeros. The `state-*` sessions read
the whole card before and after each part, and agree.

The [ordered inventory](inventory.csv) lists 194 sessions and 52,927 frames, each
with an original PM3 `.trace` and a `.tsv` of it. [SHA256SUMS](SHA256SUMS) covers
both. `python3 -B tests/check_ultralight_aes_captures.py` verifies them, and the
replay suite reproduces every session.

The method, the `bits` column and the frames with wrong parity are those of
[Ultralight C batch 20261228-37](../../../ultralight-c/hardware/20261228-37/README.md).
[parity-errors.tsv](analysis/parity-errors.tsv) lists 107 such requests.

## What the sessions cover

| Sessions | Content |
|---|---|
| `damaged-*`, `lengths-*`, `malformed-*` | Every command with a wrong CRC, wrong parity or a wrong length |
| `codes-*` | All 256 opcodes with one, two and six octets |
| `read-pages-*`, `fast-read-*`, `write-pages-*` | All page numbers, and ranges across each boundary |
| `login-*`, `count-*`, `increment-*`, `signature-*` | All key, counter and signature numbers, and frames after a refused login |
| `ready1-*`, `ready2-*` | Commands before the card is selected, READ of every page among them |
| `anticollision-*`, `select-*` | Anticollision stopped at every bit, wrong bits, damaged SELECT |
| `halt-*`, `wake-*`, `*-from-halt` | HLTA in every form, and cards woken from HALT |

`damaged-WRITE` was sent one octet short and shows only that. `write-damaged-*` has
the damaged writes.

## Findings

- **Unknown commands** get silence, unlike on NXP's Ultralight C. COMPATIBILITY_WRITE
  is one of them.
- **Known commands** at the right length get NAK 1 for a wrong CRC or parity, and
  silence at any other length.
- **HLTA** is held to the same rule: wrong parity gets NAK 1 and `5001` gets NAK 0.
  Neither halts the card. The Ultralight C halts in spite of wrong parity.
- **Before selection** an intact READ of pages 00 to 0F selects the card. Such a READ
  wraps to page 00 after page 0F. READ of any later page, and every other command,
  gets silence. SELECT and READ need a good CRC here.
- **Anticollision** that stops inside the check octet of a cascade level gets
  silence. At every earlier bit the card answers.
- **Key 2**, the originality key, gets NAK 4 like the other two, although no login
  with it had been tried. Keys from 03 on get NAK 0. How key 2 answers on a card that
  is not locked out was not captured.
- **After a refusal** the card hears the next frame at once, 515 µs later at least.
  The Ultralight C is deaf for 1.37 ms.
