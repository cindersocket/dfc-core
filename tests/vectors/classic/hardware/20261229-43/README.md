# Genuine NXP Classic EV1 1K and frames it cannot use, 2026-12-29

    origin: physical-card
    capture-batch: 20261229-43
    capture-status: verified

## Card

UID `7AF4070F`, ATQA `0400`, SAK `08`, block 0 `7AF4070F86880400C823002000000021`. Its originality signature verifies against NXP's public key, and the challenge generator is the strong one. Captured with a Proxmark3 RDV4, client and firmware commit `029c9b02d6d71fd0ec0e506289f33fa95dfe744a`.

It was an issued test credential. `as-found` reads it before any change. The owner authorized erasing it, and sectors 0 and 1 then got factory keys and zero data. No access bits changed afterwards.

The [ordered inventory](inventory.csv) lists 192 sessions and 35,176 frames, each with an original PM3 `.trace` and a `.tsv` of it. [SHA256SUMS](SHA256SUMS) covers both. The `bits` column is as in batch [20261228-39](../20261228-39/README.md). Thirteen more sessions only read back memory. All 205 matched the emulated card.

## What the card does

This is the reference for a Classic without any behavior flag.

- **A damaged frame** of the right length gets a four-bit `05`, whether its parity or its CRC is wrong. It is `01` for a value operand, and while a value waits for its transfer. A frame of any other length gets silence. Each of these ends the session, and the card must be selected again.
- **HALT** works with any octets behind it, up to twelve in the frame.
- **A block past the end** gets `04` for a login.
- **Value operands** count without their top bit. Adding `80000001` adds one. A result that does not fit is refused with `04`, and so is subtracting zero from a negative value.
- **A transfer** empties the transfer buffer. A second one is refused.
- **Login codes** other than `60` and `61` are refused with `04`.
- **Key B** can log in when the access bits make it readable, and every command after that is refused.
- **Sector 16** takes a login with either of its known keys and then refuses every read. Sector 17 shows its data to Key B and its access bits to both keys.
