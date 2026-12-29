# Fudan Classic 1K with fixed challenges, 2026-12-29

    origin: physical-card
    capture-batch: 20261229-41
    capture-status: verified

## Card

UID `8C6B2D07`, ATQA `0400`, SAK `08`, block 0 `8C6B2D07CD0804006263646566676869`, factory keys. It does not answer the Gen 1a knock. Captured with a Proxmark3 RDV4, client and firmware commit `029c9b02d6d71fd0ec0e506289f33fa95dfe744a`. The owner authorized destructive tests. Sectors 10 and 11 keep their last access bits for good.

The [ordered inventory](inventory.csv) lists 56 sessions and 6,444 frames, each with an original PM3 `.trace` and a `.tsv` of it. [SHA256SUMS](SHA256SUMS) covers both. The `bits` column is as in batch [20261228-39](../20261228-39/README.md), whose frames were sent to this card too.

These are 56 of 355 recorded sessions. The others showed what earlier batches show. All but two matched the emulated card. Those two are dumps taken after an interrupted run whose writes were not recorded.

## What the card does

- **The challenge** of a login is always `009080A2` for Key A and `01200145` for Key B. That of the first login inside a session comes 160 steps later in the generator. It follows the Key B challenge only when both logins use Key B. Later ones in the same session differ each time.
- **A damaged frame** of the right length gets a four-bit `05`, whether its parity or its CRC is wrong. In written data and operands it gets `01`. Any other length gets silence. Each of these ends the session.
- **A damaged login**, or one for a block past the end, gets its `05` in the clear, even inside a session.
- **HALT** works with any second octet.
- **A transfer** empties the transfer buffer. A second one is refused.
- **Key B** can log in when the access bits make it readable, and then has the rights of Key A over the trailer.
- **Anticollision** that stops inside an octet is answered from that bit on. The parity bit that follows covers only the bits sent.
