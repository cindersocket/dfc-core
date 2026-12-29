# Fudan FM11RF32N Classic 4K, 2026-12-29

    origin: physical-card
    capture-batch: 20261229-42
    capture-status: verified

## Card

UID `19BD1C4A`, ATQA `0200`, SAK `18`, block 0 `19BD1C4AF21802004644533730563031`, factory keys. Logins `64` and `65` take the backdoor key `518B3354E760`. Captured with a Proxmark3 RDV4, client and firmware commit `029c9b02d6d71fd0ec0e506289f33fa95dfe744a`. The owner authorized destructive tests. Sectors 10 to 15, 38 and 39 keep their last access bits for good.

The [ordered inventory](inventory.csv) lists 116 sessions and 13,210 frames, each with an original PM3 `.trace` and a `.tsv` of it. [SHA256SUMS](SHA256SUMS) covers both. The `bits` column is as in batch [20261228-39](../20261228-39/README.md).

These are 116 of 477 recorded sessions. The others showed what earlier batches show, or only set up and read back memory. All but five matched the emulated card. In those five, the card still knew the sector of a login from before a short loss of field. It had forgotten it after four seconds without one, and a replay starts from there.

## What the card does

It shares the backdoor, the loose opcodes and most of the silence on damage with the FM11RF08S of batch [20261228-35](../20261228-35/README.md). These differ:

- **A login with a bad CRC** gets a four-bit `05`, in the clear before a login and encrypted after one. The FM11RF08S stays silent.
- **Login codes with bit 1 set**, such as `62`, open a sector like `60` does. If the latest login without that bit was for the same sector, whether or not it succeeded, the card then refuses every command. A login inside a session is exempt.
- **A transfer** leaves the value in its buffer, so it can be stored again.
- **Value operands** follow the rules of the genuine card in batch [20261229-43](../20261229-43/README.md).
- **Sectors 32 to 39** have sixteen blocks. Their access conditions apply to blocks 0 to 4, 5 to 9 and 10 to 14.
