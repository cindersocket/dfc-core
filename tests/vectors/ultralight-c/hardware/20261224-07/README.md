# Genuine NXP MF0ICU2, destructive transitions after card change

    origin: physical-card
    capture-batch: 20261224-07
    capture-status: provisional

UID 04DC41A2FA7B80, wire ATQA `44 00` and SAK `00`. The Proxmark3 RDV4 identified this as a genuine NXP MF0ICU2. This card was substituted between the preceding batch and the start of this destructive sequence. Every trace in this batch contains the new UID; the prior batch 20261224-06 remains assigned to UID 041E5F1A0C7B80.

**Important state history:** The card was not re-identified before the first WRITE. Page 04 was written to `11 22 33 44`, then written to `0A D5 91 CC`, which was the recorded original page-04 value of the *previous* card. The original page-04 value of this card was not captured and cannot be recovered from these traces. Page 04 was later locked while containing `0A D5 91 CC`; this is an authorized destructive test state, not a verified restoration. Other readable user pages were captured after this change: page 05 `00 06 01 10`, page 06 `11 FF 00 00`, page 07 zero, and a UID copy in later pages. Page 05 was temporarily changed and restored to its observed value.

The NXP key's page-order bytes `425245414B4D454946594F5543414E21` failed when supplied directly as PM3's argument; PM3 expects `49454D4B41455242214E4143554F5946`, which was not tested on this card. The OTP value before the first write was not captured. A WRITE of `01 02 03 04` was ACKed and **immediately read back exactly**, unlike the first-byte anomaly on the Giantec specimen. A zero WRITE did not clear those bits; a subsequent `10 10 10 10` WRITE produced `11 12 13 14`.

Static lock bit 4 made page 04 read-only. A WRITE to that page returned short `00` and left its contents unchanged. Writing zeroes to the lock page was ACKed but did not clear the bit. Block-lock bit 1 froze further page 04–09 lock changes: attempting to add the page-05 lock bit was ACKed but the lock bytes stayed `12 00`. Setting OTP lock bit 3 yielded final lock bytes `1A 00`; a subsequent OTP WRITE returned short `00`, and OTP readback stayed `11 12 13 14`. Page 05 remained writable after the block-lock, and its test value was restored.

The 32 sessions contain 386 frames. Raw PM3 binary traces, TSV byte exports, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement. Final irreversible state: lock `1A 00`, OTP `11 12 13 14`, page 04 locked at `0A D5 91 CC` with its pre-test value unknown. UID and authentication data were left alone.
