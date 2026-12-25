# Permanent access settings and value blocks

    origin: physical-card
    capture-batch: 20261224-05
    capture-status: provisional

Same device, card and [session format](../20261224-04/README.md) as batch 04. Authentication targets the first block of each sector. Every sector was checked blank before provisioning. Only sectors 2–6 were permanently changed. Each trailer retains the factory keys and GPB 69.

| Sector | Trailer C1 C2 C3 | Access bytes | Factory rewrite A / B |
| --- | --- | --- | --- |
| 2 | 000 | BB4D24 | ACK / reject |
| 3 | 010 | 3B4D2C | reject / reject |
| 4 | 100 | B3CD24 | reject / ACK |
| 5 | 110 | 33CD2C | reject / reject |
| 6 | 111 | 33C5AC | reject / reject |

The two acknowledged writes retained the locked access bytes on readback. The key fields were unchanged in the requested image, so these sessions establish persistence of permissions without testing a key change. No invalid complement encoding was written.

For s{sector}d{offset}{key}, offset 0 has data condition 000, offset 1 has 001 and offset 2 has 110. The offset is not the condition. Each block started as a valid value of 100 with redundant address 04. Test both keys for read, same-value write, increment with transfer, decrement with transfer, restore without transfer and copy from another block using restore and transfer. Credit, debit and final reads distinguish an accepted command from a persistent balance change. When the trailer exposes Key B, a B session rejects even the source operation. Record that outcome separately from a destination denial.

The zero1 and zero2 sessions debit the two value blocks to zero. The blank0 session clears the first block. The four end reads per sector confirm one blank writable block, two valid zero-balance value blocks and the permanent trailer. The value blocks retain their redundant encoding. Sectors 7–15 remain available for further experiments.
