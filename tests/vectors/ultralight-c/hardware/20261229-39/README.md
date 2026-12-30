# Ultralight C counter operands and lock ordering

    origin: physical-card
    capture-batch: 20261229-39

Proxmark3 captured 371 selections and 4,596 frames on December 29, 2026.
UID 048C7F32C27B80 continued from [the preceding batch](../20261229-38/README.md).
The first read matched its final map. The [inventory](inventory.csv) gives
the acquisition order. Each write has a separate field session for readback.
[Checksums](SHA256SUMS) cover all trace and TSV files. This batch has 168
four-bit 0A replies and 36 four-bit 00 replies. Replay is pending.

## Counter and OTP

For each n from 0 through 15, a direct write with operand n and a completed
compatibility write with operand F0+n followed by ABCDEF each incremented
the initialized counter by n. The counter went from 0121 to 0211 across
these pairs. Direct operands 10, 20, 40 and 80 left it unchanged. FF added
15. Locking the counter at 0220 made both direct write and the first stage
of compatibility write return 00. Values and page numbers are hexadecimal.

OTP accumulated bits from completed compatibility writes and retained
them after writing zero. Freezing the OTP lock while it was clear still
allowed the data write in `otp-after-freeze`. The final OTP was 07000081.

## Lock order and persistence

The previous specimen had individual locks set before the group locks.
Here a group lock froze a mixture of clear and set bits. Later writes
to the lock bytes could receive 0A even when some bits stayed unchanged.

* `static-mixed` requested 8020 in the two lock bytes. Readback changed
  from 0480 to 8480. Page 07 refused a write and 0D remained writable.
* `high-mixed` requested 28 in the first high lock byte. Readback changed
  from 03 to 23. Page 18 accepted a write and 1C refused it.
* `static-simultaneous` and `high-simultaneous` set an individual lock
  and its group lock together. The later requests returned 0A and left
  the lock bytes unchanged.

The boundary sessions cover all 36 user pages. Pages 05, 07, 0F–13 and
1C–23 refused A2 and the first stage of A0. The other 21 accepted a
distinct marker and were restored. All 144 user bytes matched at the
end. Static lock bytes ended at A780 and page 28 at 73100000. Keys and
authentication settings were left alone. These captures use field resets
between commands and do not measure power loss during programming.
