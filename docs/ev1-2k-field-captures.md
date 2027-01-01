# EV1 2K storage, field loss and configuration order

On December 29, 2026, Proxmark3 recorded 65 sessions with DESFire EV1
045193CA677680. The card reported hardware 04010101001605 and software
04010101041605. The 2,879 APDU exchanges and 60 explicit frame exchanges
are in [hardware](../tests/vectors/desfire/v7/hardware/) under the prefix
`hardware_physical_ev1_2k_pm3_`. Replay classification is pending.
The raw radio log SHA-256 is
`d6a774b1ef796f09bcd82aa74269ba9fc84566c5270e0eb13f52053ef1257a0c`.

## Allocation and reuse

The empty card reported 2,304 bytes free. Each allocation attempt started
with a format and one application with settings 0F01. Standard files fit
2,176 bytes and backup files fit 1,088. Linear and cyclic files held 33
records of 64 bytes or eight records of 268 bytes. The next increment
returned 910E in each case.

The reuse sessions deleted the middle of three files or applications.
Free memory stayed at 608 bytes after file deletion and 448 after
application deletion, including after a field reset. In the file case
the original size fit again. Recreating the application left 384 bytes
free, and only the smaller replacement fit among the sizes attempted.

## Field loss

The first four bytes of a 144-byte file were DEADBEEF. The replacement
was an ascending byte sequence starting at zero. The `loss_` sessions
use WriteData and AdditionalFrame. After field loss the standard file
kept the original marker at 15, 16, 17 and 31 bytes sent. It retained
32 new bytes at 32, 33, 40, 88 and 95 bytes sent and 96 new bytes at
96, 97, 127, 128, 129 and 136 bytes sent. A completed write survived
even after AbortTransaction. The backup file retained DEADBEEF until
CommitTransaction succeeded.

The `isodep_` sessions split a single wrapped command across three
ISO-DEP frames. Both file types returned 917E on the final frame with
144 data bytes. The `short_isodep_` sessions used 40 data bytes and
returned 9100. Neither partial frame sequence changed the marker.

## Permanent settings

The `fixed_disable_format` session disabled formatting while the UID
was fixed. The `fixed_locked_recovery` session cleared the flags.
The `fixed_locked_to_random` session then enabled Random ID, and
`random_locked_recovery` cleared the flags again. Each session committed
12345678 in a backup file before checking format refusal and readback.
Both unauthenticated and authenticated format returned 911C. The data
survived and application deletion succeeded.

The final activation UID began with 80. GetVersion returned zero UID
bytes after Random ID was enabled. Authenticated GetCardUID returned
045193CA677680. The directory ended empty with 1,632 bytes free.
