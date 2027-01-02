# Ultralight C-compatible fob, UID 04C464FAE4B380

    origin: physical-card
    capture-batch: 20261229-40
    capture-status: verified

Proxmark3 recorded 524 selected sessions and 7,296 frames on December 29,
2026. The [inventory](inventory.csv) gives acquisition order, and
[SHA256SUMS](SHA256SUMS) covers the 1,048 trace and TSV files. ATQA was
4400 on the wire and SAK was 00. The package label was reported as
BQ-ULCYSK2-10G, X004PXPFD. The manufacturer remains unknown.

## Comparison

The [identification log](diagnostic/observations.csv) includes three
incomplete selections, stored separately in the diagnostic folder.
After selection, GET_VERSION and FAST_READ each went unanswered ten
times. READ_SIG returned a four-bit 00 nine times. All ten reads at
page 2C returned 00. The reader received nine valid page 00 reads and
ten valid page 28 reads in this series.

This matches the [USCUID-compatible specimen](../20261228-28/README.md)
on those unsupported version, fast read and signature requests. The
[NXP control](../20261228-29/README.md) replied 00 to all three.
The [Feiju specimen](../20261224-13/README.md) also stayed silent on
version and fast read. These results support a compatible implementation
but do not identify a particular chip.

## Writes and persistent state

After identification, each session read page 00 to check identity before
the recorded operation. Readback used a fresh selection. The user series
covered 12 pages with direct writes, compatibility writes, field removal
between stages and restoration. All 44 readable pages matched at restore.

The counter started at zero. Initialization to FF00 and 16 pairs of
increments took it to FFF0. For each n from 0 to 15, direct writes used
n and compatibility writes used F0+n with nonzero trailing data. Both
added n. At FFFE an increment of two was refused and one succeeded.
At FFFF three repeated comparisons per write command accepted zero
and refused one, preserving FFFF. This matches the USCUID specimen.
The NXP control refused zero at FFFF. After the counter was locked,
even the direct zero write was refused.

The [mixed lock series](../20261229-39/README.md) gave the same page
boundaries. Pages 05, 07, 0F–13 and 1C–23 refused writes. The other
21 accepted markers and were restored. Final static lock bytes were
A780, OTP was 07000081, page 28 was 73100000 and the counter was FFFF.
All 144 user bytes matched the initial image. Keys and authentication
settings were untouched.

## Recording limits

Two reads, counter-masked-f2-read and boundary-1f-read, have no recorded
response. Both immediate retries succeeded. The counter-plus-one-read
trace includes two unanswered wake-ups before selection. Treat these as
RF observations. The traces preserve the original frames. There were
221 short 0A replies and 60 short 00 replies. The replay list uses the
observed compatibility settings. No emulator replay was run.
