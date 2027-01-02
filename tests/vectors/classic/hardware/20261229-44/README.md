# Seven-byte UID selection on a user-identified Magic Gen3

    origin: physical-card
    capture-batch: 20261229-44
    capture-status: verified

On 2026-12-29 Proxmark3 recorded 33 field sessions and 433 frames.
The [inventory](inventory.csv) gives acquisition order. [SHA256SUMS](SHA256SUMS)
covers the original binary traces and TSV exports. Only public Type A
selection and HALT commands were sent. The operator supplied the Gen3
identification. Neither the chip model nor memory size was independently
verified. Keep these observations separate from genuine NXP EV1 evidence.

UID 041219C3CC9802 returned ATQA 4400 in wire order. The cascade responses
were 8804121987 and C3CC980295. Intermediate SAK was 0C and final SAK was
08. Direct selection succeeded with both known cascade values. Each cascade
also accepted repeated anticollision and matching one- to four-byte prefixes.

All eight mismatched prefixes and two nonmatching SELECTs went unanswered.
WUPA restored selection in each case. REQA after HALT went unanswered until
WUPA. Neither REQA nor WUPA drew a reply while the tag was already active.

The replay list uses the 1K profile as a selection fixture. These frames
exercise neither memory nor authentication. Replay has not been run.
