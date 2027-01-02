# Seven-byte Magic Gen3 MIFARE Mini destructive characterization, 2026-12-31

    origin: physical-card
    capture-batch: 20261231-47
    capture-status: verified
    destructive-testing: authorized

## Card and equipment

The tag initially selected as UID `041219C3CC9802`, ATQA `0044`, SAK `09`,
with a five-sector MIFARE Mini layout. This identity matches selection-only
batch `20261229-44`. All sectors started with factory keys, factory access
conditions and zero user data. Its original unauthenticated Gen3 block was
`041219C3CC980200648E859441103807`.

Captures used the same Proxmark3 RDV4, synchronized client, bootrom and firmware
as batch 46: build ID `f307663d7`, commit
`029c9b02d6d71fd0ec0e506289f33fa95dfe744a`, plus the included bounded
ISO14443-A timeout patch. The owner authorized irreversible testing.

The batch contains 1,557 original `.trace` files and matching TSV exports,
with 25,936 RF frames. Logs retain successes, RF refusals, client refusals,
recovery attempts and interrupted hardnested output. Local paths were scrubbed.

## Baseline and attacks

Two independent 320-byte dumps matched SHA-256
`faa2876a3d68ca11d151fadae51a1a62fb74d37fca8374671681b0eac90a89ca`.
Every block was read under both keys. Wrong keys, blocks beyond the Mini range,
unsupported commands, HALT recovery, NACK behavior and Gen3 reads are separate
sessions.

Darkside and classic nested rejected the tag. Staticnested reported a normal,
non-static nonce. Hardnested reached the known-key result after 978 nonces and
then hung in the same client completion path as batch 46; its transcript is
retained without a downloadable trace.

## Reversible operations

Every user block accepted a distinct pattern and restored to the baseline hash.
Value captures cover signed endpoints, overflow, underflow, malformed value
blocks, raw zero and high-bit operands, increment, decrement, restore and
cross-sector transfer. All eight data ACLs, reversible trailer ACLs, distinct
keys, denied operations and restoration are recorded. The restored image again
matched the baseline hash.

The 1–5,000 microsecond tear sweep produced complete blocks at every helper hook
point. MAD/NDEF Mini formatting and URI readback succeeded. Generic restore
again left sector 0 under MAD keys and permissions; explicit Key B writes
returned it to the baseline hash.

Unlike the four-byte specimen, this tag accepted a different seven-byte UID and
restored its original seven-byte UID. A full Gen3 block write did not round-trip:
the helper forced bytes 8–9 from the supplied `648E` to `4400`. Repeating the
Gen3 write and an authenticated block-zero write could not recover the original
bytes. Both the original and normalized images are retained.

## Exhaustive decoder surface

The exhaustive group records all 256 unauthenticated one-byte opcodes, both
authentication opcodes over all 256 addresses, every authenticated read
address, and write/increment/decrement/restore/transfer first stages across all
Mini blocks and boundary addresses.

As in batch 46, incomplete writes changed blocks 1 and 2 from zero to
`FFFFFFFFFFFF00000000000000000000` without an explicit 16-byte payload. The
post-sweep image and repair traces preserve the mutation. The manufacturer
block was already in its normalized Gen3 form before this sweep.

## Seven-byte Gen3 reset behavior

After sectors 1–4 had received their terminal keys, data and ACLs, writing the
final seven-byte Gen3 block reset all four sectors to zero data and factory
trailers. Sector 0 was changed after that reset and therefore retained its new
keys and malformed ACL. `post47-final-gen3-reset.bin` records the reset state.

The terminal data and ACLs were reapplied after Gen3 freeze. This ordering kept
the final state stable and directly demonstrates that the reset came from the
Gen3 block operation rather than the sector writes.

## Irreversible result

The final public identity is UID `C0DEC0DE112233`, ATQA `0044`, SAK `09`. The
final Gen3 block is `C0DEC0DE112233004400DEADC0DEFEED`. Gen3 freeze completed;
later UID and block changes were refused.

* Sector 0 has keys `101112131415` and `161718191A1B`, raw invalid ACL
  `000000`, and authenticated reads return four-bit `04`.
* Sector 1 has keys `171717171717` and `1C1C1C1C1C1C`, ACL `178A5E`.
* Sector 2 has keys `272727272727` and `2C2C2C2C2C2C`, ACL `C4BD23`.
* Sector 3 has keys `373737373737` and `3C3C3C3C3C3C`, ACL `696A59`.
* Sector 4 has keys `474747474747` and `4C4C4C4C4C4C`, ACL `BF0D24`.

The final key matrix authenticates every listed key pair. Trailer reads confirm
the four valid ACLs; the raw sector-0 write and subsequent read refusals confirm
its invalid complementary bits.

## Reading the files

`inventory.csv` maps each trace to its phase and frame count. The binary trace
is primary framing and timing evidence. TSV short-response widths are derived
from recorded durations. `SHA256SUMS` covers every retained artifact except
itself.
