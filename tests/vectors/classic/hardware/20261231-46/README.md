# Magic Gen3 MIFARE Mini destructive characterization, 2026-12-31

    origin: physical-card
    capture-batch: 20261231-46
    capture-status: verified
    destructive-testing: authorized

## Card and equipment

The tag initially selected as UID `041219C3`, ATQA `0004`, SAK `09`, with a
five-sector MIFARE Mini layout. All sectors started with factory keys and
`FF078069` trailer metadata. Its unauthenticated Gen3 manufacturer block was
`041219C3CC890400C08E1E9049800113`.

Captures used a Proxmark3 RDV4. Client, bootrom and firmware share build ID
`f307663d7` from commit `029c9b02d6d71fd0ec0e506289f33fa95dfe744a` plus the
included bounded ISO14443-A timeout patch. `environment.log` records the exact
build. The owner authorized the irreversible phases.

The corpus contains 1,579 original `.trace` files and matching TSV exports,
with 19,221 RF frames. Logs preserve successful commands, RF refusals, client
refusals, interrupted hardnested output, recovery attempts and mistakes. Paths
were scrubbed to `<home>`.

## Baseline

Two independent 320-byte dumps matched SHA-256
`891d4e92caf1f18cf98dcc01b104b52fbcde85f59a9dcee750ff2303f4371c08`.
Every block was read under both Key A and Key B. Wrong keys, blocks 20, 21, 31,
63, 127 and 255, RATS, version and signature requests, HALT recovery, NACK
behavior and the Gen3 unauthenticated block-zero read are recorded.

Darkside reported unexpected non-vulnerable behavior. Classic nested rejected
the strong generator, staticnested rejected a non-static nonce, and hardnested
identified the known target key after 999 nonces. The interrupted hardnested
client did not leave a downloadable trace, so its transcript is retained.

## Reversible tests

Every user block accepted a distinct data pattern and then restored to the
baseline hash. Value sessions cover zero, positive and negative values, signed
endpoints, overflow, underflow, malformed redundancy, zero and high-bit raw
operands, increment, decrement, restore and cross-sector transfer. A
cross-sector restore retained the source address metadata, so the destination
was not recognized as a valid value block.

All eight data access conditions were tested under distinct Key A and Key B
values. Reversible trailer conditions `001`, `011` and `101`, key rotation,
readable-Key-B authentication, denied reads, denied writes and restoration are
separate sessions. The fully restored dump again matched the baseline hash.

The tear-off hook was swept from 1 through 5,000 microseconds on block 18.
Every helper-driven write committed the complete new block; no partial window
was observed at that hook point.

MIFARE Application Directory and NDEF Mini formatting, an `example.com` URI,
MAD decoding and readback are captured. Generic restore left sector 0 under
MAD keys and permissions. Explicit recovery required MAD Key B, after which
the full image again matched the baseline hash.

Gen3 UID-only, full block-zero write and exact restoration are recorded. The
client rejected a seven-byte UID despite advertising that size in help. A
four-byte UID and full manufacturer block did round-trip.

## Exhaustive decoder surface

The exhaustive group records all 256 unauthenticated one-byte opcodes, both
authentication opcodes over all 256 addresses, every authenticated read
address, and write/increment/decrement/restore/transfer first stages across all
Mini blocks and boundary addresses.

The first-stage write sweep unexpectedly changed only blocks 1 and 2 from zero
to `FFFFFFFFFFFF00000000000000000000` without an explicit 16-byte payload.
`post-exhaustive.bin`, the A0 traces and the two repair traces preserve this
behavior. The repaired card returned to the baseline before irreversible work.

## Irreversible result

The final public identity is UID `C0DEC0DE`, ATQA `0004`, SAK `09`. The final
Gen3 block is `C0DEC0DE00890400DEADC0DEFEEDFACE`. Gen3 freeze completed, and
subsequent UID and block-zero changes were refused while unauthenticated reads
still return the frozen block.

The five sectors end in deliberately different states:

* Sector 0 has keys `000102030405` and `060708090A0B`, raw invalid access bytes
  `000000`, and all authenticated reads return four-bit `04`.
* Sector 1 has keys `111111111111` and `1B1B1B1B1B1B`, ACL `178A5E`.
* Sector 2 has keys `222222222222` and `2B2B2B2B2B2B`, ACL `C4BD23`.
* Sector 3 has keys `333333333333` and `3B3B3B3B3B3B`, ACL `696A59`.
* Sector 4 has keys `444444444444` and `4B4B4B4B4B4B`, ACL `BF0D24`.

Failed recovery attempts under terminal trailer conditions are retained. This
clone restored more fields than the published access table predicts under
conditions `000` and `100`; those successful partial/full restorations and the
final reapplication are both present. Client-side read-only warnings and its
automatic replacement of invalid access bits are distinct from raw RF results.

## Reading the files

`inventory.csv` maps each stem to its phase and frame count. `.trace` is the
primary framing and timing evidence; TSV is a convenience export. The TSV
`bits` field treats most stored one-byte replies as eight bits, so consult the
binary duration for encrypted four-bit ACK/NACK frames. `SHA256SUMS` covers
every retained artifact except itself.
