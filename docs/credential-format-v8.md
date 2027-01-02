# DFC credential format, version 8

Writers emit version 8. Readers accept versions 4 through 8. Version 8 adds:

- a card type that tells a loader what a file holds,
- the MIFARE Classic, Mini, Ultralight and Plus families, and a magic card, and
- room for later additions.

A file holds one card. The fields of a DESFire credential are those of
[version 7](credential-format-v7.md), listed with their tags in the
[v7 schema](credential-schema-v7.md). The [v8 schema](credential-schema-v8.md) lists
those of the other cards.

## Card type

The type is near the start of every file, so a loader can choose the code for a
card before it reads the rest. `dfc_file_probe` does this from the first octets.
It allocates nothing and needs no card support in the build.

In text, the first line is `Filetype: DFC Credential`, the second the
version, and the third the card. In binary, the type is field `80` of component
`A1`. It always ends within the first 14 octets.

| Binary | Text |
| --- | --- |
| `01`, `02`, `03` | `Card Generation: EV1`, `EV2` or `EV3` |
| `10` | `Card Type: MIFARE Mini` |
| `11` | `Card Type: MIFARE Classic 1K` |
| `12` | `Card Type: MIFARE Classic 4K` |
| `20` | `Card Type: MIFARE Ultralight` |
| `21` | `Card Type: MIFARE Ultralight C` |
| `22` | `Card Type: MIFARE Ultralight EV1` |
| `23` | `Card Type: MIFARE Ultralight AES` |
| `30` | `Card Type: MIFARE Plus` |
| `40` | `Card Type: Ultimate Magic Card` |

Files of versions 4 through 7 always hold a DESFire card. A type that a reader does
not know is reported as unsupported, together with its value.

## DESFire cards

Changes from version 7:

- `Card Production Data` holds the seven octets that end the answer to GetVersion: the
  batch, and the week and year of production. In text it is the last of the `Card` lines.
  In binary it is field `89` of component `A1`. Without it the card reports a fixed value.
- `PICC Default Key` is the key that new applications start with: 24 octets of key
  and one of key version. In text it follows `PICC Format Disabled`. In binary it is
  field `91` of component `A2`. The factory default, all zero, is
  never written, and a file that spells it out is malformed.
- `PICC Proximity Key` (`80` inside component `AC`) may be omitted when an EV2 or EV3 card
  carries explicit proximity timing or bitrate parameters without a static card proximity
  key, as with session-key proximity checks or non-default reader bitrates. The container
  still holds `Option` (`81`), `Published Response Time` (`82`), and optional `Bitrate`
  (`83`). Without a key, an all-zero container with no bitrate is malformed.
- `PICC Card Key State` says which of the card-level keys besides the master key are
  set: 24 octets, namely one with a bit for each of the keys 10, 11, 12, 20, 21, 22
  and 23 from the lowest bit up, one version for each, and the virtual card
  configuration key, which is key 20. In text it follows the keys for delegated
  applications. In binary it is field `92` of component `A2`. Without it
  the keys a file holds count as set, with version 0, and there is no key 20. A state
  that sets nothing, or a key the file does not hold, is malformed.
- `PICC Delegated Empty Slots` lists the slots whose delegated application was deleted,
  five octets for each: number, version and quota, high octet first. The card keeps the
  version and the quota, and takes a new application only with that quota and a higher
  version. In text it follows the card key state. In binary it is field `93` of
  component `A2`. Up to eight slots are kept, each once.
- `PICC Proximity Mandatory: 1` marks a card that answers nothing else until a
  proximity check succeeds, although it has no virtual card. SetConfiguration can leave a
  card like that. In text it follows the empty slots. In binary it is field `94` of
  component `A2`, the last one, with the value true. Beside a virtual card, which has the
  same setting in component `AD`, it is malformed, and so is the value false in binary.
- The ISO identifiers `0000`, `3F00`, `3FFF` and `FFFF` are valid on an EV1, which
  takes any identifier. Other cards still refuse them.

## MIFARE cards

`dfc_mifare_file.h` and `dfc_mifare_text.h` read and write them. A decoded
`DfcMifareFile` points into the caller's buffer, so the emulated card works in the
memory the file was read into. The text form is read and written a line at a time.

- `dfc_mifare_file_open` starts the card. Reading a file does not need that card in
  the build. Starting it does.
- `dfc_mifare_file_sync` takes over what a running card changed, before a save.
- A dump may be partial. Blocks and pages that were never read are marked, and read
  as zero.
- Behavior flags record how a specimen differs from the usual silicon, clones
  included.

## Extensions

An optional addition gets an extension field and leaves the version number alone.
A reader that does not know the field ignores it, and must write it again when it
saves the credential.

- In binary, extensions end the root component `60`, in ascending tag order. Their
  tags are `C0` to `DE` and `E0` to `FE`. Each tag appears once.
- In text, the same octets, tags and lengths included, follow the other keys as
  hexadecimal rows: `Extension Data 00`, `Extension Data 01` and so on.
- All extensions of a file take at most 1,024 octets.

A build may keep fewer, down to none (`DFC_EXTENSION_CAPACITY`, zero by default in
a target build). It still loads the file. It refuses to save it, because that would
drop the extensions.

An addition that a reader must understand raises the version number. Older readers
refuse such a file, and `dfc_file_probe` still reports its version and type.

## Older readers

Releases that write version 7 report a version 8 file as unsupported. If the file
has extensions, their binary reader calls it malformed instead.
