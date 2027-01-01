# DFC credential schema, version 8: MIFARE cards

This lists the fields of every card but DESFire, whose fields are in the
[v7 schema](credential-schema-v7.md), with one
[addition](credential-format-v8.md#desfire-cards). The [format guide](credential-format-v8.md)
explains the card type and extensions. The [examples](../examples/credentials/README.md)
hold a pair for each card.

The rules of version 7 apply to both encodings. Text keys come in the order below.
Binary fields are DER with one-octet tags in ascending order. There is one valid
binary form of a card: a field that would hold its default is left out.

## Fields

Component `A1` holds them all. "Req." says when a field is present.

| Tag | Text key | Req. | Value |
| --- | --- | --- | --- |
| `80` | `Card Type` | always | See the [card types](credential-format-v8.md#card-type) |
| `82` | `UID` | always | 4 or 7 octets. The Ultralight family has 7. An Ultimate Magic Card may have 10 |
| `83` | `UID Provenance` | always | `Real` 0, `Random` 1, `Unknown` 2 |
| `84` | `Card Static Signature` | optional | 32 octets for Ultralight EV1, 48 for Ultralight AES, not all zero |
| `89` | `ATQA` | not Ultimate Magic Card | 2 octets in transmission order |
| `8A` | `SAK` | not Plus or Ultimate Magic Card | 1 octet. The level of a Plus decides its SAK |
| `8B` | `Behavior` | if any | Flags, see below. Binary holds their sum |
| `8C` | `Static Nonce`, `Static Nonce Key B` | with `StaticNonce` | 4 octets, or 8 when Key B gets another challenge |
| `8D` | `ATS` | Plus, optional | 2 to 20 octets, the first one the length |
| `8E` | `Block NN` or `Page NN` | always | All of the memory, keys in place |
| `8F` | `??` for the value | partial dumps | One bit for each block or page, set when known, the first in the most significant bit |
| `90` | see below | Ultralight EV1, AES | 25 octets |
| `91` | see below | Plus | 1,426 octets |
| `92` | `Backdoor Key` | with `HasBackdoorKey` | 6 octets |
| `93` | `Nested Seeds` | optional | 2 octets for each sector of a Classic card |
| `94` | `Settings` | Ultimate Magic Card | 30 octets, see below |
| `95` | `Store NN` | Ultimate Magic Card, optional | What its shadow mode keeps in store. Binary has all blocks, text only those that differ from `Block NN` |

In text, `Backdoor Key`, `Nested Seeds` and `ATS` follow the static nonces, in that
order. Next come the state fields or `Settings`, the memory, `Store NN`, and the extensions.

## Memory

| Card | Blocks or pages |
| --- | --- |
| Mini | 20 blocks of 16 octets |
| Classic 1K | 64 blocks, or 72 with two more sectors |
| Classic 4K | 256 blocks |
| Ultralight | 16 pages of 4 octets |
| Ultralight C | 48 pages |
| Ultralight EV1 | 20 or 41 pages |
| Ultralight AES | 60 pages |
| Plus | 128 or 256 blocks |
| Ultimate Magic Card | 256 blocks, also as an Ultralight |

Text numbers them in hexadecimal from the start of the memory. The two more sectors
of a Classic 1K are blocks `40` to `47`. With `HiddenSectors` the card itself
addresses them as 128 to 135. An unknown block or page is zero in binary.

## Behavior

Text joins the names with `, ` in the order of their bits.

| Bit | Name | Cards |
| --- | --- | --- |
| `0001` | `WeakNonce` | Classic, Plus |
| `0002` | `StaticNonce` | Classic, Plus, not with `WeakNonce` |
| `0004` | `ReadableKeyBHasAccess` | Classic, Plus |
| `0008` | `ChallengePastEnd` | Classic, Plus |
| `0010` | `SetModType` | Classic, Plus |
| `0020` | `RefusesFailedLogin` | all but the Ultimate Magic Card |
| `0040` | `IgnoresUnknownCommands` | Ultralight C |
| `0080` | `HasLevel2` | Plus |
| `0100` | `RefusesReadSignature` | Ultralight C |
| `0200` | `FullCounterTakesZero` | Ultralight C |
| `0400` | `RefusesWith5` | Classic |
| `0800` | `Gen1aBackdoor` | Classic |
| `1000` | `SilentOnDamage` | Classic |
| `2000` | `HasBackdoorKey` | Classic |
| `4000` | `HiddenSectors` | Classic 1K with 72 blocks |
| `8000` | `LooseOpcodes` | Classic |
| `10000` | `RefusesInClear` | Classic, not with `SilentOnDamage` |
| `20000` | `Fm11rf32n` | Classic, only with `SilentOnDamage` and `LooseOpcodes` |
| `40000` | `SakInCascade` | Classic |

"Classic" includes Mini. `src/dfc_mfc.h`, `src/dfc_mfu.h` and `src/dfc_mfp.h` say
what each one does. A flag or name that a reader does not know is unsupported.

## State of an Ultralight EV1 or AES

Binary numbers are little-endian.

| Octets | Text key | Value |
| --- | --- | --- |
| 0 to 7 | `Card Version` | The GET_VERSION reply |
| 8 | `Signature Lock` | `Unlocked` 0, `Locked` 1, `Frozen` 2. AES only |
| 9 to 17 | `Counter 0` to `Counter 2` | 3 octets each |
| 18 to 20 | `Counter 0 Torn` to `Counter 2 Torn` | `01` after a torn write. EV1 only, text omits 0 |
| 21 to 24 | `Failed Logins 0`, `Failed Logins 1` | 2 octets for each AES key. EV1 uses the first |

What a card does not have is zero in binary and absent in text.

## State of a Plus

| Octets | Text key | Value |
| --- | --- | --- |
| 0 | `Security Level` | 0, 1 or 3 |
| 1 | `Card Keys Written` | One bit for each card key written in level 0 |
| 2 to 81 | `Key 9000` to `Key 9004` | 16 octets each |
| 82 to 1361 | `Key 4000` to `Key 404F` | 16 octets each. A 2K card ends at `403F`, and the rest is zero |
| 1362 to 1425 | `Setting B000` to `Setting B003` | 16 octets each |

## Settings of an Ultimate Magic Card

The octets are those that its command `CF <password> C6` reports, without the two
that follow them there.

| Octets | Value |
| --- | --- |
| 0 | 1 for an Ultralight, anything else for a Classic |
| 1 | UID length: 0, 1 and 2 for 4, 7 and 10 octets |
| 2 to 5 | Password of the settings commands |
| 6 | Shadow mode |
| 7 | ATS length, at most 16. Zero for none |
| 8 to 23 | ATS |
| 24, 25 | ATQA in transmission order |
| 26 | SAK |
| 27 | Ultralight mode. 2 is an Ultralight C |
| 28 | Last block or page that a reader may use |
| 29 | 1 when block 0 cannot be written after a login |

`src/dfc_gen4.h` explains the modes. An Ultralight page takes the first four octets of
the block with its number. The UID must be the one that settings and memory add up to:
the first octets of block 0, or pages 0 and 1 of an Ultralight with 7 octets.
