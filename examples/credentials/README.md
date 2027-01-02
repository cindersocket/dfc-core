# DFC v8 examples

These credentials are **synthetic** and use public test keys. They were not
captured from a physical card. Never install their keys on a production card.
Each `.dfc` file and same-named `.dfcb` file represent the same credential.
The retained `v6-*` and `v7-*` pairs are compatibility fixtures. Saving any of
them produces version 8.

| Pair | Shows |
| --- | --- |
| [v8-minimal.dfc](v8-minimal.dfc) / [v8-minimal.dfcb](v8-minimal.dfcb) | A small EV3 PICC with a 2TDEA key, ISO and ISO 7816 support, and ISO 7816 preferred. |
| [v8-auth-commands.dfc](v8-auth-commands.dfc) / [v8-auth-commands.dfcb](v8-auth-commands.dfcb) | Multiple applications, 2TDEA and AES command masks, preferred commands, version overrides, data/value/record files, and application secure-messaging disable. |
| [v8-maximal.dfc](v8-maximal.dfc) / [v8-maximal.dfcb](v8-maximal.dfcb) | Every optional field group, including delete-with-AppMaster, every file type, key sets and ordinary keys, all six authentication command choices, and all supported key families. |

And one pair for each MIFARE card and the magic card:

| Pair | Shows |
| --- | --- |
| [v8-mini.dfc](v8-mini.dfc) / [v8-mini.dfcb](v8-mini.dfcb) | A MIFARE Mini with the weak challenge generator of early cards. |
| [v8-classic-1k.dfc](v8-classic-1k.dfc) / [v8-classic-1k.dfcb](v8-classic-1k.dfcb) | A blank Classic 1K. |
| [v8-classic-1k-clone.dfc](v8-classic-1k-clone.dfc) / [v8-classic-1k-clone.dfcb](v8-classic-1k-clone.dfcb) | A clone with constant challenges, hidden sectors and a backdoor key. |
| [v8-classic-4k-partial.dfc](v8-classic-4k-partial.dfc) / [v8-classic-4k-partial.dfcb](v8-classic-4k-partial.dfcb) | A Classic 4K dump with blocks that were never read. |
| [v8-ultralight.dfc](v8-ultralight.dfc) / [v8-ultralight.dfcb](v8-ultralight.dfcb) | The original Ultralight. |
| [v8-ultralight-c.dfc](v8-ultralight-c.dfc) / [v8-ultralight-c.dfcb](v8-ultralight-c.dfcb) | An Ultralight C with its factory key. |
| [v8-ultralight-ev1.dfc](v8-ultralight-ev1.dfc) / [v8-ultralight-ev1.dfcb](v8-ultralight-ev1.dfcb) | An Ultralight EV1 with counters, a torn flag and a placeholder signature. |
| [v8-ultralight-aes.dfc](v8-ultralight-aes.dfc) / [v8-ultralight-aes.dfcb](v8-ultralight-aes.dfcb) | An Ultralight AES with failed logins on record. |
| [v8-plus.dfc](v8-plus.dfc) / [v8-plus.dfcb](v8-plus.dfcb) | A MIFARE Plus 2K in security level 3. |
| [v8-ultimate-magic.dfc](v8-ultimate-magic.dfc) / [v8-ultimate-magic.dfcb](v8-ultimate-magic.dfcb) | An Ultimate Magic Card as a Classic 1K, with a block hidden by its shadow mode. |

The `v7-auth-commands` pair is also an independent vector in the
`dfc-conformance` corpus.
The maximal example's static signature is placeholder bytes and does not prove
chip originality. The three version 7 pairs can be checked with `tools/dfc_check.py --pair` in
`dfc-conformance`. DFC core's `make -C tests test` checks exact text/binary
round trips, rejected field reorderings, and simulator commands against each
pair. See the
schemas of [DESFire](../../docs/credential-schema-v7.md) and
[MIFARE](../../docs/credential-schema-v8.md) cards for every field and tag.
