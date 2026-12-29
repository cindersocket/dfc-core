# Loopback development interface

Text lines that change the card, install a credential and exchange frames, APDUs
and native commands with an emulated card **in process, without a radio**, with
the time the card took for each. It is a development tool. Whoever can send lines
can read and change the card, so it is off unless a build sets
`DFC_ENABLE_LOOPBACK=1`, and it adds nothing to a build that does not.

| Part | Source | Lives in |
|---|---|---|
| Lines and answers | `src/dfc_loopback_line.[ch]` | the application |
| Card side | `src/dfc_loopback_card.[ch]` | the code of each card |

The two are separate so that an application which loads each card as a plugin
keeps only the first one in memory. The headers describe the tables that join them.

## Lines

Verbs and hex ignore case, and hex may contain spaces.

| Line | Meaning |
|---|---|
| `types` | card types that `blank` takes |
| `blank <type>` | open the blank card of a type, which changes the technology |
| `open <path>` | open a credential file of the device |
| `put <length> <crc32>` | begin an upload of `.dfcb` octets; the CRC is zlib's |
| `data <offset> <hex>` | the next part of the upload; the last one opens the card |
| `info` | type, UID, ATQA, SAK, ATS, unsaved changes, free memory, file name |
| `field on`, `field off` | the reader's field; losing it resets the card |
| `select [norats]` | select the card and, unless `norats`, send RATS |
| `frame <hex>[/<bits>] [parity=<hex>]` | one ISO 14443-3 frame |
| `apdu <hex>` | one ISO 7816 APDU, longer than a frame if need be (DESFire) |
| `native <hex>` | one native command (DESFire) |
| `advance <ms>` | move the card's clock, for transaction timers |
| `random <hex>`, `random clear`, `random off` | script the card's random octets |
| `dump` | the card as `.dfcb`, in `data` lines |
| `save <path> [force]` | write the card to the device |
| `close` | unload the card |

A DESFire `frame` is an ISO-DEP block without CRC, RATS included. A MIFARE frame
is what goes on air, CRC included, with `/<bits>` for a short or cut frame and
`parity=` where the parity is not the usual one.

Every line has one answer that starts `OK` or `ERR <word>`. Exchanges answer
`OK rx=<hex> us=<microseconds>`; a silent card answers `rx= silent=1`. `us` covers
the card's work alone, not the transport.

`random <hex>` adds to a queue that the card draws from instead of the port's
source, and an empty queue makes the draw fail. `random off` ends that. A port
takes part by calling `dfc_loopback_random_take` first in `dfc_random_fill` and by
reporting `dfc_loopback_random_failed` as retryable.

## Client

```bash
make -C tests CRYPTO_BACKEND=tiny dfc_loopback_host
python3 scripts/dfc-loopback.py cmd types "blank classic-1k" select
python3 scripts/dfc-loopback.py interactive
python3 scripts/dfc-loopback.py --port auto install card.dfc
python3 scripts/dfc-loopback.py replay tests/replay-plans
python3 scripts/dfc-loopback.py replay tests/vectors/classic --session 20261224-01/read04
```

Without `--port` the client runs the host program. With it the client types
`dfc <line>` at a Flipper's command line; pyserial comes from the Flipper toolchain
when Python has none.

## Replaying recordings

`replay` sends what a recorded session sent, compares each answer, compares the
card at the end where the recording says what it held, and lists the slowest
exchanges.

- **DESFire.** The plans of `tests/replay-plans`, or a `.vec` file that has one.
  Challenges are scripted with `random`. Assertions on internal state cannot be
  seen over the link and are counted as not observable. Plans marked `skip`, which
  edit a card in ways no line can, are not replayed.
- **MIFARE.** The session lists and traces of `tests/vectors/<family>`. Not
  replayable: Ultralight C and AES logins (the client has no DES or AES to work
  out which challenge the card drew), nested Crypto1 logins other than those of a
  card with static challenges (the same, for the cipher state), the Gen4 session
  list, whose card this client cannot build, and the Plus vectors, which have no
  session list. A later session of a card that had
  one skipped may differ because of it; the client counts those apart.

`make -C tests test-loopback` checks the interface and the client on a
workstation; `make -C tests fuzz-loopback` fuzzes the line parser.
