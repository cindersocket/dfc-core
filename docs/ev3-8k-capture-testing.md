# Testing the EV3 8K captures

Run `make -C tests vectors` for normal regression testing. This includes 267
of the 384 additions below. A captured refusal passes when the implementation
reproduces it. The other 117 sessions have at least one unresolved difference.
They retain the measured exchange and are excluded from default replay and
plan export.

Run all 384 from the repository root without a reader or a card.

```sh
make -C tests test_dfc_conformance_vectors_full_capacity
tests/test_dfc_conformance_vectors_full_capacity --include-nonreplayable \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pcsc_*.vec \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_*.vec \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_*_original_session.vec
```

At intake this exits 1 with 267 passes, 117 failures and no skips. Each
session stops on its first mismatch. For example, isolate a chained backup
write with the following command.

```sh
tests/test_dfc_conformance_vectors_full_capacity --include-nonreplayable \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_chain_backup_mac.vec
```

The flag still honors build requirements. Investigate setup, card state,
transport and reader behavior before attributing a difference to the core.
The number of failing sessions does not count independent defects.

## Evidence

| EV3 card | Sessions | Passing | Retained |
| --- | ---: | ---: | ---: |
| 04BD6F32A02290, [PC/SC](ev3-8k-pcsc-captures.md) | 123 | 101 | 22 |
| 04668232A02290, Proxmark3 | 212 | 143 | 69 |
| 047D689A9A1190, earlier full sessions | 49 | 23 | 26 |

All three cards are EV3. Legacy modes here document compatibility on EV3.
The December 28 full sessions overlap previously checked-in excerpts.
They preserve 39,807 exchanges, 1,853 frame exchanges and 626 expected
errors. One additional archived session already had an identical transcript.

The initial December 29 Proxmark3 batch contains 8,853 exchanges and 249 frame
exchanges. Nine commands without a reply are recorded in comments. They
have no measured status to assert. The raw radio log SHA-256 is
`bd4b8e5f8abc24729e95c159ae965c5b9dea7481580d84ff0fa1405ebbce0ad0`.

## What to compare

* Compare plain, MACed and encrypted writes across field loss. After one,
  two or three complete 32-byte chunks, standard files retained 32, 64 or
  96 bytes. Pending backup changes were absent on readback.
* Compare single and dual application transactions, including value and
  record files, transaction MAC placement, abort, reselection and timeout.
  The short 50 ms delay allowed commit. At 3,200 ms the reader saw no
  reply and readback showed the earlier values.
* Check the negotiated reader frame size before comparing chaining.
  The card returned a 144-byte read without splitting at RATS E080.
  Replay split it. The E050 case passed.
* [Proximity round observations](ev3-proximity-delays.csv) use the time
  from reader frame end to tag frame start reported by the Proxmark3.
  Match the suffix to the pm3 vector. Frame hex includes CRC. Initial median
  delays were 714.2 microseconds for 19 wrapped rounds and 710.6 for
  15 native rounds. Replay checks bytes only. These observations cannot
  certify timing.

## Key sets after the Proxmark3 restart

Eight additional sessions on 04668232A02290 contain 1,060 APDU exchanges.
All eight pass replay. The resumed radio log SHA-256 is
`d5b2d1b6265d3a7c0c59283d29b65ad2f8e6011ed0932975f02fcb3f984cdd89`.

* `keyset_persist_0` through `_3` remove the RF field after initialization,
  a version change, finalization and a roll, respectively. Key version 42
  hex persisted before finalization. Roll returned 919D before finalization
  and 9100 after it. A new selection after the roll showed version 42 on
  the active key.
* `keyset_order_12` and `_21` finalize two sets in reverse initialization
  order. Starting from set versions 11 31 32, rolling slot 1 yielded
  31 32 11. Rolling slot 2 from the same starting versions yielded 32 11 31.
  In each case rolling slot 0 returned 919E.
* `keyset_reuse_1` and `_2` reinitialize the same slot through three rolls.
  The resulting version lists were 63 61 62 and 63 62 61 respectively.

Cleanup verified the factory D40 master and an empty application list.

## Final configuration sequence on 04668232A02290

The final 76 sessions include 2,232 command exchanges and five explicit
activation frame exchanges. Of these sessions, 59 pass. Four selection
sequences and eight proximity-first sequences stop with runner transport
error 4. The replay reader rejects a reply in five native proximity sessions.
The fob completed all six native patterns. The [timing file](ev3-proximity-delays.csv)
adds 95 rounds from 30 traces, with CRC and both frame bodies checked against
the recordings. Its vector suffix follows `hardware_physical_ev3_8k_pm3_`.
The final radio log SHA-256 is
`b28b930e76780bafd3515e2fe3515d32629f46f50a3bb5f97c13a3b6fddb13e3`.

* `ats_restore` records the ATS before and after changing historical bytes.
  In `ats_across_format`, the custom ATS persisted through format and was
  restored to 067577810280. Reader comments record activation values that
  are outside the APDU exchange.
* `vc_first` enabled mandatory virtual selection while proximity was optional.
  With the fixed UID, directory access changed from 910B to 9100 after
  selection alone. `vc_require_pc` then made proximity mandatory.
* `both_fixed`, `both_rid80` and `final` compare reactivation and backup
  commit, abort and pending writes in plain, MACed and encrypted modes.
  The VC-only plain file refused MACed reads with 917E. The separate
  `vc_only_readback_backup_plain` capture uses plain reads.
* Random IDs changed from prefix 80 to 08. In the `reverse` sessions,
  proximity followed by selection left the directory at 910B. Selection
  followed by proximity allowed the read. Reapplying 00, 08 or 04 did
  not clear the two requirements.
* `rid08_format` succeeded before format disable. Both `final_format` and
  `final_recheck_format` returned 911C and retained application B1C2D3.
  Authenticated deletion then succeeded.

The final directory was empty. The fob uses Random ID with prefix 08,
mandatory virtual selection then proximity, and permanent PICC format
disable. The authenticated UID is 04668232A02290. Key settings are 0F81.
The AES master, VC configuration, proximity and both selection keys use
16 zero bytes. The installation identifier is D2760000850100.
Repeating factory transitions in a different order requires another fob.
