# Testing the EV3 8K captures

Run `make -C tests vectors` for normal regression testing. This includes 208
of the 308 additions below. A captured refusal passes when the implementation
reproduces it. The other 100 sessions have at least one unresolved difference.
They retain the measured exchange and are excluded from default replay and
plan export.

Run all 308 from the repository root without a reader or a card.

```sh
make -C tests test_dfc_conformance_vectors_full_capacity
tests/test_dfc_conformance_vectors_full_capacity --include-nonreplayable \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pcsc_*.vec \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_*.vec \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_*_original_session.vec
```

At intake this exits 1 with 208 passes, 100 failures and no skips. Each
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
| 04668232A02290, Proxmark3 | 136 | 84 | 52 |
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
  Match the suffix to the pm3 vector. Frame hex includes CRC. Median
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
Alternative irreversible configuration sequences remain open.
