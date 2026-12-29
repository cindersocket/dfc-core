# Testing the EV3 8K captures

Run `make -C tests vectors` for normal regression testing. This includes 200
of the 300 additions below. A captured refusal passes when the implementation
reproduces it. The other 100 sessions have at least one unresolved difference.
They retain the measured exchange and are excluded from default replay and
plan export.

Run all 300 from the repository root without a reader or a card.

```sh
make -C tests test_dfc_conformance_vectors_full_capacity
tests/test_dfc_conformance_vectors_full_capacity --include-nonreplayable \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pcsc_*.vec \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_*.vec \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_*_original_session.vec
```

At intake this exits 1 with 200 passes, 100 failures and no skips. Each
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
| 04668232A02290, Proxmark3 | 128 | 76 | 52 |
| 047D689A9A1190, earlier full sessions | 49 | 23 | 26 |

All three cards are EV3. Legacy modes here document compatibility on EV3.
The December 28 full sessions overlap previously checked-in excerpts.
They preserve 39,807 exchanges, 1,853 frame exchanges and 626 expected
errors. One additional archived session already had an identical transcript.

The December 29 Proxmark3 batch contains 8,853 exchanges and 249 frame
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

Key-set persistence across a power cycle and alternative irreversible
configuration sequences remain open. The last successful cleanup on
04668232A02290 restored the factory D40 master and verified an empty
application list. The reader disconnected before the persistence run.
