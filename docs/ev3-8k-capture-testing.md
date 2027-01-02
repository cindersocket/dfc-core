# Testing the EV3 8K captures

Run `make -C tests vectors` for normal regression testing. This includes 612
of the 980 additions below. A captured refusal passes when the implementation
reproduces it. The other 368 sessions have at least one unresolved difference.
They retain the measured exchange and are excluded from default replay and
plan export.

Run all 980 from the repository root without a reader or a card.

```sh
make -C tests test_dfc_conformance_vectors_full_capacity
tests/test_dfc_conformance_vectors_full_capacity --include-nonreplayable \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pcsc_*.vec \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_*.vec \
  tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_*_original_session.vec
```

At intake this exits 1 with 612 passes, 368 failures and no skips. Each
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
| 042A1F32A02290, Proxmark3 | 122 | 76 | 46 |
| 04BC5E32A02290, Proxmark3 | 91 | 58 | 33 |
| 040D8832A02290, Proxmark3 | 60 | 30 | 30 |
| 040C6F32A02290, Proxmark3 | 128 | 70 | 58 |
| 047F4C9A9A1190, Proxmark3 | 195 | 111 | 84 |
| 047D689A9A1190, earlier full sessions | 49 | 23 | 26 |

All eight cards are EV3. Legacy modes here document compatibility on EV3.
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

## Mandatory proximity without virtual selection on 042A1F32A02290

The first 55 sessions contain 1,373 exchanges. The [timing file](ev3-proximity-delays.csv)
adds 76 rounds from 24 native and wrapped traces. Each reader and tag frame
was checked against its exchange and CRC. The radio log SHA-256 is
`a4321d9fbc1d25c5cd6c038117d69c503a9de6a50af940f390d152e6febb4271`.

* `alternate_preprovision` records PreparePC returning 910B before provisioning
  and again with only the configuration key installed. Adding the proximity
  key allowed a complete check. The check still worked after PICC format.
* `alternate_require_pc` made proximity mandatory while the card still had a
  fixed UID. Directory access changed from 910B to 9100 after the check.
  No virtual selection was needed.
* `pc_only_fixed_format` succeeded. After `pc_only_disable_format`, the
  fixed UID and both Random ID prefixes gave 911C on format. Application
  B1C2D3 remained listed and authenticated deletion succeeded each time.
* The version cases compare the same fob across those settings. Under Random
  ID, GetVersion returned seven zero UID bytes. Authenticated GetCardUID
  still returned 042A1F32A02290.

Of the 18 retained sessions, five differ on the last GetVersion response
and three on free memory. After format disable, successive checks reported
8,064, 7,488 and 7,392 bytes free where replay reported 8,192. The
application history also changed between checks. The remaining ten stop at the
replay reader's handling of native proximity replies. The physical checks
completed for all six round patterns with both a fixed UID and prefix 80.

The first batch ended with an empty directory, Random ID prefix 08,
permanent format disable and mandatory proximity. Virtual selection was
still optional.

## Adding mandatory selection to 042A1F32A02290

The next 67 sessions contain 2,770 exchanges. The [timing file](ev3-proximity-delays.csv)
adds 114 rounds from 36 traces. These cover native and wrapped exchanges
in six round patterns with prefix 08 before mandatory selection and both
prefixes afterward. Frame contents and CRCs were checked against the RF
recordings. The raw log SHA-256 is
`b2a64619d5156925afc356b6e2b605d61abf76c6d21049b254709b825e4c6796`.

* With prefix 80, the backup and dual application cases cover plain, MACed
  and encrypted transfers before and after mandatory selection. Both
  applications retained the committed backup data, value, linear and cyclic
  records after abort and field loss.
* [The transition](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_pc_first_require_vc.vec)
  retained the encrypted backup payload 12345678. Directory access returned
  910B after either check alone and 9100 after selection followed by proximity.
* [The failed setup](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_pc_first08_dual_plain.vec)
  stopped at 910E when creating the second application's linear record file.
  Free memory was 32 bytes before and after removing six files and both
  applications. This session depends on prior allocation history.
* [Final readback](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_pc_first08_final_directory.vec)
  confirmed an empty directory and 32 free bytes in plain and authenticated
  reads. Single-key applications with settings 0F01, 0F41 and 0F81 all
  returned 910E. Authenticated PICC format continued to return 911C.

Of the 67 sessions, 39 pass. The replay reader rejects 13 native replies,
11 sessions stop at runner transport error 4 and four have response
mismatches. The directory is empty, but this fob can no longer create
the tested applications. Further application captures need a different
card with space.

The fob now requires virtual selection followed by proximity. Random ID
uses prefix 08. The authenticated UID is 042A1F32A02290 and key settings
are 0F81. The AES master, configuration, proximity and both selection keys
use 16 zero bytes. The installation identifier is D2760000850100.

## Storage recovery and proximity with format enabled on 04BC5E32A02290

All 6,373 exchanges in these 91 sessions match the raw log. Its SHA-256 is
`a97ce6081bf1b02550b59424b9bcf8c685b37e920db8fc2d62aa0fd1e95eceda`.
The [timing file](ev3-proximity-delays.csv) adds 76 rounds from 24 native
and wrapped traces with both Random ID prefixes. Of the 33 retained
sessions, 23 have response mismatches and ten stop at the replay reader's
handling of native replies.

### Allocation and recovery

After each independent PICC format, a single application with settings
0F83 left 8,064 bytes available. The largest accepted allocations below
were each followed or preceded by a refusal at the next size. These
limits apply to the tested layout on this fob.

| File | Last success | First 910E |
| --- | ---: | ---: |
| Standard | 8,032 bytes | 8,033 bytes |
| Backup | 4,000 bytes | 4,001 bytes |
| Linear and cyclic, 64 bytes per record | 125 records | 126 records |
| Linear and cyclic, eight records | 1,000 bytes each | 1,001 bytes each |

The `reuse_` sessions compare deleting the file first with deleting the
application directly. Neither sequence restored the free space reported
before allocation. Field loss preserved the lower reading. PICC format
restored 8,192 bytes in all ten cases. In `reuse_app_limit_0f01`, a cleanup
attempt targeted the previously deleted application and returned 91A0.
After reactivation the directory identified the remaining application.
Deletion succeeded and PICC format restored the full capacity.

With 32 bytes left after deletion, creating an application returned 910E.
At 64 bytes, settings 0F01, 0F41 and 0F81 succeeded. Settings 0F83 first
succeeded at 96 bytes among the tested sizes. The
[standard](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_format_enabled_recover_standard.vec)
and [backup](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_format_enabled_recover_backup.vec)
sessions repeated the 32-byte condition with proximity required.
Formatting allowed the same creation request to succeed.

### Random ID and mandatory proximity

* Random ID was enabled before mandatory proximity. Both survived PICC
  format. The `format_enabled_rid08` and `format_enabled_rid80` sessions
  cover backup and dual application transactions in plain, MACed and
  encrypted modes. Readback checked commit, abort and RF loss.
* ISO file tests cover ordinary applications and two transaction MAC
  configurations. ISO selection before proximity returned 6985.
* Deleting a delegated application preserved its slot version. Creating
  again with the same version returned 919D. PICC format cleared the slot
  and let version zero succeed again for quotas 8, 32 and 96. With local
  format disabled, the application's format returned 919D and file 01
  remained. PICC format still removed the application.
* Plain signature reads after proximity returned 910B. The
  [protected signature comparison](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_format_enabled_signature_compare.vec)
  reproduced the 56 factory bytes twice with selector 00. Selector 01
  returned 910C between those reads.

Final authenticated checks found an empty directory, 8,192 bytes free and
key settings 0F81. Format remains available. Random ID uses prefix 08 and
proximity is mandatory. Virtual selection is optional. The AES master,
proximity, configuration and delegated test keys use 16 zero bytes.

## Fixed UID and permanent format disable on 040D8832A02290

The 60 sessions contain 2,558 exchanges. The raw log SHA-256 is
`dd66dd95c70e0c9b048eb05b0658358394d4404f95bbd05466d86eabb80de6ea`.
The [timing file](ev3-proximity-delays.csv) adds 76 rounds from 24 traces
with frame contents and CRCs verified. The UID stayed fixed throughout.

[Format under the factory master](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_fixed_lock_disable.vec)
returned 9100 before disable and 911C afterward. The file still contained
12345678. After switching the master to AES, the first 28 comparison
sessions required virtual selection alone. The next 28 required both
selection and proximity. Four other sessions record the initial state and
the configuration changes.

| Directory read after | Selection required | Both required |
| --- | --- | --- |
| Proximity alone | 910B | 910B |
| Selection alone | 9100 | 910B |
| Proximity then selection | 9100 | 910B |
| Selection then proximity | 9100 | 9100 |

The [selection-only](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_fixed_lock_vc_reverse_4.vec)
and [both-required](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_fixed_lock_both_reverse_4.vec)
examples use four rounds. The results also held for one, two and eight
rounds. The signature read returned the same 56 factory bytes once the
active requirements were met.

[Enabling mandatory proximity](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_fixed_lock_require_pc.vec)
preserved the committed encrypted backup. In both configurations, plain,
MACed and encrypted readbacks across two applications retained the committed
backup, value and record data after abort and field loss.

Thirty sessions pass. Eight first differ on free memory, including all six
dual application sessions where replay starts without the card's allocation
history. Three differ on GetVersion. Ten stop at runner transport error 4
and nine at native proximity replies rejected by the replay reader.

The final directory was empty with 1,824 bytes free. Format is disabled.
Virtual selection with installation identifier D2760000850100 must precede
proximity. Key settings are 0F81. The AES master, configuration, selection
and proximity test keys use 16 zero bytes.

## Random ID with mandatory virtual selection and optional proximity

The fob with authenticated UID 040C6F32A02290 supplied 128 sessions and
5,452 exchanges. All match the raw log with SHA-256
`8684055e7bc9199e58f92c1c0c5d3874aedc36cdd58071ac6e23d6e5621ae033`.
The [timing file](ev3-proximity-delays.csv) adds 152 rounds from 48 traces.
Each configuration includes six native and six wrapped proximity checks.
Both the frame contents and CRCs were verified.

The `ridvc_open08` and `ridvc_open80` cases precede permanent format
disable. The `ridvc_locked80` and `ridvc_locked08` cases follow it.
The suffix 08 or 80 gives the first byte of the observed Random ID.

In all four runs, a directory read returned 910B before selection and
after proximity alone. Authenticated selection allowed the read with
9100, whether proximity ran before, after or not at all. The order tests
used one, two, four and eight proximity rounds.

* [Format enabled](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_ridvc_open80_format.vec)
  returned 9100 and removed the application. After the backup and dual
  application series, the directory was empty but free memory was 5,248
  bytes. Another format restored 8,192 bytes.
* [The permanent transition](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_ridvc_disable_format.vec)
  left the committed encrypted backup readable as 12345678. Authenticated
  format returned 911C and the application remained listed. Deletion worked.
* [Plain signature reads](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_ridvc_open08_signature.vec)
  returned 910B even after selection and proximity. The
  [protected reads](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_ridvc_open08_protected_signature.vec)
  returned the same 56 bytes seen with the factory UID, both with and
  without proximity.

The original three `ridvc_open08_dual` sessions include a free-memory
query that replay answers differently because it lacks the allocation
history. The separately recorded `ridvc_open08_repeat_dual` sessions
exercise the transactions without that query. All three repeat sessions
pass replay. The other configurations also measure memory separately.

The physical readbacks preserved committed data in all four runs. The
backup and two-application cases exercise plain, MACed and encrypted
transfers, including abort and RF loss.

Of the 58 retained sessions, 20 stop at transport error 4, 19 at the
replay reader's handling of native replies and 19 at response differences
in free memory, version or signature reads.

The fob ended with prefix 08, an empty directory and 1,984 bytes free.
PICC format is permanently disabled. Virtual selection with installation
identifier D2760000850100 is mandatory and proximity remains optional.
Key settings are 0F81. The AES master, configuration, selection and
proximity test keys use 16 zero bytes.

## Comparing EV3 8K hardware identifiers

Fob 047F4C9A9A1190 reported hardware `04010233001A05`. Its matched
predecessors reported `04010133001A05`. Both reported software
`04010103001A05`. These identifiers alone do not establish silicon revisions.

The [comparison CSV](ev3-hardware-comparison.csv) pairs 195 new sessions
with their earlier fixtures in `tests/vectors/desfire/v7/hardware/`.
All new captures used Proxmark3. The `hw02_pcsc_` suffix identifies cases
originally recorded over PC/SC. The new log contains 10,095 exchanges and
76 frame exchanges. Its SHA-256 is
`5c06ad55b3f67d66618c9e245294bde228c98efb888c01d89f4ce5ed651c781b`.

* Compare each pair from the first exchange through the end of the older
  capture. The new sessions include 216 additional steps for cleanup.
  All 9,955 aligned steps matched on transport type, opcode, request and
  reply lengths and status where present. Native proximity round data
  has no status byte. Raw frame pairs matched byte for byte.
* 4,292 aligned requests and replies matched byte for byte, including
  394 plain free-memory reads. Identity, random challenges and protected
  traffic can differ. The CSV counts exchanges only, excluding time
  directives and silence. Of 195 pairs, 194 had the same replay
  result. The 84 retained sessions stop at 43 response mismatches,
  21 transport errors (code 4) and 20 reader rejections.
* Standard files fit 8,032 bytes and backup files fit 4,000. Linear and
  cyclic files fit 125 records of 64 bytes. Each next increment failed.
  The interrupted-write cases cover both file types at four RF cut points.
* All nine 50 ms commits succeeded. After 3,200 ms the reader saw no
  reply in all nine cases. The captures mark silence in comments and
  preserve the subsequent readbacks.
* The [delay measurements](ev3-proximity-delays.csv) add 152 rounds
  across 48 traces with verified CRCs. Median native and wrapped delays
  were 710.6 and 713.0 µs respectively, compared with 710.6 and 714.2 µs on
  040C6F32A02290. These are observations from the reader setup.

The one replay difference occurred in the native 7+1 proximity check
with prefix 80 and format disabled. The [earlier reply](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_ridvc_locked80_native_rounds_2_7.vec)
started with 90 and passed replay. The [new reply](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_hw02_ridvc_locked80_native_rounds_2_7.vec)
started with E9 and the replay reader rejected it. Both physical checks
completed with status 90. The first byte of the round is random data.
This pair alone cannot establish a hardware difference.

After permanent format disable, format returned 911C and the encrypted
backup still read 12345678. The final directory was empty with 1,984
bytes free. Random ID uses prefix 08. Mandatory virtual selection,
optional proximity, installation identifier and test keys match the
preceding fob.

### Replay examples for all 16 starting configurations

Each cell links to one passing physical EV3 8K session. Rows give the
mandatory checks at activation. Columns give the ID mode and whether
PICC format is enabled. Some sessions change settings during the run.
This matrix covers starting configurations, not every operation within
each configuration.

| Required checks | Fixed, enabled | Fixed, disabled | Random, enabled | Random, disabled |
| --- | --- | --- | --- | --- |
| Neither | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_reuse_before_format.vec) | [Enable selection](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_fixed_lock_select.vec) | [Backup](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_reuse_random_aes.vec) | [Access rights](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pcsc_rid_rights_ev2.vec) |
| Proximity | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_pc_only_fixed_format.vec) | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_pc_only_noformat_format.vec) | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_format_enabled_rid08_format.vec) | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_pc_only_rid08_format.vec) |
| Virtual selection | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_vc_only_format.vec) | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_fixed_lock_vc_format.vec) | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_ridvc_open08_format.vec) | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_ridvc_locked08_format.vec) |
| Both | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_both_fixed_format.vec) | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_fixed_lock_both_format.vec) | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_both_rid80_format.vec) | [Format](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pm3_final_format.vec) |
