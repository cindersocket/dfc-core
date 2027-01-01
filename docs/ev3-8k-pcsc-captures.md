# EV3 8K PC/SC capture, 2026-12-29

The ACS ACR1552 1S CL PICC slot reported UID `04BD6F32A02290`, hardware
`04010133001A05`, software `04010103001A05`, 8192 bytes free, key settings
`0F01` and an empty application directory. The factory PICC key authenticated.
All observations here are on EV3 silicon, including the older command modes.

The [hardware vectors](../tests/vectors/desfire/v7/hardware/) have prefix
`hardware_physical_ev3_8k_pcsc_`. The 123 transcripts contain 9,479 APDU pairs. Each sequence matches the raw
log after excluding reader UID queries. The first 70 transcripts contain 4,206
pairs. The next 34 contain 2,229 and the last 19 contain 3,044. The raw logs include additional cleanup
and incomplete runs. The first log SHA-256 is
`fbffad527746e6be6690be941fc2bcbe702ceca7b0f95aa917ea8811cd7fc554`.

The resumed log SHA-256 is
`23271948fa97f9c45296bd780b18df7bb2408b119f941fdb69d38b5f0a7292a8`.
Of the 123 transcripts, 71 include at least one refusal as well as success.
A card refusal can be a passing replay when the model returns the same status.

## What to replay

* `factory`, `factory_access`, `default_key` cover the initial state and
  SetConfiguration option 01. With zero key bytes, version 35 hex propagated
  to all three keys in the next application. Restoring version 00 was confirmed
  on a second new application.
* `standard`, `backup`, `linear`, `cyclic` cover alternate data and record
  opcodes in plain, MACed and enciphered EV2 sessions, plus unauthenticated
  range and permission cases. PC/SC exposes APDUs, not individual RF blocks.
* `d40`, `iso2`, `iso3`, `aes` cover plain operations after legacy, ISO
  2TDEA, ISO 3TDEA and EV1 AES authentication. Check the commit and abort
  readbacks for backup, linear, cyclic and value files.
* `dual` compares two independently read backup files after commit, abort,
  reselection and failed lookup. Only commit persisted A1 and B2.
* `key_sets` includes ChangeKeyEV2 results 00, 40 and AE. `limits` covers
  signed values and limited credit enabled and disabled in all three modes.
* `reader` crosses backup, value and record mutations with all three modes.
  Omitting the required reader ID gave 9D on commit. The sequences also
  cover repetition, abort and commit with and without returned transaction data.
* `sdm` covers protected file configuration, settings readback, partial native
  and ISO reads, counters and a subsequent settings change. A native response
  ending in 91AF is only the first part of a read.

## Timer measurements

The first backup commit stored 44 hex. With the timer disabled the next commit
stored 55 after 3.63 seconds of host waits. With settings 01, 02 and 03, the
first protected GetKeySettings transport failure occurred after 1.36, 10.91
and 105.42 seconds of accumulated host waits respectively. These exclude APDU
processing time and reflect polling intervals, not exact expiry thresholds.
After reconnect and reselection the card returned 910C on commit and still
held 44. No status word was received for the failed PC/SC transmission.

In the separate `presence_1` run, PC/SC reported flags 0122 and ATR
3B8180018080 before the error, at the error and 200 ms later. These samples
cannot exclude a transient RF interruption. The field-off and scan steps
represent the host reconnect boundary. Replay cannot reproduce a PC/SC error
recorded in a comment.

## First differences in the first two batches

* `factory` contains real manufacturing bytes in the final GetVersion frame.
  The model supplies different manufacturing data.
* Four `denied` cases return 919E for a zero-length write where replay returns
  91AE. The two record `bounds` cases return 919E for a zero-length update
  where replay returns 91BE.
* `sdm_encrypted` and `sdm_limit` return 919E on the final settings change
  where replay returns 917E. In `sdm_picc` the first partial read hits runner
  transport error 4. The capture does not supply the card's internal randomness.
* `timer_2` and `timer_3` hit runner transport error 1 during polling before
  the measured PC/SC failure.

The other 92 transcripts in these two batches pass native replay. A passing replay checks the
represented steps only.

## Resumed captures and permanent changes

* The `mac` and `full` cases for D40, ISO 2TDEA, ISO 3TDEA and AES cover
  protected alternate writes and reads for standard, backup, linear and
  cyclic files. The `capacity` cases add EV2 record wrap, full files,
  updates and clear with commit and abort in each communication mode.
* In `dual_mac` and `dual_enc`, authenticating to the secondary application
  before the primary write gave 91AE. In `dual_ordered`, writing to the
  primary before secondary authentication let both writes succeed. Commit
  persisted A1 and B2. Abort, reselection and a failed lookup left both zero.
* `sdm_chained` follows the native continuation frames to the final status
  and compares the alternate read command, with counter observations.
* [Before format disable](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pcsc_dual_ordered_enc_error.vec),
  authenticated format returned 9100 and the directory was empty.
  [After format disable](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pcsc_terminal.vec),
  authenticated format returned 911C. The application remained listed and
  readable. Authenticated deletion succeeded and the directory was empty.
* The terminal vector also records the reader-reported ID after each power
  cycle. It changed from a seven-byte UID to IDs starting with 08, then 80,
  then 08 again. The plain SDM UID field became fourteen ASCII zeroes.
  Authenticated GetCardUID continued to return the original UID.

## Final PC/SC batch after permanent format disable

These 19 captures have suffixes starting with `rid_`. Every capture includes
both a successful operation and a refusal. The raw log SHA-256 is
`4db62f0f1abf20a578dbe34c65a62705885d98869063c2e6447f96fd43cde251`.

The final test card requires authenticated virtual card selection and a
proximity check after activation. Both requirements are permanent, as are
Random ID and PICC format disable. The PICC master key changed from the
factory DES type to AES. The master, delegated, VC configuration, VC selection
and proximity test keys use 16 zero bytes each. The installation identifier
is `D2760000850100`. Final GetKeySettings returned `0F81`. The application
directory is empty. Slots 0 through 3 last used version 4 and slot 4 version 1.

The [two-round capture](../tests/vectors/desfire/v7/hardware/hardware_physical_ev3_8k_pcsc_rid_gate_2.vec)
shows the activation order. Selection alone left GetApplicationIDs at 910B.
A successful proximity check changed that result to 9100. An authenticated
GetCardUID then confirmed the original seven-byte UID. The `combined` case
also tested proximity alone, which left the directory inaccessible. With
both checks complete the backup file retained 10203040 after a commit,
reactivation, a second write of 50607080, abort and another reactivation.
The test application was then deleted. PC/SC exposes no RF timing evidence.

### Delegated application results

The card allowed authenticated application format despite the permanent
PICC format restriction. After disabling format on the delegated application,
format returned 919D and file 03 remained. Deleting the application and
reusing the same slot version returned 919D on creation. Incrementing the
version succeeded.

Maximum accepted file sizes in bytes follow. For each entry the next byte
returned 910E. The application was formatted before each allocation.
These results apply to the captured application settings and file types.

| Slot quota | Standard | Backup |
| --- | ---: | ---: |
| 8 | 96 | 32 |
| 16 | 352 | 160 |
| 32 | 864 | 416 |
| 64 | 1888 | 928 |

Use `quota_standard` for standard files and `quota_reset` for backups.
The earlier `quota` sequence used file deletion alone. Repeating a previously
accepted size could then fail, so it does not establish a clean boundary.

### Replay of the final batch

Nine pass native replay. Five compare refused access with authenticated
retry across D40, ISO 2TDEA, ISO 3TDEA, AES and EV2. Four exercise mandatory
selection with one, two, four and eight proximity rounds.

Ten complete transcripts remain non-replayable. Their first differences are
listed below. Setup limitations and missing random inputs are distinct from
card status differences.

* `directory` reports 7,872 free bytes where replay gives 8,192.
* `delegated` returns 910E where the model accepts creation. In
  `slot_lifecycle` the model refuses delegated format with 911C.
* The three `quota` runs start with previously used vacant slots. Replay
  lacks that slot history and returns 91A0 for GetDelegatedInfo.
* `optional` and `required_pc` return 0103200A for PreparePC where replay
  supplies 01032000 after provisioning.
* `required_vc` and `combined` stop at runner transport error 4 during
  incomplete or out-of-order proximity sequences. No card status was
  substituted for the runner error.
