# Classic physical capture inventory

Classic 1K, compatible 1K, and Mini specimens, 9,433 hardware sessions and 180,598 recorded frames. Run both commands from dfc-core.

```sh
python3 -B tests/check_classic_vectors.py
python3 -B tests/test_classic_vectors.py
```

The first checks manifests, binary records, TSV exports, inventory and selected behavioral assertions. The second exercises regression cases from independent review. Device timestamps, direction and stored bytes are checked against the TSV. Encrypted host results and RF bytes represent separate observations. Frame shapes can be checked without proving the decrypted contents. These captures still need a bit-aware emulator replay runner and append-only protection. Keep each batch intact and add new evidence in a new directory.

## Early specimen comparison

Batches 01–09 cover the first specimen. The operator identified specimen 02 as Fudan. [10](hardware/20261224-10/README.md) covers selection and recovery. [11](hardware/20261224-11/README.md) covers factory permissions, signed arithmetic, value transfers and restoration. Under the same visible factory access bytes, Key B reads returned data on specimen 02 and a rejection on specimen 01. Preserve this distinction in explicit profiles. Selection bytes alone are insufficient for choosing one. The exact Fudan part remains unspecified.

[12](hardware/20261224-12/README.md) records selection, read rejection and HALT recovery on specimen 03. [13](hardware/20261224-13/README.md) records authentication, reads, failed trailer rewrites and readback after a partial standard wipe. Sector 1 retains access bytes `70 FF 08` and its earlier keys.

## Command evidence

Command scope follows the [NXP Classic EV1 1K datasheet](https://www.nxp.com/docs/en/data-sheet/MF1S50YYX_V1.pdf), sections 9–12. Filenames in the linked directories identify the sessions.

| Commands | Positive evidence | Negative or recovery evidence |
| --- | --- | --- |
| REQA, WUPA, HALT | [01](hardware/20261224-01/README.md) wake, [02](hardware/20261224-02/README.md) reqa-select | active-reqa, active-wupa, halt-wakeup |
| Anticollision and SELECT | 02 prefix-select-1 through -4 | prefix-other, ready-other-uid and ready-cl2 at level one |
| AUTH A and B | [03](hardware/20261224-03/README.md) and [04](hardware/20261224-04/README.md) with assigned keys | [08](hardware/20261224-08/README.md) reauthentication after sector change. A denied data command does not prove failed authentication |
| READ and WRITE | 03 write-pattern and read-pattern, 04 transitions | 03 write-zero-a/b, abort-write, 08 last ordinary block |
| INCREMENT and DECREMENT | 04 balance groups, [06](hardware/20261224-06/README.md) signed limits | 03 nonvalue, 06 overflow, underflow and reset |
| RESTORE and TRANSFER | [05](hardware/20261224-05/README.md) value copies, 08 local and reauthenticated transfers | 03 unstaged, 08 stage-cross-denied and failed-fresh |
| SET_MOD_TYPE | [07](hardware/20261224-07/README.md) same strong setting and [09](hardware/20261224-09/README.md) strong to normal and back | Key A in sector 1 rejected, unchanged readback. Factory B rejection alone cannot isolate command privilege |
| PERSONALIZE UID USAGE | Requires applicable seven-byte hardware | No session on this specimen |

The 288 reversible and 180 permanent checks count operation scenarios. Of 78 transfer scenarios, 14 stopped at source RESTORE (eight in 04 and six in 05). Those establish source rejection only. The remaining 64 reached the destination. The five permanent sectors each have three data conditions, not all possible assignments of conditions to a whole sector.

## Remaining evidence

* Use a factory EV1 4K seven-byte card for level-two selection, blocks 127/128, large-sector access groups and block 255. Keep separate provenance for original Classic and EV1, 1K and 4K, and any compatible manufacturers.
* UID configuration locks on completion. Testing every UIDF choice requires separate suitable specimens and explicit allocation. Preserve the current card's identity and originality sectors.
* Keep protocol authentication failure separate from post-authentication permission denial. Batch 13 contains a failed factory-key attempt on specimen 03. A subsequent successful authentication within the same field remains outstanding.
* An independent RF recording is needed to resolve ambiguous three/four-bit annotations. Status readbacks verify configuration transitions. RF amplitude remains unmeasured.

## Later specimen index

The [hardware evidence summary](../../../docs/mifare-family-hardware-evidence.md) indexes batches `20261225-19` through `20261225-33` by chip and credential. It distinguishes genuine NXP EV1, Fudan based compatible cards, and the Mini capacity profile. Onity cards with the same sector 1 key and access bytes show a measured NXP/Fudan Key B READ difference. Batch `20261225-23` repeats an earlier UID; it is not counted as an independent specimen. Batch `20261225-33` is a factory blank static-nonce card used for reversible scratch and client-reported value transitions, with byte-identical full dumps before and after.

Batch [20261228-34](hardware/20261228-34/README.md) is a Gen 1a magic card. It keeps one fixed challenge for Key A, `009080A2`, and another for Key B, `01200145`; the batch notes name only the first. It answers every refusal with 5. Its backdoor pads short writes, repeats the 64 blocks across the address range, sends whatever UID check octet block 0 holds, and acknowledges a new SAK and ATQA without keeping them. The emulated card does the same.

Batches [20261228-35](hardware/20261228-35/README.md) and [20261228-36](hardware/20261228-36/README.md) are one Fudan FM11RF08S. Logins `64` and `65` take the key `A396EFA4E24F` and then read the whole card, with keys blanked, including two hidden sectors addressed `80` to `87`. The nested challenge depends only on the sector and its key. The first digit of an opcode selects the command, so `31` reads and `A1` is acknowledged as a write and dropped.

Batch [20261229-41](hardware/20261229-41/README.md) is another Fudan chip. It has the fixed challenges of batch 34 without the backdoor, and a constant one for the first nested login. It refuses a damaged frame where the FM11RF08S mostly stays silent.

Batch [20261229-42](hardware/20261229-42/README.md) is Fudan's 4K chip, the FM11RF32N. It is the first here with recordings from sectors of sixteen blocks.

Batch [20261229-43](hardware/20261229-43/README.md) is a genuine NXP EV1 given every frame that the Fudan chips got. Until then, what the emulator did with damaged frames, value overflow and blocks past the end was an assumption, and most of it was wrong.

[Batch 20261229-44](hardware/20261229-44/README.md) records two-level selection, prefix matching and wake-up on a seven-byte UID tag identified by the operator as Magic Gen3. The genuine EV1 4K gap remains open.

[Batch 20261229-45](hardware/20261229-45/README.md) covers all 47 user blocks of a four-byte UID Classic-compatible tag, cross-sector value transfers, signed limits and permanent access conditions. The manufacturer is unconfirmed.

[Batch 20261231-46](hardware/20261231-46/README.md) destructively characterizes a five-sector Magic Gen3 Mini. It covers every block under both keys, attacks, writes, values, all access conditions, MAD/NDEF recovery, every opcode and authentication/read address, incomplete-write mutation, Gen3 UID/block writes and freeze, and five distinct final sector states.

[Batch 20261231-47](hardware/20261231-47/README.md) repeats that characterization on the seven-byte UID Gen3 Mini from batch 44. It reproduces incomplete-write mutations, shows that Gen3 full-block writes normalize manufacturer bytes, and captures a seven-byte Gen3 block write resetting sectors 1–4 to factory state before final freeze and terminal reconfiguration.

## Replay against the emulator

`tests/test_dfc_mifare_replay.c` sends every recorded reader frame to the emulated card and requires the recorded reply, parity included. `replay/sessions.txt` lists the starting memory, the card's behavior and the session order. It is assembled from the batch notes, session lists and dumps, and is not a capture.

Every recording must be listed there, and all of them are replayed. The sector 1 keys for batch 20261224-13 were derived from its recorded logins. They belong to retired test credentials.
