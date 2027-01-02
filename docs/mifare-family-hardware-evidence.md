# MIFARE family hardware evidence

This index accompanies the [implementation plan](mifare-family-implementation-plan.md). Physical Proxmark3 captures, PM3 command logs, and official vectors are separate evidence types. The batch READMEs give card state, provenance, limitations, and restoration details. Raw `.trace` files and byte-export `.tsv` files are kept together and checked against SHA-256 manifests. Local account names in PM3 client log paths were normalized to `cindersocket` for publication; device trace bytes were left unchanged.

## Capture inventory

| Family | Physical evidence | Main check |
| --- | --- | --- |
| Classic 1K, compatible 1K, and Mini | [Classic inventory](../tests/vectors/classic/README.md) and [hardware batches](../tests/vectors/classic/hardware/) | `python3 -B tests/check_classic_vectors.py` |
| Original Ultralight | [16-page MF0ICU1 batch](../tests/vectors/ultralight/hardware/20261225-01/README.md) | `python3 -B tests/check_ultralight_captures.py` |
| Ultralight C and compatible | [ULC inventory](../tests/vectors/ultralight-c/README.md) | `python3 -B tests/check_ultralight_c_captures.py` |
| Ultralight EV1 | [EV1 inventory](../tests/vectors/ultralight-ev1/README.md) | `python3 -B tests/check_ultralight_ev1_captures.py` |
| Ultralight AES | [AES inventory](../tests/vectors/ultralight-aes/README.md) | `python3 -B tests/check_ultralight_aes_captures.py` |
| Ultimate Magic Card | [Gen 4 inventory](../tests/vectors/gen4/README.md) | `python3 -B tests/check_gen4_captures.py` |

Run `make -C tests check-mifare-vectors` to execute the inventory checks and the Classic regression tests together.

## Classic and Mini findings

The [early Classic batches](../tests/vectors/classic/README.md) cover selection, authentication, all reversible access conditions and permanent access settings, writes, value operations, boundaries, and negative cases. They include both genuine NXP and Fudan based cards. Distinguish failed authentication from successful authentication followed by a permission denial; the latter is directly observed.

The later hotel-card batches add distinct applications and silicon controls:

| Batches | Evidence and disposition |
| --- | --- |
| [19](../tests/vectors/classic/hardware/20261225-19/README.md), [20](../tests/vectors/classic/hardware/20261225-20/README.md), [24](../tests/vectors/classic/hardware/20261225-24/README.md), [27](../tests/vectors/classic/hardware/20261225-27/README.md) | Genuine NXP Classic EV1 hotel cards with signed originality data, full 72-block dumps, populated sectors, and Key A/Key B access checks. Preserved. |
| [21](../tests/vectors/classic/hardware/20261225-21/README.md), [25](../tests/vectors/classic/hardware/20261225-25/README.md), [28](../tests/vectors/classic/hardware/20261225-28/README.md), [31](../tests/vectors/classic/hardware/20261225-31/README.md) | Distinct Fudan based Onity specimens with full 64-block dumps. Their sector 1 Key B READ succeeds under the tested access bytes. Preserved. [23](../tests/vectors/classic/hardware/20261225-23/README.md) is a repeat observation of an earlier UID, not a separate specimen. |
| [22](../tests/vectors/classic/hardware/20261225-22/README.md), [29](../tests/vectors/classic/hardware/20261225-29/README.md), [32](../tests/vectors/classic/hardware/20261225-32/README.md) | Genuine NXP Classic EV1 Onity controls with full 72-block dumps. Under the same sector 1 key and `FF 07 80 69` access bytes, correct Key B authentication is followed by a short encrypted READ denial. Preserve this NXP/Fudan distinction as explicit specimen behavior. |
| [26](../tests/vectors/classic/hardware/20261225-26/README.md) | Saflok MIFARE Mini, SAK `09`, complete 20-block dump, both-key reads, wrong-key failure, and block `20` rejection. Preserved. Mini write and value transitions still require a suitable Mini test card. |
| [30](../tests/vectors/classic/hardware/20261225-30/README.md) | Signed NXP 1K with valid MAD v1 AID `9051` for DORMA/KABA hotel access, complete 72-block dump, distinct sector keys, and negative reads. Preserved. |
| [33](../tests/vectors/classic/hardware/20261225-33/README.md) | Factory blank Fudan based 1K with static nonce `01200145`, scratch writes and client-reported value transitions. Full before/after 64-block dumps match byte for byte. |
| [34](../tests/vectors/classic/hardware/20261228-34/README.md) | Gen 1a magic 1K with a fixed challenge for each key. Backdoor reads and writes, damaged writes, invalid access bits, UID and check octet changes, value operations and NDEF images. All 266 recordings replay. |
| [35](../tests/vectors/classic/hardware/20261228-35/README.md), [36](../tests/vectors/classic/hardware/20261228-36/README.md) | Fudan FM11RF08S 1K. Backdoor key, two hidden sectors, a nested challenge fixed for each sector and key, damaged and short writes, and every opcode and block number in three login states. All 3,105 recordings replay. |
| [39](../tests/vectors/classic/hardware/20261228-39/README.md) | The same FM11RF08S with frames it cannot use. It overlooks the parity of a login answer, never hints at a wrong key, and leaves one bit out of the parity after a split anticollision octet. All 76 recordings replay. |
| [41](../tests/vectors/classic/hardware/20261229-41/README.md) | Another Fudan 1K, with fixed challenges for plain and first nested logins. It refuses damaged frames, and a readable Key B may write its trailer |
| [42](../tests/vectors/classic/hardware/20261229-42/README.md) | Fudan FM11RF32N 4K. The backdoor of the FM11RF08S under another key, login codes that can open a sector to nothing, and access conditions of the large sectors. All 116 recordings replay. |
| [43](../tests/vectors/classic/hardware/20261229-43/README.md) | Genuine NXP Classic EV1, and the reference for a card without behavior flags. Damaged and odd frames in every state, all opcodes and block numbers, value limits, and both originality sectors. All 192 recordings replay. |
| [44](../tests/vectors/classic/hardware/20261229-44/README.md) | A seven-byte UID tag the operator identified as Magic Gen3. Its first cascade level answers SAK 0C, not 04 (`SakInCascade`). Selection only. All 33 recordings replay. |
| [46](../tests/vectors/classic/hardware/20261231-46/README.md) | Magic Gen3 Mini test tag. Full reversible memory, value, ACL, MAD/NDEF and Gen3 coverage, exhaustive opcode/address probes, an incomplete-write mutation, final UID freeze and distinct irreversible sector states. The 1,579 recordings are integrity-checked but not yet in emulator replay. |
| [47](../tests/vectors/classic/hardware/20261231-47/README.md) | Seven-byte Magic Gen3 Mini matching batch 44. It reproduces the Mini matrix, records Gen3 block normalization and a full reset of sectors 1–4 during a seven-byte Gen3 block write, then freezes the final identity and reapplies distinct terminal sectors. The 1,557 recordings are integrity-checked but not yet in emulator replay. |

A prior [Fudan Saflok Classic batch](../tests/vectors/classic/hardware/20261224-18/README.md) includes complete prewipe and postwipe dumps and recovered key files. Its verifier checks factory restoration while preserving manufacturer block 0. Only HID credentials are candidates for future wipe work; the hotel cards above remain intact.

**Value trace limit:** In batch 33, PM3 resets its trace before the final encrypted READ performed by `hf mf value`. The `value-*.trace` files confirm final readback exchanges. The set, increment, decrement, and restore/transfer results are in `operations.log`; their command exchanges are still a wire-capture gap.

## Ultralight and Ultralight C findings

The [original Ultralight batch](../tests/vectors/ultralight/hardware/20261225-01/README.md) includes a complete 16-page dump, nonzero OTP, READ rollover, out-of-range requests, wrong CRC, unsupported commands, and an accepted extra-byte READ. Write, OTP, and static-lock transitions remain for a sacrificial original Ultralight.

The [ULC default-key transition batch](../tests/vectors/ultralight-c/hardware/20261224-11/README.md) contains a cryptographically checked successful 3DES transcript, wrong-key failures, both AUTH1 modes, authenticated and unauthenticated READ/WRITE, key rotation, counter saturation, and high-lock transitions. The NXP key is stored across pages `2C`–`2F` as `425245414B4D454946594F5543414E21`; PM3 takes `49454D4B41455242214E4143554F5946` as its argument after reversing each DES component. Earlier direct page-order key attempts cannot establish default-key rejection. A correctly encoded default-key rejection is captured in [batch 12](../tests/vectors/ultralight-c/hardware/20261224-12/README.md).

A PM3-fingerprinted [Feiju FJ8010 specimen](../tests/vectors/ultralight-c/hardware/20261224-13/README.md) and a [genuine NXP control](../tests/vectors/ultralight-c/hardware/20261224-14/README.md) have different observed unsupported-command responses. A second [Feiju specimen](../tests/vectors/ultralight-c/hardware/20261224-15/README.md) repeated encrypted 3DES challenges in 64 captures; a [genuine NXP control](../tests/vectors/ultralight-c/hardware/20261224-16/README.md) returned 64 distinct challenges in 64 sessions. The trace sample does not establish either chip's full generator algorithm. The [supplier listing](https://cardcube.tech/product/rfid-card/hf-card/custom-rfid-card-fj8010-compatibel-with-ultralight-c-iso14443-a/) describes FJ8010 as Ultralight C compatible, and [Nye et al., section 11.3](https://opencryptology.org/2026/100.pdf) cites Feiju's FJ8010 technical manual. No accessible public copy of that manual was found during capture research. Use the NXP MF0ICU2 PDF for normative protocol behavior, and physical traces for compatibility differences.

The user supplied UID-specific 3DES keys for eleven NXP ULC cards. [Five authenticated on hardware](../tests/vectors/ultralight-c/saflok/confirmed.csv) and are Saflok under the user's classification rule. [Two failed in both PM3 byte orders](../tests/vectors/ultralight-c/saflok/not_saflok_by_key.csv) and are excluded under that rule. [Four remain untested](../tests/vectors/ultralight-c/hardware/PROVIDED_ULC_KEYS.csv). The [provenance review index](../tests/vectors/ultralight-c/hardware/ULC_PROVENANCE_REVIEW.csv) records every UID, OTP, visible-page count, first rejected READ start, and current key-test status.

The five authenticated Saflok dumps report AUTH0=`0A`, AUTH1=`00`. On these cards an unauthenticated READ starting at `09` returns bytes through `0C`; a READ starting at `0A` fails. This shows the card checks the READ start address. The saved PM3 dump inserts the supplied key into pages `2C`–`2F`; direct authenticated READ of page `2C` fails. Those saved key-page bytes are input-key metadata, not bytes read from the card. A transient PM3 selection failure and successful retry on one card are retained in [diagnostic evidence](../tests/vectors/ultralight-c/hardware/20261225-18/diagnostic/).

Remaining targeted ULC captures include AUTH0=`03` protecting OTP, counter carry and zero increment below saturation, authentication interruption/retry with exact short-frame RF bit lengths, and a second chip or reader for the observed zero increment at `FFFF` response. Keep those as evidence gates, without inferring them from existing captures.

[Batch 20261228-28](../tests/vectors/ultralight-c/hardware/20261228-28/README.md) is a USCUID-UL set up as an Ultralight C, so it is evidence for that clone and not for NXP silicon. The emulated card reproduces it with two settings that NXP cards do not need: it refuses READ_SIG where they stay silent, and it accepts a zero step on a counter at `FFFF`. The rest of the batch needs no special case.

[Batch 20261228-29](../tests/vectors/ultralight-c/hardware/20261228-29/README.md) takes a genuine NXP Ultralight C from its delivered state until every lock is set. A full counter refuses every step, zero included, as the earlier NXP capture did. It refuses unknown commands with NAK 0. It also refuses a login started over before the first is finished, but stays silent for a READ sent at that point. All 853 recordings replay.

[Batch 20261228-37](../tests/vectors/ultralight-c/hardware/20261228-37/README.md) covers what the same card does with frames it cannot use. An Ultralight C follows it unless a clone's profile says otherwise:

- Every confirmed NXP card that was sent an unknown command refused it. The silent ones are clones: Feiju FJ8010, USCUID-UL, and four cards whose UIDs end in `1589`. PM3 fingerprints three of those as Giantec GT23SC4489, and the fourth shares their UID ending and silence. The flag `IgnoresUnknownCommands` marks them. The Original and AES cards from NXP stay silent.
- A second AUTHENTICATE is refused once a login has begun or succeeded.
- Until it is selected, the card overlooks a wrong CRC in SELECT and in READ of page 0.
- COMPATIBILITY_WRITE to a page that cannot be written is refused at its first step.
- HLTA works in spite of wrong parity.
- An error sends a card that was woken from HALT back to HALT.

The card hears nothing for 1.37 ms after it has refused a frame. The emulated card keeps no time and does not reproduce this. A build with Ultralight C alone holds frames of 19 octets, so it cannot refuse a longer one.

## Ultralight EV1 and AES

The EV1 physical batches cover the captured page layouts, password/PACK outcomes, counters, locks, and negative behavior; see the [EV1 inventory](../tests/vectors/ultralight-ev1/README.md) for batch details and the checker. The Ultralight AES card `04C068CA7B2190` has a valid originality signature but rejects the all-zero DataProtKey and user reads. Its [physical batch](../tests/vectors/ultralight-aes/hardware/20261224-01/README.md) supplies negative authentication and access evidence. NXP's [worked authentication and secure-messaging examples](../tests/vectors/ultralight-aes/official/an13452-rev1.1.json) provide official positive vectors. [Batch 20261228-01](../tests/vectors/ultralight-aes/hardware/20261228-01/README.md) covers card `048997F2F02190` from its delivered state to its final lockout: both keys, secure messaging, random ID, access modes, counters, locks, signature personalization and the failure limit. The emulated card reproduces every reply in both batches.

[Batch 20261228-38](../tests/vectors/ultralight-aes/hardware/20261228-38/README.md) returns to that locked card with damaged and unexpected frames. It differs from NXP's Ultralight C: it ignores unknown commands, checks the CRC before it is selected, looks at the parity of HLTA, takes an early READ of any of the first sixteen pages, and stays silent when anticollision stops inside a check octet. Its originality key, which NXP keeps to itself, was locked out together with the other two. On a card that is not, the emulated card sends a random challenge and refuses every answer, which has not been captured. All 194 recordings replay.

Across all families, PM3 records short responses with byte-width annotations. The recorded durations settle the width: every short reply in the Classic and Ultralight corpora lasts as long as four bits, 576 or 640 carrier ticks, where a full octet takes at least 1,152. Do not silently promote client logs or reconstructed values into byte-verifiable wire evidence.
