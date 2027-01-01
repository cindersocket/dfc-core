# MIFARE Ultralight AES physical capture plan

First deliverable: a read-only batch from 048997F2F02190 with full selection,
both successful authentication exchanges, and evidence of which commands remain
available in each state. No card changes are authorized by this plan.

Run A and positive B first. Schedule isolated negative cases next, then
writable profiles C/D and the application scenarios below. Reserve E for
dedicated spares. F applies throughout. A checkbox covers a family of cases.
Expand it into separate [ledger](ultralight-aes-ledger.tsv) rows before use.
The ledger starts with one summary per case family and pre-expanded mode
rows. Copy it into the batch, split each row by operation and outcome and
record exceptions. A mode row describes a target state, never a write order.

## What counts

Use [NXP MF0AES(H)20](https://www.nxp.com/docs/en/data-sheet/MF0AES%28H%2920.pdf),
local MF0AES_H_20.pdf rev 3.3 (6 February 2026), §§8.4–8.10, Tables 20–23 and
§10. Page addresses and command bytes below are hex. Treat predictions as
questions until measured. Record discrepancies with the exact revision, mode,
reader and specimen. Preserve both results. Never substitute a reader log, an
emulator run or an [AN13452 example](../tests/vectors/ultralight-aes/official/)
for physical evidence.

[Batch 20261224-01](../tests/vectors/ultralight-aes/hardware/20261224-01/)
covers WUPA, both cascade levels, version, signature, READ 00, refused READ
04/28/29, refused FAST_READ 28–29 and failed DataProtKey authentication on
04C068CA7B2190. Its configuration and key are unknown. The replay settings
are assumptions. Keep all eight sessions byte-exact.

The operator's PM3 report for 048997F2F02190 suggests version 0004030104000F03,
static locks 0000, OTP 00000000, counters all zero, pages 29–2D
`0000003C 8C050000 00000000 00000000 00000000`, and two known zero lab keys.
Recheck on air. AUTH0=3C disables page protection even though PROT=1.
Do not assume blank user pages, clear dynamic locks or a writable signature.

## Run and record one case

1. Use one isolated lab tag. Record PM3 model, client commit from
   ~/Projects/proxmark3, firmware, antenna, transport, reader settings and
   trace capacity. Disable automatic retries, authentication and selection
   for state tests. Verify a continuous selection through two commands before
   trusting the reader. Use a second reader with passive observation if required.
2. Give each variant its own ID and baseline. Record prior IDLE or HALT,
   observed UID, field cycles, configuration, key role, messaging mode,
   operation, expected result and reference. Keep setup and all follow-ups
   in order. Run a valid control first, then change one condition per trace.
3. Save the original PM3 trace immediately after each client operation before
   another command clears it. Keep a multi-command session in one recording.
   Record direction, ticks, raw bytes including CRC where present, parity
   availability, timeout window, retries, field loss and host errors. Distinguish
   silence, short reply, full reply, missing capture and host refusal. A printed
   00 cannot establish four bits. Use independent RF evidence for exact width.
4. After each error, expect unselection on NAK (§9.3). Record a harmless in-state control without reselecting,
   then fresh selection and the same control. Repeat on separate runs for
   REQA versus WUPA as the first follow-up, since a probe changes state.
   Include a clean field restart. For protected cases compare open and gated
   reads on independent runs, then restore the documented session and repeat.
   Record observed state separately from inference. Never infer session loss
   from a timeout alone. Verify affected bytes and counters after recovery.
5. Stop on identity mismatch, unexpected configuration, unobserved retries,
   missing frames, ambiguous write outcome or failed restoration. Preserve
   incomplete evidence separately. Never retry a mutation blindly.

## A. Read-only baseline and selection

- [ ] A01. Cold REQA (26) and WUPA (52), ATQA in wire order, anticollision
  and SELECT at CL1 (93) and CL2 (95), partial and complete UID selection,
  cascade tag, BCCs and both SAKs. Compare with the seven-byte report.
- [ ] A02. HLTA (50 00) after selection and after each key role. Record
  expected silence, REQA while halted, WUPA and full reselection. Repeat
  after field loss. Compare entry through IDLE and wake from HALT.
- [ ] A03. Selection ordering controls: wrong UID, incorrect BCC, incomplete
  cascade, out-of-order level, repeated SELECT and memory request before
  final selection. Capture the response and next activation for each.
- [ ] A04. GET_VERSION (60) and READ_SIG (3C), twice each. Retain eight
  version bytes and all 48 signature bytes separately from CRC. Record
  independent originality verification against the full UID and key source.
- [ ] A05. VCSL (4B) in ACTIVE with the documented 16-byte installation ID
  and four capability bytes. Compare two valid inputs against VCTID (05
  reported), repeat and follow with READ. Check refusal outside ACTIVE.
- [ ] A06. READ (30) at each start 00–3B. Assemble a page map by comparing
  overlapping four-page windows. Check 02/03, 0F/10, 27/28, 28/29,
  configuration 29–2F, masked key area 30–37, reserved 38–3B and rollover
  at 39/3A/3B to 00. Record actual bytes, including reserved reads.
- [ ] A07. FAST_READ (3A) single pages, each adjacent boundary above,
  04–27 (144 bytes), 00–3B (240 bytes). Require one unchained response
  of 242 bytes with CRC, 250 with the additional MAC in D01. Compare to A06, including first
  and last bytes. Distinguish reader truncation from card response.
- [ ] A08. READ_CNT (39) for 0, 1, 2 twice, before and after field reset.
  Preserve three raw bytes and decoded value per counter. No increments.

## B. Authentication, session lifetime and ordering

Use only assigned lab keys and cards with verified disabled failure limits
for ordinary negative controls. Keep automated key search disabled. Record
both directions of AUTHENTICATE (1A, AF) including intermediate status,
final status and subsequent operation. Random exchanges need independent
protocol verification, not equality across runs.

- [ ] B01. From ACTIVE, use DataProtKey (00) for AUTHENTICATED and UIDRetrKey
  (01) for TRACEABLE separately. Capture two fresh successes each. Repeat
  the in-session reads from A04 and A06–A08 under each role. Run VCSL
  separately after authentication since a refusal can end the session. An open READ alone cannot prove authorization.
- [ ] B02. Compare same-role reauthentication, TRACEABLE to AUTHENTICATED
  and reverse order. Record which transitions succeed, fail or require new
  selection. Repeat the role-specific checks in C02 and C04.
- [ ] B03. Cover absent first part, interruption between parts, unrelated
  read instead of continuation, second start before completion, duplicate
  continuation after completion, HALT and field removal between parts.
  Separate a reader timeout with field held from actual loss of power.
- [ ] B04. Record documented authentication refusals for invalid key
  selector, incorrect lab key and invalid confirmation using standard
  conformance fixtures. Record stage, response and recovery separately.
  Keep failed attempts counted. Never use an unknown-limit specimen.
- [ ] B05. Compare consecutive commands, an idle interval within reader
  limits, HLTA, explicit reselection and field reset after each success.
  Record elapsed time and whether the RF field stayed on.

- [ ] B06. Table 52 reserves selector 02 for OriginalityKey. With supported
  NXP tools only, record the originality result and transition back to ACTIVE
  from each higher state (§§8.4.5–6). Otherwise mark blocked. This is distinct
  from READ_SIG and outside the two programmable key slots.

## C. Separate writable fixtures

Use approved expendable cards. Save a full readable before-image and known
key records first. Read back every change immediately and after power cycle.
Restore and compare before starting the next profile. Treat configuration
and key changes as potential loss of access. Never bulk-write a dump.

- [ ] C01. WRITE (A2) distinct four-byte markers at 04, 0F, 10 and 27
  individually. Check ACK, adjacent pages, same-value write, persistence,
  READ and FAST_READ agreement and restoration. Confirm other pages unchanged.
- [ ] C02. Compare AUTH0=3C, 10 (split), 04 (all user data) and 29
  (configuration) with write-only and read/write protection. For each role
  and ACTIVE, cover below, at and above the boundary. Compare a READ
  beginning just below it for rollover with a FAST_READ spanning it for
  refusal. Test WRITE only on designated user pages. Include authorized
  configuration readback and a controlled reversible configuration change.
  Capture before and after POWER-OFF to IDLE. AUTH0 and PROT take effect
  on that transition (§8.5.8), so readback alone cannot confirm activation.
- [ ] C03. Change one lab key at a time using distinct non-symmetric test
  values (§8.6.3). Record page order, application byte order, activation
  point, fresh authentication with the new key, unchanged other role and
  masked reads through both read commands. Restore and verify both roles.
  Zero-key baseline alone cannot distinguish byte order.
- [ ] C04. With LOCK_USR_CFG clear, change RID only in TRACEABLE or
  AUTHENTICATED with page write permission (§8.5.2). Compare fixed and random ID across multiple field cycles.
  Compare HLTA/WUPA in a held field with POWER-OFF to IDLE for RID refresh. Record
  cascade count, ATQA/SAK, UID-bearing pages via both reads and READ_SIG
  in ACTIVE, TRACEABLE and AUTHENTICATED. Verify revealed identity against
  the original before restoring fixed mode. Repeat with protection enabled.
  Check VCSL against a changed VCTID then restore it.
- [ ] C05. For counter 2, cover all four combinations of read and increment
  permissions in each role. Compare counters 0 and 1 as controls. Defer
  increments to E01. Record which settings apply immediately or on reset.

## D. Secure messaging (§8.8)

Require a reader proven to preserve the field and capture complete MAC
exchanges, plus independent verification against AN13452. Prove the reader
can restore configuration on a spare before changing the test profile.
Start with AUTH0=2A,
which leaves 29 below the boundary. Prove restoration on this exact reader.
Block protected page 29 profiles until the reader can perform configuration
writes under MAC, including after a cold start. Compare messaging off/on, open/split protection and both roles. Keep ACTIVE
plain behavior as a separate control. Use independent runs for refusals.

- [ ] D01. After successful authentication run GET_VERSION, READ, another
  READ, FAST_READ, READ_CNT for all three and READ_SIG without reselection.
  Use permitted ranges and readable counter 2. Isolate any expected refusal
  from the uninterrupted success sequence.
  Record command and response MACs, payload sizes, CRC and offline verdict
  per direction. Compare the first, second and last exchange. Check the
  session counter starts at zero and advances once per direction, two per
  completed pair. Include A07 full-range and a sequence crossing 00FF to
  0100, using reads only. Split long recordings only with proven continuity. Keep it separate from the three persistent counters.
- [ ] D02. On writable fixtures run WRITE, READ, WRITE, FAST_READ and
  restoration. Distinguish a standalone response MAC from plain ACK or
  payload plus MAC. Repeat the permitted E01 increment on a counter spare.
- [ ] D03. Compare plain request where a MAC is required, missing or
  incorrect MAC, and an ordinary address error in MAC mode. Expect an
  unprotected NAK and lost authentication per §8.8.3. Record recovery and
  fresh counter initialization. Keep reader-side rejected response fixtures
  synthetic and separate from card errors.
- [ ] D04. Repeat B02/B05 with messaging enabled. Verify the first exchange
  of each new session independently. Cover counter exhaustion at FFFF in
  synthetic state tests unless a continuous natural trace establishes it.
  Never claim an internal counter value was transmitted when inferred.

## E. Permanent or potentially destructive cases

Allocate a separate approved spare per incompatible final state. Preserve
an untouched control. Verify the full UID immediately before each permanent
step. Stop if unavailable. Record the intended final state before proceeding.

- [ ] E01. INCR_CNT (A5, INC_CNT in Table 20) for each index. Compare zero,
  one, byte carry, exact maximum, overflow and zero at maximum. Capture
  before/after values of all three, immediate visibility and persistence.
  Separate overflow from access refusal. Cross with C05 and D02 before
  exhausting any counter. Compare four-byte increment operands with the
  same low three bytes (Table 39). Distinguish overflow below maximum
  from increment at FFFFFF. Do not assume rollover.
- [ ] E02. OTP 03, successive bit additions and attempted clear. For each
  static page lock (02) and dynamic pair (28), compare both affected and
  neighboring pages before/after locking. Cover block locks with a still
  clear subordinate bit. Record actual readback even on ACK.
- [ ] E03. Separate user configuration lock, each key lock and key block
  lock. Compare permitted updates before and refused or ignored updates
  after, including persistence and authentication with the retained keys.
- [ ] E04. Dedicated failure-limit fixture only. Document the configured
  limit, known starting history, successful authentication before limit,
  threshold versus subsequent failure, persistence and resulting access
  per §8.6.5. Leave open if prior history or reader retry count is unknown.
- [ ] E05. Signature-only spare. Archive the original signature and verify
  it first. Use LOCK_SIG (AC) unlock before WRITE_SIG (A9). Stop if
  permanently locked. On an unlocked specimen cover writes
  across all twelve blocks with clearly marked lab data, READ_SIG after
  each change, reversible lock, locked refusal and unlock. Repeat in MAC
  mode including standalone response MACs before permanent lock on an
  assigned spare. Verify refused unlock and unchanged signature afterward.
  Do not assume the factory signature can be restored.

## F. Error inventory and completion

- [ ] F01. For each applicable command above record a valid-length control,
  short and long form, CRC and parity errors where the reader supports them.
  Include unsupported command, invalid READ/WRITE page 3C and FF,
  FAST_READ reversed and beyond end, counter index 3, invalid signature
  argument/block, invalid lock mode and VCSL length. Route every possible
  mutation to its dedicated fixture. Record unsupported reader operations
  as gaps. Apply the recovery procedure to every refusal.
- [ ] F02. Classify §9.3 Table 21 responses: A ACK, 0 argument, 1 integrity,
  4 overflow, 5/7 EEPROM write, 6 corrupted page indicators. Retain observed
  codes even when unexpected. Keep EEPROM and tearing faults synthetic
  unless naturally observed. Do not induce hardware damage.
- [ ] F03. Maintain one ledger row per variant: ID, fixture, start state,
  profile, stimulus, expected source, observed frames, next state evidence,
  recovery, final persistent delta, trace path and status (open, blocked,
  physical, synthetic, reviewed). Mark unsupported combinations with reason.
  Require success and applicable refusal plus recovery before closing a row.

Follow [batch policy](capture-batches.md) and the [shared checklist](mifare-capture-checklist.md).
Use tests/vectors/ultralight-aes/hardware/YYYYMMDD-NN/ per card and sitting.
Include README.md with origin: physical-card, capture-batch and capture-status:
provisional, ledger, before/after records and tool versions. Pair each .trace
with a byte-exact .tsv and hash both in SHA256SUMS. Preserve original batches.
Update the AES inventory, explicit checker counts and replay/sessions.txt.
The shared checker expects a fixed UID prefix and seven-bit or byte-aligned
frames. Add scoped validation for RID and partial selections before admitting
those traces. Never pad to satisfy the checker. The [replay format](../tests/vectors/ultralight/README.md#replay)
starts each run in a new field, retains memory and models only the first
login key. Use an explicit skip with reason for unsupported sessions until
extended. Keep skipped cases open for replay.
Run `python3 -B tests/check_ultralight_aes_captures.py` and verify replay
separately with test_dfc_mifare_replay from tests/. Inventory integrity alone does not prove protocol correctness.

## G. Application profiles and known-key rotations

These are independent layouts in one 144-byte user area. The card has one
page protection boundary and two programmable key roles. It has no DESFire
application directory, per-application key sets or atomic multi-page commit.
Keep the reader's interpretation separate from the bytes the tag stores.

- [ ] G01. Raw storage. Compare blank, sparse, nonuniform and full 144-byte
  payloads on a writable spare. Round-trip embedded zeros, FF and distinct
  first/last page markers. Update one middle page. Check exact unchanged
  ranges and compare individual reads with a single FAST_READ.
- [ ] G02. NFC Forum Type 2 (§1.4). Use preformatted samples or a dedicated
  OTP spare for the capability container on 03. Record that container and
  all TLVs (type, length, value). Test empty NDEF, text, URI, multiple records,
  a page-crossing record and the largest message that fits after actual
  overhead. Verify discovery, replace short with long and long with short,
  clear and rediscover using a second reader. Check read-only indication
  separately from enforced locks. Use synthetic images for inconsistent
  lengths and over-capacity requests. Record host rejection versus RF result.
- [ ] G03. Public description and protected lab record. Use 04–0F for public
  data and 10–27 for private data. Read each independently and across the
  boundary. Compare write-only protection with read/write protection.
  If using NDEF, advertise only public capacity on a separately formatted
  fixture. Never assume the OTP container can shrink. Confirm an ordinary reader
  can finish the public record without fetching protected pages.
- [ ] G04. Multi-use ticket simulation (AN13452 §§5.1–5.2). Use independent
  OTP and counter fixtures. Capture issue, first use, subsequent use, last
  use and exhausted state. Compare the reader's remaining-use calculation
  against raw storage after each tap. Use a completed increment with no
  subsequent host update as a reconciliation fixture. A reader must reread
  before deciding whether a pending change already happened.
- [ ] G05. Privacy and product identification. Compare a public product
  record, VCTID routing and an authenticated private record under fixed
  and random ID. Check identity and originality separately using H below.
  Never treat VCTID, successful data access or a changing UID as proof of origin.
- [ ] G06. Interrupted application update. Stop between completed page writes
  on a spare. Reopen with a new reader, record the exact committed prefix,
  then restore. Compare application rejection of an incomplete record with
  successful low-level reads. Simulate interruption inside EEPROM programming
  only in a synthetic fixture.

### Mode coverage

For A04, A06–A08, B01–B02, C01, H01 and the G03 split layout, expand every
applicable combination of fixed/random UID, plain/secure configuration,
ACTIVE/TRACEABLE/AUTHENTICATED and open/write-protected/read-write-protected
memory. Use the split boundary for protected rows. For ACTIVE with secure
messaging configured, record plain behavior before authentication. For
TRACEABLE, test identity visibility independently of protected data access.
Repeat C05 across both messaging settings. Verify the defaults again after
each restored profile. Record an explicit blocker for any missing combination.
Do not multiply permanent changes across profiles on the same specimen.

### C03 rotation sequence

These public, non-production AES-128 fixtures are specified in reader order.
Do not store production credentials in a batch.

| ID | Reader-order bytes |
| --- | --- |
| Z | 00000000000000000000000000000000 |
| D | 000102030405060708090A0B0C0D0E0F |
| U | 102132435465768798A9BACBDCEDFE0F |
| R | 89ABCDEF0123456776543210FEDCBA98 |

- [ ] K01. On a zero-key fixture follow (DataProtKey, UIDRetrKey)
  (Z,Z) → (D,Z) → (D,U) → (R,U) → (R,Z) → (Z,Z). Each arrow is a
  separate change with its own before/after trace. Repeat with the UID
  role changed first on another run. Keep the other slot constant per step.
- [ ] K02. For every step compare reader bytes with the four actual page
  frames against Tables 18–19. Use hex 30–33 (decimal 48–51), despite
  the inconsistent decimal column in Table 19. Use Table 7 for 34–37. Record any conversion the client performs.
  Verify the new role and the untouched role after cold selection, then
  verify role-specific access. Include the superseded key as a single
  negative control only under B04 conditions. Never infer success from
  masked readback. Stop on an incomplete four-page change.
- [ ] K03. Repeat on an open fixture and one with protected key pages.
  Cover a refused unauthenticated update on the protected fixture, then
  authorized update, subsequent fresh session and restoration. Include
  secure messaging only with proven configuration and key write support.
  Compare with a data-only write where neither key should change.

## H. Originality on both sides

[Offline vectors](../tests/vectors/ultralight-aes/originality.json) use two
public points. The operator report and NXP example verify with the published
point. Batch 20261224-01 verifies with PM3’s alternate point. Record which
key matched and its trust source. A test key list does not establish a
production trust policy. Run `python3 -B tests/check_ultralight_aes_originality.py`
with OpenSSL 3 or later. This independently checks three valid combinations,
15 mismatched combinations and six changed signatures. The operator report
still needs a raw capture.

- [ ] H01. Build distinct paired fixtures for the two genuine specimens
  above and the published AN13452 §6.1 example. For each retain provenance,
  full seven-byte UID, raw 48-byte signature, trusted public key identifier,
  exact public point and source, verifier version and verdict. Reuse the
  existing older trace unchanged. Obtain a raw trace for the new specimen.
  Verify independently of PM3. The published case stays official-only.
- [ ] H02. Client. Check READ_SIG address 00, framing, CRC and exact
  payload length before verification. Check 48 + 2 bytes plain or
  48 + 8 + 2 with MAC, including CRC. Validate the session MAC first.
  A valid signature carried with failed integrity must not yield success. Follow §8.9.2 and AN13452 §6.1 for
  secp192r1 with the seven UID bytes as input, without hashing. Preserve
  fixed-width r and s (24 bytes each). Keep any library encoding conversion
  outside the raw vector. Cross-check against an independent verifier.
- [ ] H03. Client negative fixtures, offline only. Pair each signature with
  the other UID, change one signature byte, use a different trusted test
  point, truncate or append a byte, supply an all-zero response and simulate
  a missing trust key. Separate invalid signature, malformed response,
  masked/unavailable identity, unsupported verification and transport error.
  A prior positive must not carry over to a new selection.
- [ ] H04. Tag. Replay the recorded READ_SIG request and compare response
  bytes, length, CRC, visibility and next state. Test each role with fixed
  and random ID, messaging off and on, including a cold restart. In random
  ACTIVE distinguish a zero-filled response from refusal. Verify against
  the revealed seven-byte UID only. Include invalid address and length
  plus recovery. Keep manufacturer fixtures immutable.
- [ ] H05. Use E05 to verify client block sequencing, status interpretation,
  lock state and complete readback. Tag tests compare each changed block,
  untouched blocks, refusal persistence and reset behavior. Custom bytes
  must not report verified NXP origin. A valid static signature verifies
  the signed UID relationship alone. It does not prove a live genuine chip.
- [ ] H06. Track B06 separately for both sides. Record the supported NXP
  tool's result, session state before and after and accessible operations.
  Without an authorized implementation mark this capability unavailable.
  No manufacturer secret belongs in the corpus.

## I. Client and tag acceptance

Current checkout: [dfc_mfu.h](../src/dfc_mfu.h) exposes card initialization,
exchange and field loss. [dfc_mfu.c](../src/dfc_mfu.c) dispatches READ_SIG,
WRITE_SIG and LOCK_SIG. It does not model OriginalityKey. The
[tag tests](../tests/test_dfc_mfu.c) and recorded replay do not establish
client support. No corresponding public Ultralight AES reader or originality
verification API was identified. Keep client cases open until exercised
through such an API. The OpenSSL reference checker is independent.

For every row keep separate physical, client, tag and interoperability
verdicts. A trace can be complete while either implementation remains open.

1. Physical control: independent reader and genuine card. Require on-air
   evidence and postconditions. Record reader-only behavior separately.
2. Client: exercise the public reader API against recorded responses, then
   a genuine lab card. For recorded authentication supply matching test-only
   randomness or use a stateful scripted peer. Compare emitted frames, decoded results, status,
   retry bounds, session cleanup and persistent readback. Inject missing,
   late, truncated, duplicate and unexpected responses only in a scripted
   transport. Check that a failed operation cannot return stale data.
3. Tag: feed recorded reader requests to the tag implementation with the
   matching initial state. Check each response or silence, next permitted
   operation and exact memory delta. Use deterministic randomness only in
   tests. Verify fresh live exchanges by protocol invariants. Record RF
   selection and timing as separate transport gates where applicable.
4. Interoperability: independent reader against the test tag, then DFC
   client against DFC tag as a regression. Agreement between two DFC paths
   alone cannot qualify either. Run client-only, tag-only and combined
   builds where available. Record missing APIs, build profiles and binding
   coverage as open work, with the actual test names for passing cases.

## Reference notes

- [DarkFlippers general QA](https://github.com/DarkFlippers/unleashed-firmware/blob/6e212a1353ea65b314a37eb7daf215010e4f71dd/documentation/MifareUltralightAES_QA.md)
  informs C03–C04, K and H: page order, configuration decoding, signature
  length and comparison with an independent reader.
- [Secure messaging QA](https://github.com/DarkFlippers/unleashed-firmware/blob/6e212a1353ea65b314a37eb7daf215010e4f71dd/documentation/MifareUltralightAES_SecureMessaging_QA.md)
  informs D and I: sustained reads, standalone write responses, reader
  fallback and cross-device checks. Trace automatic fallback separately.
- [Issue 1057](https://github.com/DarkFlippers/unleashed-firmware/issues/1057)
  records earlier scope and tooling limitations. Verify local capabilities
  before use. Keep 48-byte signature checks even when a tool omits them.
- [Android example](https://github.com/MichaelsPlayground/NfcMifareUltralightExample)
  describes a discontinued stub and device support differences. For G02
  log phone, OS, NfcA availability, advertised tag technologies and frame
  limits. An unavailable Android API is a host limitation.
- [LibDriver](https://github.com/libdriver/mifare_ultralight) targets EV1.
  Use separate EV1 fixtures for identification and shared read regression.
  Do not import EV1 sizes, authentication or commands into AES expectations.

These sources suggest checks only. No external implementation or external
test verdict is incorporated as a DFC capture.
