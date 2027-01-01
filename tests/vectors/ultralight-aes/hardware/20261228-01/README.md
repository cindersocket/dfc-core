# Ultralight AES 048997F2F02190, destructive characterization

    origin: physical-card
    capture-batch: 20261228-01
    capture-status: provisional

One operator-designated factory test specimen, 28 December 2026. All 19
entries in MF0AES(H)20 rev 3.3 Table 20 occur on air, counting each cascade
operation and both authentication parts separately. This is command coverage.
The [plan](../../../../../docs/ultralight-aes-capture-plan.md) includes more
conditions than one specimen can supply.

## Evidence and order

Use [inventory.csv](inventory.csv) in numeric order. Each session stem maps
to one original PM3 binary .trace and one TSV. Each new stem begins a new
field. Persistent changes carry forward. Within a file, preserve the order
including repeated requests, absent replies and failed operations. The index
shows up to two initial octets per reader frame after final selection, or
after ATQA when selection did not complete. A prefix can include CRC or MAC.
Tag sizes include CRC when present. These two lists omit interleaving.
Use the TSV to associate replies with requests. The raw file retains parity.
The TSV uses seven bits for REQA/WUPA and byte storage width otherwise.
A stored single byte does not establish the RF bit length. A missing frame
means no reply recorded within the reader window.

Proxmark3 RDV4 via USB-CDC, FPGA HF, client and OS
`Iceman/master/v4.23346-2603-g029c9b02d-suspect`, build 7dba7762c.
ISO 14443-A Layer 3, PM3 raw exchanges and AES authentication, firmware
secure channel where applicable. Same-field reauthentication used a host
reader with fresh random inputs. The PM3 authentication helper repeats
reader input across captures. Do not assume all reader challenges are unique.
No traces are assembled from multiple recordings.

- [base](base.tsv) is the full initial map and version. Wire ATQA 4400,
  final SAK 00, version 0004030104000F03. Internal byte 48, user area,
  OTP, lock bytes and counters initially zero except for the internal byte.
  Settings 29/2A = 0000003C/8C050000. Readback masks the keys.
- [auth0](auth0.tsv) and [auth1](auth1.tsv) independently establish both
  factory keys. [identity](identity.tsv) includes both READ_SIG responses.
  The 48 bytes match the operator report in [originality.json](../../originality.json).
- 170 sessions select a four-byte random ID, ATQA 0400 and SAK 00.
  The initial CL1 response begins 08. Identify the physical specimen by
  the surrounding configuration transitions and authenticated UID reads.
  Some incomplete selection controls have no UID. Do not require a fixed
  UID substring in every file.

## Session guide

| Order | Evidence |
| --- | --- |
| 1–22 | Initial map, both roles, every READ start and single-page FAST_READ, ranges, VCSL, HALT, REQA |
| 23–56 | Invalid arguments, lengths, CRC, session interruption, HALT and recovery |
| 57–77 | Reversible user writes at 04, 0F, 10, 27 and refusal controls |
| 78–132 | Nine individual key rotations, both roles checked after every change, then restore |
| 133–147 | Secure messaging and random ID controls |
| 148–523 | Twenty configurations, three access states each, with restoring writes and full map checks |
| 524–547 | VCTID, protected UID key rotation, sustained secure messaging and recovery |
| 548–559 | Full user pattern, partial update and clear |
| 560–663 | Counter 2 permission combinations with and without secure messaging |
| 664–718 | All three counters through maximum and overflow |
| 719–780 | OTP, Type 2 container and seven NDEF update sequences |
| 781–849 | Original, custom and restored signature, reversible and permanent locks |
| 850–881 | Selection order, partial cascade, restarted authentication and frame errors |
| 882–897 | Split data and same-field reauthentication in both orders |
| 898–919 | Invalid MACs, framing errors and read-only capability container |
| 920–1018 | Static and dynamic locks, block locks, random ID after locking |
| 1019–1033 | Four protected key rotations under secure messaging |
| 1034–1052 | Both individual key locks and their block lock |
| 1053–1069 | Invalid confirmation, recovery, failure limit and configuration lock |
| 1070–1090 | Terminal behavior of each role, persistent state and originality |

Mode names m0/m1/m2/m3 encode the first byte of page 29, respectively
fixed/plain, random/plain, fixed/secure and random/secure. The next field
is open (AUTH0 3C), w (10, write only), rw (10, read/write), all (04,
read/write) or cfg (29, read/write). Suffixes a, 1z and 0z indicate
ACTIVE, UIDRetrKey and DataProtKey. A plain request after authentication
in a secure profile is intentional. An earlier refusal can terminate a
sequence. Later commands without replies do not independently establish
their access conditions.

[verification.csv](verification.csv) records successful mutual authentication
by slot and key label, and the number of verified command/response MAC pairs.
Labels Z, D, U and R use the reader-order values in the plan. Slot 0 comes
first in paired names. Plain rotation order was ZZ, DZ, DU, RU, RZ, ZZ,
ZU, DU, DZ, ZZ. Protected UID rotation was ZZ, ZU, ZZ. Secure rotation
was ZZ, ZU, DU, DZ, ZZ. Each four-page secure update is in one session.

## Measurements

- [longmac-sequence](longmac-sequence.tsv) has 131 protected GET_VERSION
  pairs after a single login, including the 00FF to 0100 counter transition.
  [secure-user](secure-user.tsv) includes standalone MAC acknowledgments.
- [reauth-1010](reauth-1010.tsv) alternates the roles four times. READ 0F
  rolls to manufacturer data under UID access and includes the 10 marker
  with data access. [split-active](split-active.tsv) also shows FAST_READ
  spanning the boundary refused.
- [rid-locks](rid-locks.tsv) returns ten zero bytes then the real lock
  and OTP bytes for READ 00. READ_SIG returns 48 zeros. Compare
  [rid-locks-reveal](rid-locks-reveal.tsv). The internal byte is masked too.
- All counters reached FFFFFF. Positive overflow returned 04 without
  changing the value. Zero at maximum returned 0A. The high operand byte
  did not add to the stored 24-bit value. Counter 2 started this series at
  16 decimal after the permission matrix.
- NDEF cases contain empty, text, URI, two records, a 142-byte record,
  shorter replacement and clear. Each pending image precedes the final
  first-page write. These are storage captures, without phone validation.
- The name [sig-default-locked](sig-default-locked.tsv) reflects the planned
  case. The initial same-value write actually returned 0A. Initial lock
  state was not independently measured. Plain writes replaced all 12
  blocks with lab bytes 00 through 2F. Secure writes restored the specimen's
  original signature. Every block has a readback. Reversible locking refused
  changes. Permanent locking was applied only after restoring the original.
- OTP clear and attempts to set frozen subordinate locks returned 0A with
  no corresponding bit change. Compare [static-frozen](static-frozen.tsv)
  and [dynamic-frozen](dynamic-frozen.tsv) with direct locked-page refusals.
- AUTH_LIM = 2. One invalid confirmation was followed by successful data
  authentication. The final series sent three invalid confirmations to
  slot 0. [limit-valid-0](limit-valid-0.tsv) then received 04 at part one,
  while [limit-valid-1](limit-valid-1.tsv) completed. The slot 0 refusal
  persisted after that success. After three slot 1 invalid confirmations,
  both slots returned 04 at part one. No successful login was attempted
  between failures two and three. Do not infer the exact internal count.

## Final state and limits

[terminal-verify](terminal-verify.tsv) is the final full read. Static locks
FFFD, OTP E110120F, first user page 0300FE00, remaining user pages zero,
dynamic page FF073F00. The frozen clear bits deliberately leave 09 and
26–27 as controls. Pages 29/2A/2D are 00000029/4C050200/E0000000.
Both zero keys were locked before the terminal tests. Both logins are
now refused. The original signature is permanently locked and matches
[terminal-signature](terminal-signature.tsv). This specimen cannot return
to its initial state.

All 2,180 raw and TSV hashes were checked and all TSV rows compared with
their binary exports. Independent offline checks with the assigned lab keys
verified both nonce rotations for 469 completed authentications and 713
protected pairs. Another 39 valid protected commands received short refusals.
Two deliberately incorrect MACs were rejected. The 5,486 CRC-bearing tag
frames checked passed CRC-A. These are capture checks, separate from DFC
client and tag replay.

Open cases include NXP-only OriginalityKey authentication, alternate
irreversible lock combinations, exact threshold discrimination, parity
injection, measured short-frame widths, EEPROM faults, full session-counter
exhaustion and independent phone/reader interoperability. No hardware
faults were induced. No existing capture was edited.
