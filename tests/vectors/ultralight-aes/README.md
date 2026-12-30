# MIFARE Ultralight AES vectors

[NXP AN13452 worked examples](official/README.md) provide published authentication, secure-messaging, and signature data with page-level provenance. They are official examples, not physical wire captures. [Physical batch 20261224-01](hardware/20261224-01/README.md) records an NXP specimen with verified originality signature, protected reads, and a failed all-zero DataProtKey authentication attempt.

[Physical batch 20261228-01](hardware/20261228-01/README.md) adds 1,090
sessions from 048997F2F02190, including both successful key roles, secure
messaging, random ID, signature personalization and destructive limits.
Its [inventory](hardware/20261228-01/inventory.csv) gives recording order.
`python3 -B tests/check_ultralight_aes_captures.py` checks every batch's
hashes, exports and frame counts, and that both batches of this card replay in
recorded order.
It does not look for a fixed UID in this one, because many sessions show a random one.

[Physical batch 20261228-38](hardware/20261228-38/README.md) sends the same card,
by then locked out, what it cannot use: damaged frames in each state, every opcode
and number, and anticollision stopped at every bit. It has 194 sessions and 52,927
frames.

[Batch 20261229-02](hardware/20261229-02/README.md) adds 1,949 sessions from 04AAD4F2F02190 with marked page boundaries, staged updates, a public NDEF area and mixed page locks.

[Batch 20261229-03](hardware/20261229-03/README.md) continues on the same specimen through measured idle gaps, full-range reads, counter saturation and permanent signature, key and configuration locks.

[Batch 20261229-04](hardware/20261229-04/README.md) records 1,126 sessions on 0454A3F2F02190, including field resets, all user-page protection boundaries and a data-key-first lock sequence.

[Batch 20261229-05](hardware/20261229-05/README.md) continues the same card for 240 sessions covering writes after configuration lock, UID key rotation, counter exhaustion and signature locking.

[Batch 20261229-06](hardware/20261229-06/README.md) records 1,727 sessions on 04B951F2F02190, including write-only boundaries, a plain configuration lock and a key block lock with both keys writable.

[Batch 20261229-07](hardware/20261229-07/README.md) continues the same card for 789 sessions through counter exhaustion, every OTP bit, page and group locks, and all 12 signature blocks.

[Replay order](replay/sessions.txt) drives the emulated card through these recordings. The [Ultralight README](../ultralight/README.md#replay) explains the entries.

The [capture plan](../../../docs/ultralight-aes-capture-plan.md) tracks client
and tag coverage separately. [Originality fixtures](originality.json) combine
an operator report, a recorded card and an NXP example with distinct provenance.
Run `python3 -B tests/check_ultralight_aes_originality.py` with OpenSSL to
check both public keys offline. These checks do not exercise a DFC client.
