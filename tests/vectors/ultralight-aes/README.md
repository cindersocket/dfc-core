# MIFARE Ultralight AES vectors

[NXP AN13452 worked examples](official/README.md) provide published authentication, secure-messaging, and signature data with page-level provenance. They are official examples, not physical wire captures. [Physical batch 20261224-01](hardware/20261224-01/README.md) records an NXP specimen with verified originality signature, protected reads, and a failed all-zero DataProtKey authentication attempt.

[Physical batch 20261228-01](hardware/20261228-01/README.md) adds 1,090
sessions from 048997F2F02190, including both successful key roles, secure
messaging, random ID, signature personalization and destructive limits.
Its [inventory](hardware/20261228-01/inventory.csv) gives recording order.
`python3 -B tests/check_ultralight_aes_captures.py` checks both batches'
hashes, exports and frame counts, and that this one replays in recorded order.
It does not look for a fixed UID here, because many sessions show a random one.

[Replay order](replay/sessions.txt) drives the emulated card through these recordings. The [Ultralight README](../ultralight/README.md#replay) explains the entries.

The [capture plan](../../../docs/ultralight-aes-capture-plan.md) tracks client
and tag coverage separately. [Originality fixtures](originality.json) combine
an operator report, a recorded card and an NXP example with distinct provenance.
Run `python3 -B tests/check_ultralight_aes_originality.py` with OpenSSL to
check both public keys offline. These checks do not exercise a DFC client.
