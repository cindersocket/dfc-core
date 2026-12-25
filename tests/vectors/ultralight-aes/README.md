# MIFARE Ultralight AES vectors

[NXP AN13452 worked examples](official/README.md) provide published authentication, secure-messaging, and signature data with page-level provenance. They are official examples, not physical wire captures. [Physical batch 20261224-01](hardware/20261224-01/README.md) records an NXP specimen with verified originality signature, protected reads, and a failed all-zero DataProtKey authentication attempt.

Run `python3 -B tests/check_ultralight_aes_captures.py` from the repository root to check the physical traces. A known-key physical authentication session is still needed for positive hardware vectors.
