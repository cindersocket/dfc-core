# MIFARE family evidence

[Implementation plan](../../docs/mifare-family-implementation-plan.md) · [Hardware evidence and limitations](../../docs/mifare-family-hardware-evidence.md)

| Family | Capture index | Verification |
| --- | --- | --- |
| Classic and Mini | [Classic](classic/README.md) | `python3 -B tests/check_classic_vectors.py` and `python3 -B tests/test_classic_vectors.py` |
| Original Ultralight | [Ultralight](ultralight/README.md) | `python3 -B tests/check_ultralight_captures.py` |
| Ultralight C and compatible | [Ultralight C](ultralight-c/README.md) | `python3 -B tests/check_ultralight_c_captures.py` |
| Ultralight EV1 | [Ultralight EV1](ultralight-ev1/README.md) | `python3 -B tests/check_ultralight_ev1_captures.py` |
| Ultralight AES | [Ultralight AES](ultralight-aes/README.md) | `python3 -B tests/check_ultralight_aes_captures.py` |
| Ultimate Magic Card | [Gen 4](gen4/README.md) | `python3 -B tests/check_gen4_captures.py` |

`make -C tests check-mifare-vectors` runs the entire capture gate. Hardware captures retain Proxmark3 binary traces and byte exports. PM3 client log paths use a normalized `cindersocket` account name for publication. Official NXP worked examples are labeled separately. Each batch README identifies the specimen, source, observed state, and capture limits.
