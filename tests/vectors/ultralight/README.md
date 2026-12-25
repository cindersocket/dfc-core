# Original MIFARE Ultralight captures

[Batch 20261225-01](hardware/20261225-01/README.md) records a genuine NXP MF0ICU1 with a complete 16-page readout, READ rollover, boundary and unsupported-command responses, malformed CRC, and an accepted extra-byte READ. The card was preserved. Run `python3 -B tests/check_ultralight_captures.py` from the repository root to check its raw traces, TSV exports, and checksums.

Write, OTP, and static-lock transitions remain a separate physical capture gate. Short-frame bit lengths need independent RF measurement.
