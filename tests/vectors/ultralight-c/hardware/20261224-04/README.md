# Protected Ultralight C, destructive transition batch

    origin: physical-card
    capture-batch: 20261224-04
    capture-status: provisional

UID 04DACF58291589, wire ATQA `44 00` and SAK `00`. Proxmark3 RDV4 identified MF0ULC and reported an NXP wafer record. The client showed `GT23SC4489`, an unverified fingerprint. The owner authorized destructive testing. UID/manufacturer bytes and authentication material were left alone.

## Before writes

The initial lock and OTP bytes were zero. Readable pages contained nonzero data: page 04 `02 00 00 10`, page 05 `00 06 01 10`, page 06 `11 FF 00 00`, and pages 0A–0C contained a UID/BCC/internal/lock-byte copy. The initial `READ` sessions capture pages 00–0C, including the last successful four-page window at page 09; a READ starting at page 0A returned short `00`. This indicates the whole requested window must be readable, but does not prove the protected start page without a known key. The NXP key's page-order bytes `425245414B4D454946594F5543414E21` failed at AUTH-2 (`00`) when supplied directly as PM3's argument. PM3 expects `49454D4B41455242214E4143554F5946`; this trace does not establish the card's actual key.

## Write and failure transitions

A normal WRITE changed page 04 to `11 22 33 44` with ACK `0A`; readback matched. Another WRITE restored its initial bytes and readback matched. Unauthenticated WRITE to page 0B and out-of-range WRITE to page 30 returned short `00`. A short WRITE had no client reply; a full-length WRITE with bad CRC returned short `01`. A malformed AUTH-2 after a valid AUTH-1 challenge had no client reply.

A pre-fix PM3 `hf mfu wrbl` call with 16 bytes at page 05 returned success and changed **more than one page**: page 05 became `DE AD BE EF` and page 06 became `00 00 00 00`. Source inspection and a second physical capture showed that this client path sent four ordinary `A2` WRITE commands, not an `A0` COMPATIBILITY_WRITE. The PM3 trace buffer retained only the final `A2` to page 08, so the trace alone is incomplete evidence of the client sequence; immediate readback captured its resulting state. The first restore operation fixed only page 05; a later check exposed page 06 still zero. Page 06 was then restored to `11 FF 00 00`. Final READs of pages 04–0B matched the initial snapshot. Use the corrected client's full `A0` capture in batch 20261224-05 for COMPATIBILITY_WRITE behavior.

OTP writes showed OR behavior with one anomalous first-byte observation. `01 02 03 04` was ACKed but immediate readback was `00 02 03 04`; later `10 10 10 10` produced `10 12 13 14`, and retrying first-byte bit 0 produced `11 12 13 14`. A separate fresh bit 2 write produced `15 12 13 14` on both immediate and repeat reads. The first anomalous read is retained byte-exact and should not become a general behavior rule.

Static lock bit 4 was set in page 02 byte 2, making page 04 read-only. A following WRITE to page 04 returned `00` and readback retained the original bytes. Writing zeroes to lock page 02 was ACKed but did not clear that bit. Setting block-lock bit 1 froze the page 04–09 lock configuration (`12 00`); an attempt to add the page 05 lock bit was ACKed but the lock bytes stayed `12 00`. OTP lock bit 3 was then set, yielding final lock bytes `1A 00`. An OTP WRITE returned `00` and readback remained `15 12 13 14`. Final PM3 info confirmed those lock and OTP bytes.

After block-locking, page 05 still accepted a normal WRITE of `AA BB CC DD`; readback matched. Another WRITE restored its original `00 06 01 10`, confirmed by the final page 04–07 READ. Thus the block-lock bit froze further lock changes without making every page in the group read-only.

## Artifacts

The 61 sessions contain 733 frames. Original PM3 binary traces, TSV byte exports, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement. The irreversible final state is OTP `15 12 13 14`, lock `1A 00`; original user pages were restored and verified.
