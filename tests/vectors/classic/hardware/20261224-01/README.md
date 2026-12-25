# Classic specimen 01

    origin: physical-card
    capture-batch: 20261224-01
    capture-status: provisional

Captured 2026-12-24 with a Proxmark3 RDV4 over USB. Client and OS reported Iceman fix-desfire-sim-rf-activation 9ce8a4b6c, marked suspect by the build. The Proxmark acted as reader and recorder. These are device traces, not an independent RF recording.

The user supplied a Classic card. Selection showed UID 2A87010F, ATQA 0400 in wire order and SAK 08. Treat the 1K layout as provisional. Manufacturer and generation remain unconfirmed.

Each .trace is an original device recording. Its TSV lists frame start and end in 13.56 MHz carrier periods, direction, bit count and hex bytes including any transmitted CRC. Short lengths follow the client trace annotations. Preserve the binary for parity metadata. These observations precede the Type A replay format.

* select records WUPA, anticollision and selection.
* read04 and repeat are separate selections followed by READ block 4 without authentication. Both returned four bits with value 4. The stored byte 04 is a container for that nibble.
* halt records selection and HLTA with a configured 20 ms timeout. No card frame followed HLTA in the trace. The capture ends at the request, so it cannot independently measure the quiet interval.

Run shasum -a 256 -c SHA256SUMS here to check the recorded files.

### Continuous field follow-up

The wake trace holds the field on after HLTA and then sends REQA and WUPA. No response was recorded to REQA. WUPA elicited 04 00. Both short requests are seven bits. The next reader frames provide timing boundaries for the two quiet intervals.
