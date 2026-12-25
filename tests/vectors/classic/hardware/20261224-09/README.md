# Load modulation configuration transitions

    origin: physical-card
    capture-batch: 20261224-09
    capture-status: provisional

Same specimen and RDV4 as batch 07. Use the [session log format](../20261224-04/README.md). Each session begins with fresh selection. All operations use the assigned factory Key A. Authentication targets block 0 except for other-sector, which targets block 4.

The normal and restore-strong commands were acknowledged. After each field cycle the status at byte 11 of block 0 changed from 20 to 00 and then back to 20. Every other byte matched throughout. Repeating the request for normal modulation after authenticating to sector 1 returned 04. The next sector 0 read matched the initial block exactly. The device recorded the configuration indicator, without an independent measurement of RF amplitude.
