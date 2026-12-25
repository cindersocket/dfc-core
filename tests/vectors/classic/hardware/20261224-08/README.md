# Cross-sector value transfers at the 1K boundary

    origin: physical-card
    capture-batch: 20261224-08
    capture-status: provisional

Same specimen, recorder and [session format](../20261224-04/README.md). All addresses below are decimal. Initial authentication targets block 58 in sector 14 or trailer 63 in sector 15. The 3A and 3F filename prefixes identify those starting blocks in hex. The two names ending in -recovery repeat the denied foreign read after selection. The successful controls are recovered and denial-readback.

The last ordinary data block 62 started blank. Aborting after the first WRITE acknowledgment left it blank. Seed it with a value of 37 carrying address 62. A local copy to 61 preserves address 62. A new field between RESTORE and TRANSFER loses the staged value.

A direct transfer to 58 returned 00. Readback showed zero bytes. With successful destination authentication between RESTORE and TRANSFER the copy persisted at 58. In reverse, incrementing 37 by 5 and transferring to 62 required authentication to sector 15. Source 58 stayed at 37 and destination 62 read 42. Each nested authentication recorded two reader frames for one client operation.

The final checks read zeros from 58, 60, 61 and 62 and the unchanged visible transport trailer at 63. No requests in this batch address sectors 16 or 17.
