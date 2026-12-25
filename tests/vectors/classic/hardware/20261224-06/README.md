# Signed value limits and recovery

    origin: physical-card
    capture-batch: 20261224-06
    capture-status: provisional

Same RDV4, lab specimen, sector 1 and [session format](../20261224-04/README.md) as batch 04. Each operation uses a new field and factory Key A. The initial run named min-read, min-dec and wrapped reflects the intended test sequence. The actual first overflow was rejected, so those recordings show the maximum, an ordinary decrement and maximum minus one. Use the explicit positive-limit and negative-limit seed/before/op/after groups for independent limit cases.

At either limit an outward step received 04 at the operand. The subsequent transfer had no client output. The next read matched the seed. The largest positive signed operand reached either endpoint from 0 or -1. Subtraction through zero and addition back to zero succeeded. A zero operand preserved 42 in either direction.

A new field between staging and transfer produced 04 on transfer, leaving 42. A fresh increment and transfer committed 43. Block 4 was cleared and blocks 4–7 verified. Run tests/check_classic_limits.py from the core root with Python 3.
