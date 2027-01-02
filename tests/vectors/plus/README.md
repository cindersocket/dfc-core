# MIFARE Plus vectors

No MIFARE Plus card has been captured yet. The [capture checklist](../../../docs/mifare-capture-checklist.md) lists what each card should show.

`official/an12706.json` holds examples that NXP published in [AN12706](https://www.nxp.com/docs/en/application-note/AN12706.pdf). They are **published examples, not captures**. `tests/test_dfc_mfp.c` runs them against the emulated card. Logins, both MACs, and the encrypted data were also recomputed separately from the printed bytes.

AN12706 also prints a login that selects the Plus EV1 secure messaging, a virtual card selection, and a key diversification for personalization. The first two belong to Plus EV1 and EV2, which are not emulated. The diversified key could not be reproduced from the inputs printed beside it, so only the frame layout is used.
