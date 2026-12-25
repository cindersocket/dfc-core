# NXP published Ultralight AES examples

`an13452-rev1.1.json` transcribes numeric examples from NXP AN13452, *MIFARE Ultralight AES features and hints*, rev. 1.1, 22 February 2022. The JSON records printed page, section, table or step for each vector, plus the source PDF URL and SHA-256. The local source is `~/Documents/Reference Library/06_Technical_Documentation/MIFARE/Ultralight/AN13452.pdf`.

These are **official published examples**, not physical-card captures. Table 4 explicitly omits CRC bytes, and the section 4.1 frames likewise show command and CMAC bytes without CRC. Retain that distinction when making wire replay vectors. The live card under `../hardware/20261224-01/` has a different, unknown DataProtKey and failed the default-key authentication check.

Extraction covers Table 4 authentication, section 4.1 authenticated GetVersion/READ/WRITE, and the page 19–20 originality signature example. Independently checking the all-zero AES key against the printed authentication ciphertext recovered NXP's RndB. AES-CMAC of the printed session vector yielded the printed session key. All six printed command and response CMAC truncations in section 4.1 matched independent AES-CMAC calculation. The signature value is transcribed but not yet cryptographically replayed against tiny-crypto-c.
