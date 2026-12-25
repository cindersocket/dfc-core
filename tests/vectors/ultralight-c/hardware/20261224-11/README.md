# Genuine NXP MF0ICU2, default-key authentication and destructive transitions

    origin: physical-card
    capture-batch: 20261224-11
    capture-status: verified

Proxmark3 RDV4, UID `04BF6CDABF7B80`, ATQA `44 00`, SAK `00`. Initial static locks and OTP were zero. Initial configuration was high locks `00 00`, counter `0000`, AUTH0 `30` (unlocked), AUTH1 `00` (read/write protection when AUTH0 is active), and the NXP default 3DES key. The readable page-04 value was `02 00 00 10`; page 20 and page 32 were zero. The card was re-identified before each destructive sequence.

The key bytes stored at pages `2C`–`2F` are `425245414B4D454946594F5543414E21`. PM3's authentication key argument reverses each 8-byte DES component: `49454D4B41455242214E4143554F5946`. That argument authenticated; page-order bytes and a zero key failed. In `default-key-auth.trace`, OpenSSL `des-ede-cbc` decryption with the PM3 key and a zero IV gives RndB `15DE7E5F80E8143D` from the card's `1436AEA9CEA87D46`. Decrypting the reader's 16 encrypted bytes with that card ciphertext as IV gives `0101010101010102DE7E5F80E8143D15`: RndA followed by rotated RndB. Decrypting the final card response with the last reader ciphertext block as IV gives `0101010101010201`, rotated RndA. These independent calculations verify the successful transcript, including CBC chaining and nonce rotation.

AUTH0 was changed to `04`. Unauthenticated READ and WRITE at page 04 returned short `00`, while READ at page 03 worked. After successful authentication, READ and WRITE at page 04 worked; its test value `11 22 33 44` was read back and restored to `02 00 00 10`. AUTH1 was then changed to `01`, leaving unauthenticated READ working but rejecting unauthenticated WRITE. An authenticated WRITE of `55 66 77 88` worked and was restored. PM3 stopped responding on the immediate configuration READ after the AUTH1 write. After USB power cycling, the same UID and AUTH0=`04`, AUTH1=`01` were independently verified. Both configuration bytes were then restored to `30` and `00`, with readback.

A write of stored key byte `42` to `43` left both authentication arguments valid: the changed bit is a DES parity bit. Changing it to `40` made the original key fail and the changed key succeed. The original byte `42` was restored; the original key succeeded and the changed key failed. Key pages remained unreadable throughout.

The one-way counter was initialized from `0000` to `FFFE`, incremented to `FFFF`, and rejected a further increment with short `00`, retaining `FFFF`. A zero-increment WRITE at `FFFF` also returned `00` on this card, despite the general statement in MF0ICU2 rev. 3.5 section 7.5.11 that zero increments are always possible. This observation is recorded without generalizing it to all counter states.

High lock bit 1 locked pages 16–19; a page-16 WRITE returned `00`, while page 20 remained writable and was restored to zero after a test. High lock bit 6 locked pages 32–35; a page-32 WRITE returned `00`. The counter, AUTH0, AUTH1, and key locks were set in turn. Attempts to change AUTH0, AUTH1, or the key returned `00`, and the original values remained. The high block-lock bits were then set; subsequent writes attempting to add page-20 and page-28 lock bits, or to clear all high lock bits, were ACKed but did not change the readback.

Final irreversible state: high lock bytes `53 FF`, counter `FFFF`, AUTH0 `30`, AUTH1 `00`, default key still authenticating, page 04 restored, and page 20 restored. Static locks and OTP remained zero. The card's authenticity data was not changed.

Final READ boundary captures show page `27` crossing into high locks, counter, and AUTH0; page `29` crossing into AUTH0/AUTH1 and rolling over to page `00`; and page `2B` rolling over through pages `00`–`02`. READ at key pages `2C` and `2F`, and out-of-range page `30`, returned short `00`.

The 94 sessions contain 1,255 frames. Raw `.trace` files, byte-export `.tsv` files, and SHA-256 checksums are retained. Exact short-frame bit lengths require independent RF measurement; the TSV exporter uses a byte-width convention for those frames.
