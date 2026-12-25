# Ultralight C provenance review list

These are physical Ultralight C captures selected for provenance review because their OTP is not ASCII `SLTO` (`53 4C 54 4F`). A READ returns a four-page window, and the authenticated NXP specimens check the start address against AUTH0. The visible-page count includes bytes exposed by overlapping windows; the first rejected READ start must not be inferred from the last byte visible. The NXP default 3DES key failed on every card listed here. Supplied-key authentication currently confirms five Saflok UIDs under the user’s classification rule. Two UIDs are excluded after their supplied keys failed in both PM3 byte orders; four await hardware testing. The companion CSV records each status.

| UID | Batch | OTP | Pages visible without auth | First rejected READ start |
| --- | --- | --- | --- | --- |
| `04C414DA287A80` | [20261225-26](20261225-26/README.md) | `04C4145C` | `00`–`05` (6) | `03` |
| `04FA90CA287A80` | [20261225-25](20261225-25/README.md) | `04FA90E6` | `00`–`05` (6) | `03` |
| `048F4382217A80` | [20261225-27](20261225-27/README.md) | `00000000` | `00`–`0C` (13) | `0A` |
| `044C648A487880` | [20261224-17](20261224-17/README.md) | `00000000` | `00`–`0C` (13) | `0A` |
| `040EB26ACF7C80` | [20261225-18](20261225-18/README.md) | `00000000` | `00`–`0C` (13) | `0A` |
| `044590FACE7C80` | [20261225-19](20261225-19/README.md) | `00000000` | `00`–`0C` (13) | `0A` |
| `04AB39C2737A80` | [20261225-20](20261225-20/README.md) | `00000000` | `00`–`0C` (13) | `0A` |
| `0468C9A2AC7B80` | [20261225-21](20261225-21/README.md) | `00000000` | `00`–`0C` (13) | `0A` |
| `0487D2CA737A80` | [20261225-22](20261225-22/README.md) | `00000000` | `00`–`0C` (13) | `0A` |
| `04601132F47B80` | [20261225-23](20261225-23/README.md) | `00000000` | `00`–`0C` (13) | `0A` |
| `04E086729F7880` | [20261225-24](20261225-24/README.md) | `00000000` | `00`–`0C` (13) | `0A` |

The two UID-mirror specimens expose six pages; the other nine expose thirteen. Earlier `SLTO` specimens with a READ from page `03` succeeding and page `04` failing expose pages `00`–`06` (seven), with `04` the first rejected READ start. AUTH0 is confirmed as `0A` only for the authenticated UID `048F4382217A80`; the corresponding values for other cards remain unverified. A separately captured non-`SLTO` specimen `044A4662291589` has a successful page `04` READ but lacks adjacent READ probes to locate its boundary, so it is not listed above.
