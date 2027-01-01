#!/usr/bin/env python3
"""Turn recorded reader frames into starting inputs for fuzz_dfc_mifare."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

VECTORS = Path(__file__).resolve().parent / "vectors"
# Where the recordings are, and the card and seed octets that start such a card.
FAMILIES = (
    ("ultralight", 3, 0),
    ("ultralight-c", 4, 0),
    ("ultralight-ev1", 5, 0),
    ("ultralight-aes", 6, 0),
    ("classic", 1, 0),
    # With its second copy of the memory, as a Classic and as an Ultralight
    ("gen4", 10, 2),
    ("gen4", 10, 6),
)
PER_FAMILY = 24
SELECT = 0xFE
LONGEST = 0x3F


def encode(session: Path, card: int, seed: int) -> bytes:
    """The fuzz target selects its own card, so only what follows is kept."""
    out = bytearray((card, seed))
    with session.open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            if row["source"] != "Rdr":
                continue
            frame = bytes.fromhex(row["data_hex"].replace("!", ""))
            if len(frame) == 1:
                out.append(SELECT)
            elif frame[0] not in (0x93, 0x95) and len(frame) <= LONGEST:
                out.append(len(frame))
                out += frame
    return bytes(out)


def main() -> int:
    target = Path(sys.argv[1])
    target.mkdir(parents=True, exist_ok=True)
    for family, card, seed in FAMILIES:
        sessions = sorted((VECTORS / family / "hardware").glob("*/*.tsv"))
        if not sessions:
            raise SystemExit(f"no recordings for {family}")
        for session in sessions[:: max(1, len(sessions) // PER_FAMILY)]:
            data = encode(session, card, seed)
            (target / f"{family}-{seed}-{session.parent.name}-{session.stem}").write_bytes(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
