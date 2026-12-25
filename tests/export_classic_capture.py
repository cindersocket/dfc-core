"""Export the Proxmark binary trace framing used by the Classic corpus."""

import csv
import struct
import sys
from pathlib import Path


def export(path):
    raw = path.read_bytes()
    offset = 0
    rows = []
    while offset < len(raw):
        if len(raw) - offset < 8:
            raise ValueError(f"{path}: incomplete header")
        start, duration, flags = struct.unpack_from("<IHH", raw, offset)
        size = flags & 0x7FFF
        end = offset + 8 + size + (size + 7) // 8
        if end > len(raw):
            raise ValueError(f"{path}: incomplete frame")
        data = raw[offset + 8 : offset + 8 + size]
        bits = 7 if size == 1 and data in (b"\x26", b"\x52") and not flags & 0x8000 else 8 * size
        rows.append(
            (start, start + duration, "Tag" if flags & 0x8000 else "Rdr", bits, data.hex().upper())
        )
        offset = end
    with path.with_suffix(".tsv").open("w", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(("start_ticks", "end_ticks", "source", "bits", "data_hex"))
        writer.writerows(rows)
    return len(rows)


if __name__ == "__main__":
    for argument in sys.argv[1:]:
        target = Path(argument)
        print(target.name, export(target))
