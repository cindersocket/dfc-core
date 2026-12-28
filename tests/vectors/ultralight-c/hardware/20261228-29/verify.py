"""Check the byte-exact ULC capture batch and RF short-frame durations."""

import csv
import hashlib
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def frames(raw):
    offset = 0
    while offset < len(raw):
        start, duration, flags = struct.unpack_from("<IHH", raw, offset)
        size = flags & 0x7FFF
        end = offset + 8 + size + (size + 7) // 8
        assert end <= len(raw)
        payload = raw[offset + 8 : offset + 8 + size]
        yield start, start + duration, "Tag" if flags & 0x8000 else "Rdr", payload
        offset = end
    assert offset == len(raw)


def crc_a(data):
    value = 0x6363
    for octet in data:
        value ^= octet
        for _ in range(8):
            value = (value >> 1) ^ (0x8408 if value & 1 else 0)
    return value


def main():
    inventory = list(csv.DictReader((ROOT / "inventory.csv").open()))
    assert len(inventory) == 853
    names = {row["session"] for row in inventory}
    assert len(names) == 853
    assert {p.stem for p in ROOT.glob("*.trace")} == names
    assert {p.stem for p in ROOT.glob("*.tsv") if p.name != "short-replies.tsv"} == names

    manifest = [line.split() for line in (ROOT / "SHA256SUMS").read_text().splitlines()]
    assert len(manifest) == len(set(name for _, name in manifest)) == 2 * len(names)
    assert {name for _, name in manifest} == {
        name + extension for name in names for extension in (".trace", ".tsv")
    }
    for digest, name in manifest:
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, name

    short = []
    full_crc = 0
    count = 0
    for item in inventory:
        name = item["session"]
        raw = list(frames((ROOT / (name + ".trace")).read_bytes()))
        assert raw[0][2:] == ("Rdr", b"\x52") or raw[0][2:] == ("Rdr", b"\x26")
        assert next(data for _, _, side, data in raw if side == "Tag") == b"\x44\x00"
        assert any(side == "Tag" and data == bytes.fromhex("88044567AE")
                   for _, _, side, data in raw), name
        with (ROOT / (name + ".tsv")).open(newline="") as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
        assert len(raw) == len(rows) == int(item["frames"]), name
        count += len(raw)
        for index, ((start, end, side, data), row) in enumerate(zip(raw, rows)):
            assert (start, end, side, data.hex().upper()) == (
                int(row["start_ticks"]), int(row["end_ticks"]),
                row["source"], row["data_hex"]), (name, index)
            if side != "Tag":
                continue
            if len(data) == 1:
                # PM3 ManchesterDecodingEx timestamps the final data bit.
                # A 4-bit frame takes 640 carrier ticks when that bit is 0,
                # or 576 when that bit is 1. A full byte takes at least 1088.
                expected = 576 if data[0] & 0x08 else 640
                assert end - start == expected, (name, index, data.hex(), end - start)
                short.append((name, index, data.hex().upper(), start, end, end - start, 4))
            elif len(data) >= 3 and len(data) not in (4, 5):
                assert crc_a(data) == 0, (name, index)
                full_crc += 1

    with (ROOT / "analysis/short-replies.tsv").open(newline="") as stream:
        reader = csv.reader(stream, delimiter="\t")
        assert next(reader) == ["session", "frame", "data_hex", "start_ticks", "end_ticks", "duration_ticks", "rf_bits"]
        assert [tuple(row) for row in reader] == [tuple(map(str, row)) for row in short]
    assert count == 12583
    assert len(short) == 645
    print(f"{len(names)} sessions, {count} frames, {len(short)} four-bit replies, {full_crc} CRC-A tag frames")


if __name__ == "__main__":
    main()
