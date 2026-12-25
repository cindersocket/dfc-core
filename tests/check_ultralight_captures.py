"""Verify physical MF0ICU1 traces against the complete memory dump."""

import csv
import hashlib
import struct
from pathlib import Path

ROOT = Path(__file__).parent / "vectors" / "ultralight" / "hardware" / "20261225-01"
UID = "04D6D62A413680"


def last_frame(name):
    with (ROOT / f"{name}.tsv").open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    return rows[-1]["source"], rows[-1]["data_hex"]


def verify():
    traces = sorted(ROOT.glob("*.trace"))
    assert len(traces) == 19
    files = [p for p in ROOT.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    hashes = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    manifest = (ROOT / "SHA256SUMS").read_text().splitlines()
    assert set(manifest) == hashes and len(manifest) == len(hashes)
    assert {p.with_suffix(".tsv") for p in traces} <= set(files)

    total = 0
    for path in traces:
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        assert rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path
        raw = path.read_bytes()
        offset = 0
        for start, end, source, bits, data in rows[1:]:
            tick, duration, flags = struct.unpack_from("<IHH", raw, offset)
            size = flags & 0x7FFF
            actual = raw[offset + 8 : offset + 8 + size].hex().upper()
            assert (int(start), int(end), source, data) == (
                tick,
                tick + duration,
                "Tag" if flags & 0x8000 else "Rdr",
                actual,
            ), path
            assert int(bits) in (7, 8 * size), path
            offset += 8 + size + (size + 7) // 8
        assert offset == len(raw), path
        tag_frames = [row[4] for row in rows[1:] if row[2] == "Tag"]
        assert any(frame.startswith("88" + UID[:6]) for frame in tag_frames), path
        assert any(frame.startswith(UID[6:]) for frame in tag_frames), path
        total += len(rows) - 1
    assert total == 222

    dump = (ROOT / "full-dump.bin").read_bytes()
    assert len(dump) == 56 + 16 * 4
    memory = [dump[56 + 4 * page : 60 + 4 * page] for page in range(16)]
    assert memory[0] == bytes.fromhex("04D6D68C")
    assert memory[3] == bytes.fromhex("B603761D")
    assert memory[15] == bytes.fromhex("8D63ED78")
    for page in (0, 4, 8, 12, 13, 14, 15):
        expected = b"".join(memory[(page + offset) % 16] for offset in range(4))
        source, response = last_frame(f"read-page{page:02x}")
        assert source == "Tag" and response[:32] == expected.hex().upper()
    assert last_frame("read-page10") == ("Tag", "00")
    assert last_frame("read-pageff") == ("Tag", "00")
    assert last_frame("read-wrong-crc") == ("Tag", "01")
    for name in (
        "read-missing-crc",
        "read-missing-address",
        "unsupported-opcode",
        "get-version",
        "fast-read",
        "ulc-auth-unsupported",
    ):
        assert last_frame(name)[0] == "Rdr", name
    for name in ("read-extra-byte", "read-after-errors", "final-read-page04"):
        assert last_frame(name) == last_frame("read-page04"), name
    assert "Max data page... 15" in (ROOT / "dump.log").read_text()
    return total


if __name__ == "__main__":
    print(f"19 sessions, {verify()} frames")
