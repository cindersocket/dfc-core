"""Verify Ultralight EV1 physical capture inventories and binary exports."""

import csv
import hashlib
import struct
from pathlib import Path

ROOT = Path(__file__).parent / "vectors" / "ultralight-ev1" / "hardware"
EXPECTED = {
    "20261224-01": (14, 167, "044F092A911E94"),
    "20261224-02": (16, 191, "04432C222F1C91"),
    "20261224-03": (8, 96, "0467111A2F1C94"),
    "20261224-04": (8, 96, "04FA3EBA7E1190"),
    "20261224-05": (8, 95, "048AB7BA7E1191"),
    "20261224-06": (9, 107, "04B24B1A7F1D90"),
    "20261224-07": (22, 264, "048EEE5BBC2A81"),
    "20261224-08": (10, 120, "04F74351BD2A81"),
}


def verify():
    total = 0
    for batch, (count, frames, uid) in EXPECTED.items():
        folder = ROOT / batch
        traces = sorted(folder.glob("*.trace"))
        assert len(traces) == count, batch
        expected_files = {p.name for p in traces} | {p.with_suffix(".tsv").name for p in traces}
        actual_files = {p.name for p in folder.iterdir() if p.suffix in (".trace", ".tsv")}
        assert expected_files == actual_files, batch
        manifest = (folder / "SHA256SUMS").read_text().splitlines()
        hashes = {
            hashlib.sha256((folder / name).read_bytes()).hexdigest() + "  " + name
            for name in expected_files
        }
        assert set(manifest) == hashes and len(manifest) == len(hashes), batch
        subtotal = 0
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
            assert uid is None or uid[:6] in "".join(row[4] for row in rows[1:]), path
            subtotal += len(rows) - 1
        assert subtotal == frames, (batch, subtotal)
        total += subtotal
    return total


def verify_order(batch):
    """A batch that changes its card as it goes must replay in recorded order."""
    with (ROOT / batch / "inventory.csv").open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert [int(row["order"]) for row in rows] == list(range(1, len(rows) + 1))
    assert sum(int(row["frames"]) for row in rows) == EXPECTED[batch][1]
    listed = (ROOT.parent / "replay" / "sessions.txt").read_text().splitlines()
    prefix = f"run {batch}/"
    replayed = [line[len(prefix) :] for line in listed if line.startswith(prefix)]
    assert replayed == [row["session"] for row in rows]


if __name__ == "__main__":
    print(f"{sum(n for n, _, _ in EXPECTED.values())} sessions, {verify()} frames")
