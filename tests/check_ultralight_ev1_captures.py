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


# Batches whose readers sent partial octets or wrong parity. Their `bits` column
# is exact, where the others give a short reply the eight bits it is stored in.
EXACT_BITS = set()
# Their sessions that stop on purpose before the card has sent its whole UID
PARTIAL_UID = (
    "anticollision-",
    "select-",
    "ready1-",
    "ready2-",
    "selection-",
    "wake-idle",
)


def shows_uid(batch, path):
    return batch not in EXACT_BITS or not path.name.startswith(PARTIAL_UID)


def odd_parity(value):
    return (value.bit_count() + 1) & 1


def bits_on_air(duration, size):
    """Bits sent in a frame stored as `size` octets, parity included.

    A bit lasts 128 ticks and one more opens the frame. The tag's clock stops 64
    ticks early after a one, the reader's runs 32 long or short. It stops
    for good at 65,535, which only whole octets have reached.
    """
    return 9 * size if duration == 0xFFFF else (duration + 64) // 128 - 1


def trace_frames(raw):
    """Start, duration, source, stored octets, stored parity and data bits on air."""
    offset, split = 0, False
    while offset < len(raw):
        start, duration, flags = struct.unpack_from("<IHH", raw, offset)
        size = flags & 0x7FFF
        end = offset + 8 + size + (size + 7) // 8
        data, parity = raw[offset + 8 : offset + 8 + size], raw[offset + 8 + size : end]
        tag = bool(flags & 0x8000)
        air = bits_on_air(duration, size)
        if not tag:
            # A frame with wrong parity was sent, and is stored, as a run of
            # nine-bit groups. All its bits count.
            packed = air % 9 == 0 and air != 9 * size
            bits = air if packed else air - air // 9
            # Anticollision that stops inside an octet
            split = data[:1] in (b"\x93", b"\x95", b"\x97") and not packed and bits % 8 != 0
        elif split:
            bits = air - (air + 8) // 9  # The first octet is short, and has parity
        else:
            bits = 4 if air == 4 else air - air // 9
        yield start, duration, "Tag" if tag else "Rdr", data, parity, bits
        offset = end
    assert offset == len(raw)


def unpack_damaged(frame):
    """The octets of a packed frame and which of them had wrong parity, or None."""
    _, duration, source, data, _, bits = frame
    if (
        source == "Tag"
        or bits % 9
        or bits != bits_on_air(duration, len(data))
        or bits == 9 * len(data)
    ):
        return None
    stream = [data[i // 8] >> (i % 8) & 1 for i in range(bits)]
    octets = bytes(sum(stream[i + j] << j for j in range(8)) for i in range(0, bits, 9))
    wrong = [i for i, value in enumerate(octets) if stream[9 * i + 8] != odd_parity(value)]
    return (octets, wrong) if wrong else None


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
            assert rows[0] == [
                "start_ticks",
                "end_ticks",
                "source",
                "bits",
                "data_hex",
            ], path
            raw = path.read_bytes()
            offset = 0
            if batch in EXACT_BITS:
                exact = [str(frame[-1]) for frame in trace_frames(raw)]
                assert [row[3] for row in rows[1:]] == exact, path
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
                assert batch in EXACT_BITS or int(bits) in (7, 8 * size), path
                offset += 8 + size + (size + 7) // 8
            assert offset == len(raw), path
            if uid and shows_uid(batch, path):
                assert uid[:6] in "".join(row[4] for row in rows[1:]), path
            subtotal += len(rows) - 1
        assert subtotal == frames, (batch, subtotal)
        total += subtotal
    return total


def verify_damaged_frames(batch, count):
    """The batch's list of requests with wrong parity must match its recordings."""
    with (ROOT / batch / "analysis" / "parity-errors.tsv").open(newline="") as stream:
        listed = [tuple(row.values()) for row in csv.DictReader(stream, delimiter="\t")]
    found = []
    for name in dict.fromkeys(row[0] for row in listed):
        raw = (ROOT / batch / f"{name}.trace").read_bytes()
        for index, frame in enumerate(trace_frames(raw)):
            damaged = unpack_damaged(frame)
            if damaged:
                octets, wrong = damaged
                found.append((name, str(index), octets.hex().upper(), " ".join(map(str, wrong))))
    assert found == listed and len(listed) == count, batch


def verify_order(batch):
    """A batch that changes its card as it goes must replay in recorded order."""
    with (ROOT / batch / "inventory.csv").open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert [int(row["order"]) for row in rows] == list(range(1, len(rows) + 1))
    assert sum(int(row["frames"]) for row in rows) == EXPECTED[batch][1]
    listed = (ROOT.parent / "replay" / "sessions.txt").read_text().splitlines()
    entries = [line.split() for line in listed if line.startswith(("run ", "except "))]
    paths = [path.split("/") for _, path, *_ in entries]
    replayed = [path[1] for path in paths if path[0] == batch and len(path) == 2]
    assert replayed == [row["session"] for row in rows]


if __name__ == "__main__":
    print(f"{sum(n for n, _, _ in EXPECTED.values())} sessions, {verify()} frames")
