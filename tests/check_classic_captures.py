"""Verify provisional Classic batches for Classic specimens."""

import csv
import hashlib
import struct
from pathlib import Path


ROOT = Path(__file__).parent / "vectors" / "classic" / "hardware"


def expected_sessions():
    select = ">93702A87010FA36FC1 <08B6DD"
    anticoll = ">9320 <2A87010FA3"
    wake = f">52 <0400 {anticoll} {select}"
    request = f">26 <0400 {anticoll} {select}"
    read = f"{wake} >300426EE <04"
    first = {
        "select": wake,
        "read04": read,
        "repeat": read,
        "halt": f"{wake} >500057CD",
        "wake": f"{wake} >500057CD >26 >52 <0400",
    }
    second = {
        "reqa-select": request,
        "active-reqa": f"{wake} >26 {wake}",
        "active-wupa": f"{wake} >52 {wake}",
        "halt-wakeup": f"{wake} >500057CD {wake}",
        "read-data": f"{read} >26 <0400 >52",
        "ready-cl2": f">26 <0400 >9520 {wake}",
        "ready-other-uid": f">26 <0400 {anticoll} >93702A87010EA23EC9 {wake}",
        "prefix-other": f">26 <0400 >93302B {wake}",
        "prefix-match": ">26 <0400 >93302A <87010FA3 >52 >9320 >93702A87010FA36FC1",
    }
    for size in range(1, 5):
        uid = "2A87010FA3"
        prefix, suffix = uid[: 2 * size], uid[2 * size :]
        second[f"prefix-select-{size}"] = (
            f">26 <0400 >93{size + 2}0{prefix} <{suffix} {select}"
        )
    for name, command in {
        "read-reselect": "300426EE",
        "write-reselect": "A0047BF7",
        "decrement-reselect": "C0042E92",
        "increment-reselect": "C104F68B",
        "restore-reselect": "C2049EA1",
        "transfer-reselect": "B004EA62",
        "read-manufacturer": "300002A8",
        "read-trailer": "3007BDDC",
        "read-last1k": "303F7661",
        "read-past1k": "304006EA",
        "read-last4k": "30FF7AA7",
    }.items():
        second[name] = f"{wake} >{command} <04 {request}"
    selection = "<0400 >9320 <C196C6B425 >9370C196C6B42518CB <08B6DD"
    fudan = {
        name: f">52 {selection} >{cmd} <04 >26 {selection}"
        for name, cmd in (
            ("read", "300426EE"),
            ("write", "A0047BF7"),
            ("transfer", "B004EA62"),
        )
    }
    third = "<0400 >9320 <4AF3626BB0 >93704AF3626BB07382 <08B6DD"
    return {
        "20261224-01": first,
        "20261224-02": second,
        "20261224-10": fudan,
        "20261224-12": {
            "read-reselect": f">52 {third} >300426EE <04 >26 {third}",
            "halt-wake": f">52 {third} >500057CD >26 >52 <0400",
        },
    }


def check_frames(raw, rows, expected=None, allow_full_byte_short=False):
    offset = 0
    previous = 0
    tokens = iter(expected.split()) if expected else None
    count = 0
    for index, row in enumerate(rows, 1):
        count = index
        start, duration, flags = struct.unpack_from("<IHH", raw, offset)
        size = flags & 0x7FFF
        source = "Tag" if flags & 0x8000 else "Rdr"
        offset += 8
        data = raw[offset : offset + size].hex().upper()
        offset += size + (size + 7) // 8
        direction = "<" if source == "Tag" else ">"
        # These device records store byte counts. Check short frames separately.
        token = next(tokens, None) if tokens else direction + data
        bits = {">26": 7, ">52": 7, "<04": 4}.get(token, 8 * size)
        if not tokens and index > 7 and size == 1 and source == "Tag":
            # Encrypted short frames retain the device annotation.
            allowed = ("3", "4", "8") if allow_full_byte_short else ("3", "4")
            if row[3] not in allowed:
                raise ValueError("unexpected short frame")
            bits = int(row[3])
        if token != direction + data or row != [
            str(start),
            str(start + duration),
            source,
            str(bits),
            data,
        ]:
            raise ValueError(
                f"frame {index} differs from recording or expected session"
            )
        if start < previous or duration == 0:
            raise ValueError(f"invalid timing at frame {index}")
        previous = start + duration
    if offset != len(raw):
        raise ValueError("incomplete or extra binary data")
    if not count or (tokens and next(tokens, None)):
        raise ValueError("missing frames")
    return count


def verify(root=ROOT):
    count = total = 0
    batches = expected_sessions()
    auth = "20261224-03"
    host = {}
    with (root / auth / "client.tsv").open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            steps = host.setdefault(row["session"], [])
            if int(row["step"]) != len(steps) + 1:
                raise ValueError("client step out of order")
            steps.append((row["client_input"], row["client_output"].strip()))
    if len(host) != 51:
        raise ValueError("incomplete factory batch")
    for name in ("write-zero-a", "write-zero-b", "repeat-zero-0", "repeat-zero-1"):
        steps = host[name]
        key = "60" if name.endswith(("a", "0")) else "61"
        if (
            len(steps) != 2
            or not steps[0][0].endswith(key + "00FFFFFFFFFFFF")
            or steps[0][1] != "[+] 0A"
            or not steps[1][0].endswith(" A000")
            or steps[1][1] != "[+] 04"
        ):
            raise ValueError(f"{name}: missing block zero rejection")
    for name in ("after-a", "after-b", "final-zero"):
        if host[name] != host["before-a"] or "2A 87 01 0F" not in host[name][0][1]:
            raise ValueError(f"{name}: manufacturer readback mismatch")
    for block in range(4, 8):
        original = host[f"initial-{block}"][0][1].split("|")[-2].strip()
        if host[f"final-{block}"][-1][1].split(" [ ")[0] != "[+] " + original:
            raise ValueError(f"block {block}: restoration mismatch")
    batches[auth] = dict.fromkeys(host)
    for batch, sessions in batches.items():
        folder = root / batch
        names = {name + ext for name in sessions for ext in (".trace", ".tsv")}
        if batch == auth:
            names.add("client.tsv")
        actual = {p.name for p in folder.iterdir() if p.suffix in (".trace", ".tsv")}
        manifest = (folder / "SHA256SUMS").read_text().splitlines()
        hashes = {
            hashlib.sha256((folder / n).read_bytes()).hexdigest() + "  " + n
            for n in names
        }
        if names != actual or set(manifest) != hashes or len(manifest) != len(names):
            raise ValueError(f"{batch}: file inventory or checksum mismatch")
        for name, expected in sessions.items():
            raw = (folder / (name + ".trace")).read_bytes()
            with (folder / (name + ".tsv")).open(newline="") as stream:
                rows = csv.reader(stream, delimiter="\t")
                if (
                    next(rows, None)
                    != "start_ticks end_ticks source bits data_hex".split()
                ):
                    raise ValueError(f"{name}: bad header")
                try:
                    total += check_frames(raw, rows, expected)
                except (ValueError, struct.error) as error:
                    raise ValueError(f"{name}: {error}") from error
            count += 1
    return count, total


if __name__ == "__main__":
    print("%d sessions, %d verified frames" % verify())
