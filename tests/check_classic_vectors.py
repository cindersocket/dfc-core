"""Run the physical Classic evidence checks and reject unaccounted recordings."""

import csv
import hashlib
import struct

from check_classic_access import load_batch, matrix, permanent, require, reversible
from check_classic_boundary import verify as check_boundary
from check_classic_captures import ROOT, check_frames
from check_classic_captures import verify as check_initial
from check_classic_limits import verify as check_limits
from check_ultralight_ev1_captures import trace_frames


def inventory(root):
    counts = [
        (5, 39),
        (24, 270),
        (51, 648),
        (406, 5327),
        (395, 5142),
        (50, 656),
        (5, 60),
        (36, 464),
        (7, 84),
        (3, 42),
        (55, 704),
        (2, 24),
        (10, 121),
        (9, 121),
        (13, 175),
        (4, 46),
        (6, 83),
        (20, 252),
        (20, 250),
        (14, 175),
        (11, 139),
        (16, 198),
        (3, 35),
        (14, 175),
        (10, 126),
        (14, 172),
        (15, 188),
        (9, 113),
        (10, 123),
        (12, 151),
        (10, 126),
        (10, 124),
        (17, 225),
        (266, 3531),
        (738, 8976),
        (2367, 26539),
        (76, 8117),
        (56, 6444),
        (116, 13210),
        (192, 35176),
        (33, 433),
        (1167, 16437),
        (1579, 19221),
        (1557, 25936),
    ]
    folders = {root / f"20261224-{i:02}" for i in range(1, 19)}
    folders.add(root / "20261225-19")
    folders.add(root / "20261225-20")
    folders.add(root / "20261225-21")
    folders.add(root / "20261225-22")
    folders.add(root / "20261225-23")
    folders.add(root / "20261225-24")
    folders.add(root / "20261225-25")
    folders.add(root / "20261225-26")
    folders.add(root / "20261225-27")
    folders.add(root / "20261225-28")
    folders.add(root / "20261225-29")
    folders.add(root / "20261225-30")
    folders.add(root / "20261225-31")
    folders.add(root / "20261225-32")
    folders.add(root / "20261225-33")
    folders.add(root / "20261228-34")
    folders.add(root / "20261228-35")
    folders.add(root / "20261228-36")
    folders.add(root / "20261228-39")
    folders.add(root / "20261229-41")
    folders.add(root / "20261229-42")
    folders.add(root / "20261229-43")
    folders.add(root / "20261229-44")
    folders.add(root / "20261229-45")
    folders.add(root / "20261231-46")
    folders.add(root / "20261231-47")
    require({d for d in root.iterdir() if d.is_dir()} == folders, "batch inventory")
    for folder, expected in zip(sorted(folders), counts):
        traces = sorted(folder.glob("*.trace"))
        frames = sum(len(p.with_suffix(".tsv").read_text().splitlines()) - 1 for p in traces)
        require((len(traces), frames) == expected, (folder, len(traces), frames))
        notes = (folder / "README.md").read_text()
        # This one states the same in prose.
        if folder.name == "20261228-35":
            require("Physical factory test card" in notes, folder)
            continue
        for header in (
            "origin: physical-card",
            "capture-batch: " + folder.name,
            "capture-status: "
            + ("provisional" if folder.name.startswith("20261224-") else "verified"),
        ):
            require(header in notes, (folder, header))
    return sum(n for n, _ in counts), sum(n for _, n in counts)


def modulation():
    folder = ROOT / "20261224-09"
    actual = load_batch(folder)
    strong = "2A87010FA3880400C823002000000021"
    normal = strong[:22] + "00" + strong[24:]
    expected = [
        ("baseline", "3000", strong),
        ("normal", "4300", "0A"),
        ("read-normal", "3000", normal),
        ("restore-strong", "4301", "0A"),
        ("read-restored", "3000", strong),
        ("other-sector", "4300", "04"),
        ("after-denied", "3000", strong),
    ]
    require(list(actual) == [item[0] for item in expected], "transition order")
    for name, command, result in expected:
        address = "04" if name == "other-sector" else "00"
        auth = (folder / (name + ".tsv")).read_text().splitlines()[7].split()[-1]
        require(auth.startswith("60" + address), name)
        require(actual[name] == ("A", [command], [result]), name)


def saflok_wipe():
    folder = ROOT / "20261224-18"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(set((folder / "SHA256SUMS").read_text().splitlines()) == expected, "Saflok checksums")
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:])
        require(any(row[2] == "Tag" and row[4].startswith("F5C41D4569") for row in rows[1:]), path)

    before = (folder / "prewipe-dump.bin").read_bytes()
    after = (folder / "postwipe-dump.bin").read_bytes()
    require(len(before) == len(after) == 1024, "Saflok dump length")
    require(
        before[:16] == after[:16] == bytes.fromhex("F5C41D45690804006263646566676869"),
        "manufacturer block",
    )
    trailer = bytes.fromhex("FFFFFFFFFFFFFF078069FFFFFFFFFFFF")
    for block in range(1, 64):
        expected_block = trailer if block % 4 == 3 else bytes(16)
        require(after[block * 16 : (block + 1) * 16] == expected_block, ("postwipe", block))
    require(
        sum(before[i * 16 : (i + 1) * 16] != after[i * 16 : (i + 1) * 16] for i in range(64)) == 24,
        "Saflok changed blocks",
    )
    require((folder / "postwipe-keys.bin").read_bytes() == b"\xff" * 192, "postwipe keys")
    keys = (folder / "prewipe-keys.bin").read_bytes()
    require(
        len(keys) == 192 and keys[:12] == bytes.fromhex("216266CDE4DB2A2C13CC242A"), "prewipe keys"
    )


def hotel_snapshot():
    folder = ROOT / "20261225-19"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(set((folder / "SHA256SUMS").read_text().splitlines()) == expected, "hotel checksums")
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:], allow_full_byte_short=True)
        require(any(row[2] == "Tag" and row[4].startswith("10272D0812") for row in rows[1:]), path)

    dump = (folder / "hf-mf-10272D08-dump-capture19.bin").read_bytes()
    keys = (folder / "hf-mf-10272D08-key-capture19.bin").read_bytes()
    require(len(dump) == 72 * 16 and len(keys) == 18 * 12, "hotel full dump")
    require(dump[:16] == bytes.fromhex("10272D0812880400C801002000000024"), "hotel UID block")
    require(dump[16:32] == bytes.fromhex("D5010670057007700770077009700000"), "hotel MAD")
    require(dump[20 * 16 : 21 * 16] == b"1425102423590923", "hotel block 20")
    require(dump[21 * 16 : 22 * 16].startswith(b"037965"), "hotel block 21")
    require(
        dump[24 * 16 : 25 * 16] == bytes.fromhex("A1648BB9F06767D81697623153326E0A"),
        "hotel block 24",
    )
    require(
        dump[67 * 16 : 68 * 16] == bytes.fromhex("5C8FF9990DA270F0F869D01AFEEB890A"),
        "originality sector",
    )
    require(keys[6:12] == bytes.fromhex("3001E7062D0D"), "sector 1 key A")
    require(keys[114:120] == bytes.fromhex("300153103714"), "sector 1 key B")
    require(keys[108 + 6 * 6 : 108 + 7 * 6] == bytes.fromhex("4E492A367A0E"), "sector 6 key B")
    require(
        "Dumped 72 / 72 blocks ( ok )" in (folder / "autopwn.log").read_text(), "complete PM3 dump"
    )


def second_hotel_snapshot():
    folder = ROOT / "20261225-20"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected, "second hotel checksums"
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:], allow_full_byte_short=True)
        require(any(row[2] == "Tag" and row[4].startswith("8BC0763508") for row in rows[1:]), path)

    dump = (folder / "hf-mf-8BC07635-dump-capture20.bin").read_bytes()
    keys = (folder / "hf-mf-8BC07635-key-capture20.bin").read_bytes()
    require(len(dump) == 72 * 16 and len(keys) == 18 * 12, "second hotel full dump")
    require(
        dump[:16] == bytes.fromhex("8BC0763508880400C843002000000024"), "second hotel UID block"
    )
    require(dump[16:32] == bytes.fromhex("D5010670057007700770077009700000"), "second hotel MAD")
    require(dump[20 * 16 : 21 * 16] == b"1426041023590925", "second hotel block 20")
    require(dump[21 * 16 : 22 * 16].startswith(b"031363"), "second hotel block 21")
    require(
        dump[24 * 16 : 25 * 16] == bytes.fromhex("5E36AAFB22459FE45B7327A8A8743BF0"),
        "second hotel block 24",
    )
    require(
        dump[67 * 16 : 68 * 16] == bytes.fromhex("5C8FF9990DA270F0F869D01AFEEB890A"),
        "second originality sector",
    )
    require(keys[6:12] == bytes.fromhex("0B01A01FC60B"), "second sector 1 key A")
    require(keys[114:120] == bytes.fromhex("E30440784067"), "second sector 1 key B")
    require(
        keys[108 + 6 * 6 : 108 + 7 * 6] == bytes.fromhex("53F055312636"), "second sector 6 key B"
    )
    require(
        "Dumped 72 / 72 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "second complete PM3 dump",
    )


def onity_snapshot():
    folder = ROOT / "20261225-21"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(set((folder / "SHA256SUMS").read_text().splitlines()) == expected, "Onity checksums")
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:])
        require(any(row[2] == "Tag" and row[4].startswith("44F967C71D") for row in rows[1:]), path)

    dump = (folder / "hf-mf-44F967C7-dump-capture21.bin").read_bytes()
    keys = (folder / "hf-mf-44F967C7-key-capture21.bin").read_bytes()
    require(len(dump) == 64 * 16 and len(keys) == 16 * 12, "Onity full dump")
    require(dump[:16] == bytes.fromhex("44F967C71D0804006263646566676869"), "Onity UID block")
    require(
        dump[4 * 16 : 5 * 16] == bytes.fromhex("4DB20000000000000000000000000000"), "Onity block 4"
    )
    require(
        dump[5 * 16 : 6 * 16] == bytes.fromhex("002013C182000FF1B82CDCC80DBC1D00"), "Onity block 5"
    )
    require(
        dump[6 * 16 : 7 * 16] == bytes.fromhex("82AA2ADA724AC2000000000000000000"), "Onity block 6"
    )
    require(
        keys[6:12] == keys[96 + 6 : 96 + 12] == bytes.fromhex("8A19D40CF2B5"), "Onity sector 1 keys"
    )
    require(
        "Dumped 64 / 64 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "complete Onity dump",
    )


def nxp_onity_snapshot():
    folder = ROOT / "20261225-22"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected, "NXP Onity checksums"
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:], allow_full_byte_short=True)
        require(any(row[2] == "Tag" and row[4].startswith("00A51ABD02") for row in rows[1:]), path)
        tags = [row[4] for row in rows[1:] if row[2] == "Tag"]
        if path.stem in ("block04-keya", "block04-keya-after-denial", "final-block04-keya"):
            require(any(len(frame) == 36 for frame in tags), path)
        if path.stem in ("block04-keyb", "block04-keyb-repeat"):
            require(len(tags[-1]) == 2, path)

    dump = (folder / "hf-mf-00A51ABD-dump-capture22.bin").read_bytes()
    keys = (folder / "hf-mf-00A51ABD-key-capture22.bin").read_bytes()
    require(len(dump) == 72 * 16 and len(keys) == 18 * 12, "NXP Onity full dump")
    require(dump[:16] == bytes.fromhex("00A51ABD02880400C817002000000023"), "NXP Onity UID block")
    require(
        dump[4 * 16 : 5 * 16] == bytes.fromhex("4DB20000000000000000000000000000"),
        "NXP Onity block 4",
    )
    require(
        dump[5 * 16 : 6 * 16] == bytes.fromhex("002011C182000DE0B09A995F6FA9EF00"),
        "NXP Onity block 5",
    )
    require(
        dump[7 * 16 : 8 * 16] == bytes.fromhex("8A19D40CF2B5FF0780698A19D40CF2B5"),
        "NXP Onity trailer",
    )
    require(
        keys[6:12] == keys[108 + 6 : 108 + 12] == bytes.fromhex("8A19D40CF2B5"),
        "NXP Onity sector 1 keys",
    )
    require(
        "Dumped 72 / 72 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "complete NXP Onity dump",
    )


def repeated_onity_snapshot():
    folder = ROOT / "20261225-23"
    earlier = ROOT / "20261225-21"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected,
        "repeated Onity checksums",
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:])
        require(any(row[2] == "Tag" and row[4].startswith("44F967C71D") for row in rows[1:]), path)
    for label in ("dump", "key"):
        require(
            (folder / f"hf-mf-44F967C7-{label}-capture23.bin").read_bytes()
            == (earlier / f"hf-mf-44F967C7-{label}-capture21.bin").read_bytes(),
            ("repeat mismatch", label),
        )
    require(
        "Dumped 64 / 64 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "repeated complete dump",
    )


def third_hotel_snapshot():
    folder = ROOT / "20261225-24"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected, "third hotel checksums"
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:], allow_full_byte_short=True)
        require(any(row[2] == "Tag" and row[4].startswith("BB797D358A") for row in rows[1:]), path)

    dump = (folder / "hf-mf-BB797D35-dump-capture24.bin").read_bytes()
    keys = (folder / "hf-mf-BB797D35-key-capture24.bin").read_bytes()
    require(len(dump) == 72 * 16 and len(keys) == 18 * 12, "third hotel full dump")
    require(dump[:16] == bytes.fromhex("BB797D358A880400C843002000000024"), "third hotel UID block")
    require(dump[16:32] == bytes.fromhex("D5010670057007700770077009700000"), "third hotel MAD")
    require(dump[20 * 16 : 21 * 16] == b"1426041023590925", "third hotel block 20")
    require(
        dump[24 * 16 : 25 * 16] == bytes.fromhex("11D81376B115DEB0CE4BB970D03C6BA7"),
        "third hotel block 24",
    )
    require(keys[6:12] == bytes.fromhex("5B09191ECD05"), "third sector 1 key A")
    require(keys[114:120] == bytes.fromhex("8965CFE52B61"), "third sector 1 key B")
    require(
        keys[108 + 6 * 6 : 108 + 7 * 6] == bytes.fromhex("0B193F3B4B95"), "third sector 6 key B"
    )
    require(
        "Dumped 72 / 72 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "third complete PM3 dump",
    )


def second_fudan_onity_snapshot():
    folder = ROOT / "20261225-25"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected,
        "second Fudan Onity checksums",
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:])
        require(any(row[2] == "Tag" and row[4].startswith("580C31CCA9") for row in rows[1:]), path)

    dump = (folder / "hf-mf-580C31CC-dump-capture25.bin").read_bytes()
    keys = (folder / "hf-mf-580C31CC-key-capture25.bin").read_bytes()
    require(len(dump) == 64 * 16 and len(keys) == 16 * 12, "second Fudan Onity full dump")
    require(
        dump[:16] == bytes.fromhex("580C31CCA90804006263646566676869"),
        "second Fudan Onity UID block",
    )
    require(
        dump[4 * 16 : 5 * 16] == bytes.fromhex("4DB20000000000000000000000000000"),
        "second Fudan Onity block 4",
    )
    require(
        dump[5 * 16 : 6 * 16] == bytes.fromhex("002013C182000FF1C8532E00EA1F8900"),
        "second Fudan Onity block 5",
    )
    require(
        dump[6 * 16 : 7 * 16] == bytes.fromhex("7EA0C719CBEEE2000000000000000000"),
        "second Fudan Onity block 6",
    )
    require(
        keys[6:12] == keys[96 + 6 : 96 + 12] == bytes.fromhex("8A19D40CF2B5"),
        "second Fudan Onity sector 1 keys",
    )
    require(
        "Dumped 64 / 64 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "second complete Fudan Onity dump",
    )


def mini_saflok_snapshot():
    folder = ROOT / "20261225-26"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(set((folder / "SHA256SUMS").read_text().splitlines()) == expected, "Mini checksums")
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:], allow_full_byte_short=True)
        require(any(row[2] == "Tag" and row[4].startswith("EE9900BDCA") for row in rows[1:]), path)

    dump = (folder / "hf-mf-EE9900BD-dump-capture26.bin").read_bytes()
    keys = (folder / "hf-mf-EE9900BD-key-capture26.bin").read_bytes()
    require(len(dump) == 20 * 16 and len(keys) == 5 * 12, "complete Mini dump")
    require(dump[:16] == bytes.fromhex("EE9900BDCA8904004885145555602010"), "Mini UID block")
    require(dump[16:32] == bytes.fromhex("54DD1C26104BA958F2BF7FC25D20AC98"), "Mini block 1")
    require(
        dump[4 * 16 : 5 * 16] == bytes.fromhex("0000000000000000000000C1000000C1"), "Mini block 4"
    )
    require(
        dump[12 * 16 : 13 * 16] == bytes.fromhex("03030303030303030000000000000000"),
        "Mini block 12",
    )
    require(keys[:6] == bytes.fromhex("A981828015B0"), "Mini sector 0 key A")
    require(keys[6:12] == bytes.fromhex("2A2C13CC242A"), "Mini sector 1 key A")
    require(
        "Dumped 20 / 20 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "complete PM3 Mini dump",
    )


def fourth_hotel_snapshot():
    folder = ROOT / "20261225-27"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected, "fourth hotel checksums"
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:], allow_full_byte_short=True)
        require(any(row[2] == "Tag" and row[4].startswith("00D77D903A") for row in rows[1:]), path)

    dump = (folder / "hf-mf-00D77D90-dump-capture27.bin").read_bytes()
    keys = (folder / "hf-mf-00D77D90-key-capture27.bin").read_bytes()
    require(len(dump) == 72 * 16 and len(keys) == 18 * 12, "fourth hotel full dump")
    require(
        dump[:16] == bytes.fromhex("00D77D903A880400C805002000000023"), "fourth hotel UID block"
    )
    require(dump[16:32] == bytes.fromhex("D5010670057007700770077009700000"), "fourth hotel MAD")
    require(dump[12 * 16 : 13 * 16] == b"27529084" + bytes(8), "fourth hotel block 12")
    require(dump[20 * 16 : 21 * 16] == b"1000000001183597", "fourth hotel block 20")
    require(
        dump[24 * 16 : 25 * 16] == bytes.fromhex("54C42F33D40F704D4643E87C71FD9674"),
        "fourth hotel block 24",
    )
    require(keys[6:12] == bytes.fromhex("A003971E1D03"), "fourth sector 1 key A")
    require(keys[114:120] == bytes.fromhex("0000AB96461E"), "fourth sector 1 key B")
    require(
        keys[108 + 6 * 6 : 108 + 7 * 6] == bytes.fromhex("96A301BCE267"), "fourth sector 6 key B"
    )
    require(
        "Dumped 72 / 72 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "fourth complete PM3 dump",
    )


def third_fudan_onity_snapshot():
    folder = ROOT / "20261225-28"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected,
        "third Fudan Onity checksums",
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:])
        require(any(row[2] == "Tag" and row[4].startswith("2938A9A41C") for row in rows[1:]), path)

    dump = (folder / "hf-mf-2938A9A4-dump-capture28.bin").read_bytes()
    keys = (folder / "hf-mf-2938A9A4-key-capture28.bin").read_bytes()
    require(len(dump) == 64 * 16 and len(keys) == 16 * 12, "third Fudan Onity full dump")
    require(
        dump[:16] == bytes.fromhex("2938A9A41C0804006263646566676869"),
        "third Fudan Onity UID block",
    )
    require(
        dump[4 * 16 : 5 * 16] == bytes.fromhex("4DB20000000000000000000000000000"),
        "third Fudan Onity block 4",
    )
    require(
        dump[5 * 16 : 6 * 16] == bytes.fromhex("002013C182000FF054E9EA90D305B300"),
        "third Fudan Onity block 5",
    )
    require(
        dump[6 * 16 : 7 * 16] == bytes.fromhex("2DCACBB9A523BE000000000000000000"),
        "third Fudan Onity block 6",
    )
    require(
        keys[6:12] == keys[96 + 6 : 96 + 12] == bytes.fromhex("8A19D40CF2B5"),
        "third Fudan Onity sector 1 keys",
    )
    require(
        "Dumped 64 / 64 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "third complete Fudan Onity dump",
    )


def second_nxp_onity_snapshot():
    folder = ROOT / "20261225-29"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected,
        "second NXP Onity checksums",
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:], allow_full_byte_short=True)
        require(any(row[2] == "Tag" and row[4].startswith("DB60FB7030") for row in rows[1:]), path)
        tags = [row[4] for row in rows[1:] if row[2] == "Tag"]
        if path.stem in ("block04-keya", "final-block04-keya"):
            require(any(len(frame) == 36 for frame in tags), path)
        if path.stem in ("block04-keyb-denied", "block05-keyb-denied", "trailer07-keyb-denied"):
            require(len(tags[-1]) == 2, path)

    dump = (folder / "hf-mf-DB60FB70-dump-capture29.bin").read_bytes()
    keys = (folder / "hf-mf-DB60FB70-key-capture29.bin").read_bytes()
    require(len(dump) == 72 * 16 and len(keys) == 18 * 12, "second NXP Onity full dump")
    require(
        dump[:16] == bytes.fromhex("DB60FB7030880400C813002000000025"), "second NXP Onity UID block"
    )
    require(
        dump[4 * 16 : 5 * 16] == bytes.fromhex("4DB20000000000000000000000000000"),
        "second NXP Onity block 4",
    )
    require(
        dump[5 * 16 : 6 * 16] == bytes.fromhex("002011C182000DE0C4BAE6BE3F395000"),
        "second NXP Onity block 5",
    )
    require(
        dump[7 * 16 : 8 * 16] == bytes.fromhex("8A19D40CF2B5FF0780698A19D40CF2B5"),
        "second NXP Onity trailer",
    )
    require(
        keys[6:12] == keys[108 + 6 : 108 + 12] == bytes.fromhex("8A19D40CF2B5"),
        "second NXP Onity sector 1 keys",
    )
    require(
        "Dumped 72 / 72 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "complete second NXP Onity dump",
    )


def nxp_dormakaba_snapshot():
    folder = ROOT / "20261225-30"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected,
        "NXP DORMA/KABA checksums",
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:], allow_full_byte_short=True)
        require(any(row[2] == "Tag" and row[4].startswith("6BA9925C") for row in rows[1:]), path)
    dump = (folder / "hf-mf-6BA9925C-dump-capture30.bin").read_bytes()
    keys = (folder / "hf-mf-6BA9925C-key-capture30.bin").read_bytes()
    require(len(dump) == 72 * 16 and len(keys) == 18 * 12, "NXP DORMA/KABA full dump")
    require(
        dump[:16] == bytes.fromhex("6BA9925C0C880400C808002000000025"), "NXP DORMA/KABA UID block"
    )
    require(
        dump[4 * 16 : 5 * 16] == bytes.fromhex("EE1D53EFC4C082939FC07E3389CDE1C5"),
        "NXP DORMA/KABA block 4",
    )
    require(
        dump[7 * 16 : 8 * 16] == bytes.fromhex("F60EADCC27A07877880458FFBF49BDA8"),
        "NXP DORMA/KABA trailer",
    )
    require(
        "[9051] Access control - Hotel lodging system [DORMA/KABA]"
        in (folder / "mad.log").read_text(),
        "NXP DORMA/KABA MAD",
    )
    require(
        "Dumped 72 / 72 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "complete NXP DORMA/KABA dump",
    )


def fourth_fudan_onity_snapshot():
    folder = ROOT / "20261225-31"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected,
        "fourth Fudan Onity checksums",
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:])
        require(any(row[2] == "Tag" and row[4].startswith("F9B1994A") for row in rows[1:]), path)
    dump = (folder / "hf-mf-F9B1994A-dump-capture31.bin").read_bytes()
    keys = (folder / "hf-mf-F9B1994A-key-capture31.bin").read_bytes()
    require(len(dump) == 64 * 16 and len(keys) == 16 * 12, "fourth Fudan Onity full dump")
    require(
        dump[:16] == bytes.fromhex("F9B1994A9B0804006263646566676869"),
        "fourth Fudan Onity UID block",
    )
    require(
        dump[4 * 16 : 5 * 16] == bytes.fromhex("4DB20000000000000000000000000000"),
        "fourth Fudan Onity block 4",
    )
    require(
        dump[7 * 16 : 8 * 16] == bytes.fromhex("8A19D40CF2B5FF0780698A19D40CF2B5"),
        "fourth Fudan Onity trailer",
    )
    require(
        "Dumped 64 / 64 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "complete fourth Fudan Onity dump",
    )
    require(
        "Vendor........... Onity" in (folder / "autopwn.log").read_text(),
        "fourth Fudan Onity classifier",
    )


def third_nxp_onity_snapshot():
    folder = ROOT / "20261225-32"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected,
        "third NXP Onity checksums",
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:], allow_full_byte_short=True)
        require(any(row[2] == "Tag" and row[4].startswith("FB58FB70") for row in rows[1:]), path)
        tags = [row[4] for row in rows[1:] if row[2] == "Tag"]
        if path.stem in ("block04-keyb-denied", "block05-keyb-denied"):
            require(len(tags[-1]) == 2, path)
    dump = (folder / "hf-mf-FB58FB70-dump-capture32.bin").read_bytes()
    keys = (folder / "hf-mf-FB58FB70-key-capture32.bin").read_bytes()
    require(len(dump) == 72 * 16 and len(keys) == 18 * 12, "third NXP Onity full dump")
    require(
        dump[:16] == bytes.fromhex("FB58FB7028880400C813002000000025"), "third NXP Onity UID block"
    )
    require(
        dump[4 * 16 : 5 * 16] == bytes.fromhex("4DB20000000000000000000000000000"),
        "third NXP Onity block 4",
    )
    require(
        dump[7 * 16 : 8 * 16] == bytes.fromhex("8A19D40CF2B5FF0780698A19D40CF2B5"),
        "third NXP Onity trailer",
    )
    require(
        "Dumped 72 / 72 blocks ( ok )" in (folder / "autopwn.log").read_text(),
        "complete third NXP Onity dump",
    )
    require(
        "Vendor........... Onity" in (folder / "autopwn.log").read_text(),
        "third NXP Onity classifier",
    )


def complete_batch(folder, exact_bits=False):
    """Checks every file's digest and yields the rows of each decoded trace.

    With `exact_bits`, some frames were sent with parity of the reader's choosing.
    """
    listed = dict(
        reversed(line.split("  ", 1)) for line in (folder / "SHA256SUMS").read_text().splitlines()
    )
    present = {str(p.relative_to(folder)) for p in folder.rglob("*") if p.is_file()} - {
        "SHA256SUMS"
    }
    require(set(listed) == present, (folder, "file inventory"))
    for name, digest in listed.items():
        require(hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest, name)
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))[1:]
        raw, offset = path.read_bytes(), 0
        if exact_bits:
            decoded = [
                [str(start), str(start + duration), source, str(bits), data.hex().upper()]
                for start, duration, source, data, _, bits in trace_frames(raw)
            ]
            require(rows == decoded, path)
            yield path, rows
            continue
        for start, end, source, bits, data in rows:
            first, duration, flags = struct.unpack_from("<IHH", raw, offset)
            size = flags & 0x7FFF
            octets = raw[offset + 8 : offset + 8 + size]
            offset += 8 + size + (size + 7) // 8
            # Duration alone tells a short frame from a whole octet.
            short = size == 1 and duration <= (640 if flags & 0x8000 else 1056)
            length = (4 if flags & 0x8000 else 7) if short else 8 * size
            require(
                (int(start), int(end), source, int(bits), data)
                == (
                    first,
                    first + duration,
                    "Tag" if flags & 0x8000 else "Rdr",
                    length,
                    octets.hex().upper(),
                ),
                path,
            )
        require(offset == len(raw), path)
        yield path, rows


def gen1a_backdoor_batch():
    folder = ROOT / "20261228-34"
    nonces = {"60": set(), "61": set()}
    for _, rows in complete_batch(folder):
        first_login = next(
            (
                i
                for i, row in enumerate(rows[:-1])
                if row[2] == "Rdr" and row[3] == "32" and row[4][:2] in nonces
            ),
            None,
        )
        if first_login is not None and rows[first_login + 1][3] == "32":
            nonces[rows[first_login][4][:2]].add(rows[first_login + 1][4])
    require(nonces == {"60": {"009080A2"}, "61": {"01200145"}}, "one challenge for each key")
    baseline = (folder / "baseline-magic.bin").read_bytes()
    for name in (
        "final-magic",
        "final-auth",
        "final-after-raw-matrix",
        "final-auth-after-raw-matrix",
        "final-after-raw-ndef",
    ):
        require((folder / f"{name}.bin").read_bytes() == baseline, name)


def backdoor_key_batches():
    """The FM11RF08S: the second batch must leave the card as the first did."""
    third = ROOT / "20261228-39"
    with (third / "inventory.csv").open(newline="") as stream:
        listed = {row["session"]: int(row["frames"]) for row in csv.DictReader(stream)}
    found = {path.stem: len(rows) for path, rows in complete_batch(third, exact_bits=True)}
    require(listed == found, "damaged frame inventory")
    first, second = ROOT / "20261228-35", ROOT / "20261228-36"
    for folder in (first, second):
        for path, rows in complete_batch(folder):
            require(rows and rows[0][2] == "Rdr", path)
    for name in ("final-backdoor-normal-masked.bin", "final-backdoor-hidden.bin"):
        require((first / name).read_bytes() == (second / name).read_bytes(), name)
    for state in ("key-a", "backdoor", "no-login"):
        for opcode in range(256):
            require((second / f"raw-opcode-{state}-{opcode:02x}.trace").exists(), (state, opcode))


def magic_gen3_mini_batch():
    folder = ROOT / "20261231-46"
    captures = list(complete_batch(folder))
    require(
        (len(captures), sum(len(rows) for _, rows in captures)) == (1579, 19221),
        "Mini Gen3 inventory",
    )
    baseline = (folder / "baseline-1.bin").read_bytes()
    require(len(baseline) == 20 * 16, "Mini baseline size")
    for name in ("baseline-2", "reversible-restored", "acl-restored", "pre-destructive-restored"):
        require((folder / f"{name}.bin").read_bytes() == baseline, name)
    after = (folder / "post-exhaustive.bin").read_bytes()
    require(after[:16] == baseline[:16], "exhaustive manufacturer block")
    require(
        after[16:32] == bytes.fromhex("FFFFFFFFFFFF00000000000000000000"), "short write block 1"
    )
    require(
        after[32:48] == bytes.fromhex("FFFFFFFFFFFF00000000000000000000"), "short write block 2"
    )
    require(after[48:] == baseline[48:], "exhaustive mutation scope")
    notes = (folder / "README.md").read_text()
    for marker in ("C0DEC0DE", "Gen3 freeze completed", "raw invalid access bytes"):
        require(marker in notes, (folder, marker))

    folder = ROOT / "20261231-47"
    captures = list(complete_batch(folder))
    require(
        (len(captures), sum(len(rows) for _, rows in captures)) == (1557, 25936),
        "seven-byte Mini Gen3 inventory",
    )
    baseline = (folder / "baseline47-1.bin").read_bytes()
    require(len(baseline) == 20 * 16, "seven-byte Mini baseline size")
    for name in (
        "baseline47-2",
        "reversible47-restored",
        "acl47-restored",
        "pre47-destructive-restored",
    ):
        require((folder / f"{name}.bin").read_bytes() == baseline, name)
    after = (folder / "post47-exhaustive.bin").read_bytes()
    require(after[:8] == baseline[:8], "seven-byte exhaustive UID")
    require(after[8:10] == bytes.fromhex("4400"), "seven-byte Gen3 normalization")
    require(after[10:16] == baseline[10:16], "seven-byte manufacturer tail")
    require(
        after[16:32] == bytes.fromhex("FFFFFFFFFFFF00000000000000000000"),
        "seven-byte short write block 1",
    )
    require(
        after[32:48] == bytes.fromhex("FFFFFFFFFFFF00000000000000000000"),
        "seven-byte short write block 2",
    )
    require(after[48:] == baseline[48:], "seven-byte exhaustive mutation scope")
    reset = (folder / "post47-final-gen3-reset.bin").read_bytes()
    require(reset[64:] == baseline[64:], "seven-byte Gen3 sector reset")
    notes = (folder / "README.md").read_text()
    for marker in ("C0DEC0DE112233", "Gen3 reset behavior", "raw invalid ACL"):
        require(marker in notes, (folder, marker))


def static_nonce_factory_snapshot():
    folder = ROOT / "20261225-33"
    files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv", ".bin", ".json", ".log")]
    expected = {hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files}
    require(
        set((folder / "SHA256SUMS").read_text().splitlines()) == expected, "static nonce checksums"
    )
    for path in folder.glob("*.trace"):
        with path.with_suffix(".tsv").open(newline="") as stream:
            rows = list(csv.reader(stream, delimiter="\t"))
        require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
        check_frames(path.read_bytes(), rows[1:], allow_full_byte_short=True)
        require(any(row[2] == "Tag" and row[4].startswith("EDE1BC1A") for row in rows[1:]), path)
    before = (folder / "hf-mf-EDE1BC1A-dump-capture33.bin").read_bytes()
    after = (folder / "hf-mf-EDE1BC1A-dump-capture33-after.bin").read_bytes()
    require(
        len(before) == len(after) == 64 * 16 and before == after, "static nonce full restoration"
    )
    require(
        before[:16] == bytes.fromhex("EDE1BC1AAA0804006263646566676869"), "static nonce UID block"
    )
    require(before[4 * 16 : 6 * 16] == bytes(32), "static nonce blank scratch blocks")
    require(
        (folder / "hf-mf-EDE1BC1A-key-capture33.bin").read_bytes()
        == (folder / "hf-mf-EDE1BC1A-key-capture33-after.bin").read_bytes(),
        "static nonce key restoration",
    )
    require(
        "Static nonce....... 01200145" in (folder / "autopwn.log").read_text(),
        "static nonce fingerprint",
    )
    log = (folder / "operations.log").read_text()
    for marker in (
        "set value to : 100",
        "Value incremented by : 10",
        "Value decremented by : 3",
        "Transfer block no 4 to block 5",
        "Dec ...... : 107",
    ):
        require(marker in log, ("static nonce value transition", marker))
    require(log.count("Write ( ok )") == 4, "static nonce write transitions")
    require(
        "Dumped 64 / 64 blocks ( ok )" in (folder / "after-autopwn.log").read_text(),
        "static nonce final dump",
    )


def fudan():
    from check_classic_limits import value

    folder = ROOT / "20261224-11"
    sessions = load_batch(folder, "C196C6B425")
    factory = "000000000000FF078069FFFFFFFFFFFF"
    blank = "00" * 16

    checked = set()

    def expect(name, key, ops, replies):
        checked.add(name)
        auth = (folder / (name + ".tsv")).read_text().splitlines()[7].split()[-1]
        require(auth[2:4] == "04", name)
        require(sessions[name] == (key, ops, replies), name)

    def read(name, data, key="A", block=4):
        expect(name, key, [f"300{block}"], [data])

    for i in range(4, 8):
        for stage in ("before", "end"):
            read(stage + str(i), factory if i == 7 else blank, block=i)
    for name, data in (
        ("b-read", blank),
        ("b-repeat", value(37)),
        ("b-result", value(42)),
        ("b-end", blank),
    ):
        read(name, data, "B")
    read("b-trailer", factory, "B", 7)
    read("a-trailer", factory, block=7)
    expect("a-seed", "A", ["A004", value(37)], ["0A", "0A"])
    expect("a-inc", "A", ["C104", "05000000", "B004"], ["0A", "-", "0A"])
    read("a-control", value(37))
    read("a-result", value(42))
    for label, initial, op, outcome in (
        ("max", 2147483647, "C104", 2147483647),
        ("min", -2147483648, "C004", -2147483648),
        ("zero", 0, "C004", -1),
    ):
        expect(label + "-set", "A", ["A004", value(initial)], ["0A", "0A"])
        read(label + "-before", value(initial))
        expect(
            label + "-change",
            "A",
            [op, "01000000", "B004"],
            ["0A", "-", "0A"] if initial == 0 else ["0A", "04", "-"],
        )
        read(label + "-after", value(outcome))
    expect("nonvalue", "A", ["C105"], ["04"])
    expect("unstaged", "A", ["B004"], ["04"])
    expect("stage", "A", ["C204", "00000000"], ["0A", "-"])
    expect("reset-transfer", "A", ["B005"], ["04"])
    read("reset-read", blank, block=5)
    expect("copy", "A", ["C204", "00000000", "B005"], ["0A", "-", "0A"])
    read("copy-read", value(-1), block=5)
    for name, check, key, acl in (
        ("value-mode", "mode-check", "A", "6E1789"),
        ("debit-mode", "debit-check", "B", "7F0698"),
        ("factory", "factory-check", "B", "FF0780"),
    ):
        expect(name, key, ["A007", "FF" * 6 + acl + "69" + "FF" * 6], ["0A", "0A"])
        read(
            check,
            factory if name == "factory" else "00" * 6 + acl + "69" + "00" * 6,
            block=7,
        )
    for name, key, op, ok in (
        ("mode-a-inc", "A", "C104", False),
        ("mode-b-inc", "B", "C104", True),
        ("debit-b-inc", "B", "C104", False),
        ("debit-a-dec", "A", "C004", True),
    ):
        expect(
            name,
            key,
            [op, "01000000", "B004"],
            ["0A", "-", "0A"] if ok else ["04", "-", "-"],
        )
    read("mode-a-result", value(-1))
    read("mode-b-result", value(0), "B")
    read("debit-b-read", value(0), "B")
    read("debit-result", value(-1))
    read("read-same", blank, block=5)
    read("mode-b-check", "00" * 6 + "6E178969" + "00" * 6, "B", 7)
    for i in (4, 5):
        expect(f"clear{i}", "A", [f"A00{i}", blank], ["0A", "0A"])
    require(checked == set(sessions), "missing Fudan checks")


def provisional_specimen_batches():
    read_tail = [
        ("Rdr", "32"),
        ("Tag", "32"),
        ("Rdr", "64"),
        ("Tag", "32"),
        ("Rdr", "32"),
        ("Tag", "144"),
        ("Rdr", "32"),
    ]
    read_no_halt = read_tail[:-1]
    write_tail = [
        ("Rdr", "32"),
        ("Tag", "32"),
        ("Rdr", "64"),
        ("Tag", "32"),
        ("Rdr", "32"),
        ("Tag", "8"),
        ("Rdr", "144"),
        ("Tag", "8"),
        ("Rdr", "32"),
    ]
    denied_write = [
        ("Rdr", "32"),
        ("Tag", "32"),
        ("Rdr", "64"),
        ("Tag", "32"),
        ("Rdr", "32"),
        ("Tag", "8"),
    ]
    failed_auth_nack = [("Rdr", "32"), ("Tag", "32"), ("Rdr", "64"), ("Tag", "8")]
    failed_auth_silent = [("Rdr", "32"), ("Tag", "32"), ("Rdr", "64")]
    staged_value = [
        ("Rdr", "32"),
        ("Tag", "32"),
        ("Rdr", "64"),
        ("Tag", "32"),
        ("Rdr", "32"),
        ("Tag", "8"),
        ("Rdr", "48"),
    ]
    committed_value = [*staged_value, ("Rdr", "32"), ("Tag", "8")]
    nested_info = [("Rdr", "32"), ("Tag", "32"), ("Rdr", "64"), ("Tag", "32")] * 4

    specs = {
        "20261224-13": (
            "0400",
            "4AF3626BB0",
            "08B6DD",
            {
                "auth-recovery": ("6004", read_no_halt),
                "data-a": ("6004", read_tail),
                "data-b": ("6104", read_tail),
                "final-trailer": ("6007", read_tail),
                "rewrite-a": ("6007", denied_write),
                "rewrite-b": ("6107", denied_write),
                "sector1-a": ("6004", failed_auth_nack),
                "trailer-a": ("6007", read_tail),
                "trailer-b": ("6107", read_tail),
                "wrong-key": ("6004", failed_auth_nack),
            },
        ),
        "20261224-14": (
            "0200",
            "19B61A5AEF",
            "1837CD",
            {
                "boundary-127": ("607F", read_tail),
                "boundary-128": ("6080", read_tail),
                "boundary-143": ("608F", read_tail),
                "boundary-255": ("60FF", read_tail),
                "denied-b": ("6180", read_tail),
                "final-128": ("6080", read_tail),
                "readback-128": ("6080", read_tail),
                "restore-128": ("6080", write_tail),
                "write-128": ("6080", write_tail),
            },
        ),
        "20261224-15": (
            "0200",
            "899D0A948A",
            "1837CD",
            {
                "after-field-reset": ("6080", read_tail),
                "committed-increment": ("6080", committed_value),
                "final-zero": ("6080", read_tail),
                "first-large": ("6080", read_tail),
                "key-b": ("6180", read_tail),
                "large-trailer": ("608F", read_tail),
                "last-small": ("607F", read_tail),
                "last-trailer": ("60FF", read_tail),
                "restore-zero": ("6080", write_tail),
                "seed-value": ("6080", write_tail),
                "uncommitted-increment": ("6080", staged_value),
                "value-105": ("6080", read_tail),
                "value-read": ("6080", read_tail),
            },
        ),
        "20261224-16": (
            "0400",
            "D117B1B4C3",
            "08B6DD",
            {
                "data": ("6004", read_tail),
                "key-b": ("6104", read_tail),
                "last-trailer": ("603F", read_tail),
                "outside-profile": ("6040", [("Rdr", "32")]),
            },
        ),
        "20261224-17": (
            "0400",
            "300A5D0067",
            "08B6DD",
            {
                "data": ("6004", read_tail),
                "last-trailer": ("603F", read_tail),
                "manufacturer": ("6000", read_tail),
                "signature-info": ("6000", nested_info),
                "trailer": ("6007", read_tail),
                "wrong-key": ("6004", failed_auth_silent),
            },
        ),
    }

    for batch, (atqa, uid_bcc, sak, expected_traces) in specs.items():
        folder = ROOT / batch
        files = [p for p in folder.iterdir() if p.suffix in (".trace", ".tsv")]
        expected_hashes = {
            hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files
        }
        require(
            set((folder / "SHA256SUMS").read_text().splitlines()) == expected_hashes,
            (batch, "checksums"),
        )
        traces = sorted(folder.glob("*.trace"))
        require({p.stem for p in traces} == set(expected_traces), (batch, "trace set"))
        for path in traces:
            with path.with_suffix(".tsv").open(newline="") as stream:
                rows = list(csv.reader(stream, delimiter="\t"))
            require(rows[0] == ["start_ticks", "end_ticks", "source", "bits", "data_hex"], path)
            check_frames(path.read_bytes(), rows[1:], allow_full_byte_short=True)
            frames = rows[1:]
            require(
                [
                    (frames[0][2], frames[0][4]),
                    (frames[1][2], frames[1][4]),
                    (frames[2][2], frames[2][4]),
                    (frames[3][2], frames[3][4]),
                    (frames[4][2], frames[4][4][:14]),
                    (frames[5][2], frames[5][4]),
                ]
                == [
                    ("Rdr", "52"),
                    ("Tag", atqa),
                    ("Rdr", "9320"),
                    ("Tag", uid_bcc),
                    ("Rdr", "9370" + uid_bcc),
                    ("Tag", sak),
                ],
                (batch, path.stem, "selection"),
            )
            auth, tail = expected_traces[path.stem]
            require(frames[6][4][:4] == auth, (batch, path.stem, "auth"))
            require([(r[2], r[3]) for r in frames[6:]] == tail, (batch, path.stem, "sequence"))


if __name__ == "__main__":
    sessions, frames = inventory(ROOT)
    check_initial()
    scratch = load_batch(ROOT / "20261224-04")
    require(matrix(scratch) == 288, "incomplete reversible matrix")
    reversible(scratch)
    permanent(load_batch(ROOT / "20261224-05"))
    check_limits()
    check_boundary()
    modulation()
    fudan()
    provisional_specimen_batches()
    saflok_wipe()
    hotel_snapshot()
    second_hotel_snapshot()
    onity_snapshot()
    nxp_onity_snapshot()
    repeated_onity_snapshot()
    third_hotel_snapshot()
    second_fudan_onity_snapshot()
    mini_saflok_snapshot()
    fourth_hotel_snapshot()
    third_fudan_onity_snapshot()
    second_nxp_onity_snapshot()
    nxp_dormakaba_snapshot()
    fourth_fudan_onity_snapshot()
    third_nxp_onity_snapshot()
    static_nonce_factory_snapshot()
    gen1a_backdoor_batch()
    backdoor_key_batches()
    magic_gen3_mini_batch()
    print(f"{sessions} hardware sessions, {frames} frames")
