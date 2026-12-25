"""Check physical Classic access captures against NXP MF1S50YYX_V1 tables 7 and 8."""

import csv
import hashlib


from check_classic_captures import ROOT, check_frames


def require(ok, context):
    if not ok:
        raise ValueError(context)


def decode(payload):
    first, second, third = bytes.fromhex(payload)[6:9]
    c1, c2, c3 = second >> 4, third & 15, third >> 4
    require(
        (first & 15, first >> 4, second & 15) == (15 - c1, 15 - c2, 15 - c3), payload
    )
    return tuple(
        ((c1 >> i & 1) * 4 + (c2 >> i & 1) * 2 + (c3 >> i & 1)) for i in range(4)
    )


def load_batch(folder, uid_bcc="2A87010FA3"):
    files = sorted([*folder.glob("*.trace"), *folder.glob("*.tsv")])
    hashes = [hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name for p in files]
    require(
        sorted(hashes) == sorted((folder / "SHA256SUMS").read_text().splitlines()),
        folder,
    )
    sessions = {}
    for line in (folder / "sessions.tsv").read_text().splitlines():
        name, key, commands, responses = line.split("\t")
        ops = commands.split(",")
        results = responses.split(",")
        require(name not in sessions and key in ("A", "B"), name)
        require(len(results) == len(ops) + 1 and results[0] == "0A", name)
        sessions[name] = (key, ops, results[1:])
        with (folder / (name + ".tsv")).open() as stream:
            rows = list(csv.reader(stream, delimiter="\t"))[1:]
        check_frames((folder / (name + ".trace")).read_bytes(), rows, None)
        require(rows[3][4] == uid_bcc, name)
        require(rows[6][4][:2] == ("60" if key == "A" else "61"), name)
        expected = [("Rdr", 32), ("Tag", 32), ("Rdr", 64), ("Tag", 32)]
        for command, reply in zip(ops, results[1:]):
            if len(command) == 16:
                require(command[:2] in ("60", "61") and reply == "0A", name)
                expected.extend([("Rdr", 32), ("Tag", 32), ("Rdr", 64), ("Tag", 32)])
                continue
            require(len(command) in (4, 8, 32), name)
            expected.append(("Rdr", len(bytes.fromhex(command)) * 8 + 16))
            if reply != "-":
                require(
                    reply in ("04", "00", "0A") or len(bytes.fromhex(reply)) == 16, name
                )
                expected.append(("Tag", 144 if len(reply) == 32 else 4))
        # Compare storage width. PM3 marks some encrypted nibbles as 3 bits.
        observed = [(r[2], 4 if r[3] == "3" else int(r[3])) for r in rows[6:]]
        require(observed == expected, (name, "client and trace sequence differ"))
    require(set(sessions) == {f.stem for f in folder.glob("*.trace")}, "inventory")
    return sessions


FACTORY = "FF" * 6 + "FF078069" + "FF" * 6


def trailer_read(sessions, name, sector, key, image):
    mode = decode(image)[3]
    readable = mode in (0, 1, 2)
    result = "00" * 6 + image[12:20] + ("FF" if readable else "00") * 6
    if key == "B" and readable:
        result = "04"
    require(sessions[name] == (key, [f"30{4 * sector + 3:02X}"], [result]), name)


def trailer_write(sessions, name, sector, key, image, ack=True):
    require(image[:12] == "FF" * 6 and image[18:] == "69" + "FF" * 6, name)
    response = ["0A", "0A"] if ack else ["04", "-"]
    require(sessions[name] == (key, [f"A0{4 * sector + 3:02X}", image], response), name)


def matrix(sessions):
    # Each bit in a mask represents permission for A (1) or B (2).
    checks = 0
    for trailer in (1, 3, 5):
        for data in range(8):
            prefix = f"t{trailer}d{data}-"
            image = sessions[prefix + "set"][1][1]
            require(decode(image) == (data, 0, 0, trailer), prefix)
            setter = "A" if trailer == 1 or (trailer == 3 and data == 0) else "B"
            trailer_write(sessions, prefix + "set", 1, setter, image)
            trailer_read(sessions, prefix + "verify", 1, "A", image)
            if data == 0:
                for key in ("A", "B"):
                    tag = prefix + key.lower() + "-"
                    trailer_read(sessions, tag + "trailer", 1, key, image)
                    trailer_write(
                        sessions,
                        tag + "rewrite",
                        1,
                        key,
                        image,
                        (key == "A") == (trailer == 1),
                    )
            for key in ("A", "B"):
                for op, masks in {
                    "read": "33323230",
                    "write": "30022020",
                    "inc": "30000020",
                    "dec": "33000030",
                    "restore": "33000030",
                    "transfer": "33000030",
                }.items():
                    name = prefix + key.lower() + "-" + op
                    actual_key, commands, replies = sessions[name]
                    require(actual_key == key, name)
                    inputs = {
                        "read": ["3004"],
                        "write": ["A004", VALUE],
                        "inc": ["C104", "01000000"],
                        "dec": ["C004", "01000000"],
                        "restore": ["C204", "00000000"],
                        "transfer": ["C205", "00000000", "B004"],
                    }
                    require(commands == inputs[op], name)
                    usable = key == "A" or trailer != 1
                    allowed = usable and bool(
                        int(masks[data]) & (1 if key == "A" else 2)
                    )
                    if allowed:
                        expected = {
                            "read": ["640000009BFFFFFF6400000004FB04FB"],
                            "write": ["0A", "0A"],
                            "transfer": ["0A", "-", "0A"],
                        }
                        require(
                            replies == expected.get(op, ["0A", "-"]), (name, replies)
                        )
                    elif op == "transfer" and usable:
                        require(replies == ["0A", "-", "00"], (name, replies))
                    else:
                        require(
                            replies[0] == "04" and all(r == "-" for r in replies[1:]),
                            (name, replies),
                        )
                    checks += 1
    return checks


VALUE = "640000009BFFFFFF6400000004FB04FB"
ZERO = "00" * 16


def balance(sessions, name, expected):
    value = bytes.fromhex(sessions[name][2][0])
    require(len(value) == 16 and int.from_bytes(value[:4], "little") == expected, name)
    require(value[:4] == value[8:12] and value[12:] == bytes.fromhex("04FB04FB"), name)
    require(all(a ^ b == 255 for a, b in zip(value[:4], value[4:8])), name)


def reversible(sessions):
    for pair in ("15", "51", "13", "35", "53", "31end"):
        start, end = pair[0], pair[1:]
        name = f"switch{start}{end}"
        key, ops, results = sessions[name]
        require(key == ("A" if start == "1" else "B") and results == ["0A", "0A"], name)
        require(decode(ops[1]) == (0, 0, 0, int(end[0])), name)
        trailer_write(sessions, name, 1, key, ops[1])
        trailer_read(sessions, name + "-read", 1, "A", ops[1])
    for mode in (1, 6):
        for key in ("a", "b"):
            prefix = f"balance{mode}-{key}-"
            balance(sessions, prefix + "start", 100)
            balance(sessions, prefix + "debit", 97)
            balance(
                sessions, prefix + "credit", 102 if mode == 6 and key == "b" else 97
            )
            balance(sessions, prefix + "final", 100)
    for i in range(4, 7):
        require(sessions[f"final{i}"][2] == [ZERO], i)
    require(sessions["final7"][2] == ["000000000000FF078069FFFFFFFFFFFF"], "factory")


def permanent(sessions):
    for sector, trailer in enumerate((0, 2, 4, 6, 7), 2):
        prefix = f"s{sector}-"
        for i in range(3):
            require(sessions[prefix + f"before{i}"][2] == [ZERO], prefix)
        trailer_read(sessions, prefix + "before3", sector, "A", FACTORY)
        image = sessions[prefix + "freeze"][1][1]
        trailer_write(sessions, prefix + "freeze", sector, "A", image)
        trailer_read(sessions, prefix + "check", sector, "A", image)
        require(decode(image) == (0, 1, 6, trailer), prefix)
        for key in ("a", "b"):
            tag = prefix + key + "-"
            ack = (sector, key) in ((2, "a"), (4, "b"))
            trailer_read(sessions, tag + "trailer", sector, key.upper(), image)
            trailer_write(
                sessions, tag + "factory-attempt", sector, key.upper(), FACTORY, ack
            )
            trailer_read(sessions, tag + "verify", sector, "A", image)
            for i in range(3):
                base = f"s{sector}d{i}{key}-"
                denied = key == "b" and trailer in (0, 2)
                can_add = i == 0 or (i == 2 and key == "b")
                for op, opcode in (
                    ("read", "30"),
                    ("write", "A0"),
                    ("inc", "C1"),
                    ("dec", "C0"),
                    ("restore", "C2"),
                    ("transfer", "B0"),
                ):
                    actual, commands, replies = sessions[base + op]
                    target = opcode + f"{4 * sector + i:02X}"
                    require(actual == key.upper() and target in commands, base + op)
                    if denied or (not can_add and op in ("inc", "write")):
                        require(replies[0] == "04", base + op)
                    elif op == "read":
                        require(replies == [VALUE], base + op)
                    elif op == "write":
                        require(replies == ["0A", "0A"], base + op)
                    else:
                        require(
                            replies
                            == (["0A", "-"] if op == "restore" else ["0A", "-", "0A"]),
                            base + op,
                        )
                if not denied:
                    balance(sessions, base + "credit", 101 if can_add else 100)
                    balance(sessions, base + "debit", 100 if can_add else 99)
                    balance(sessions, base + "final", 100)

        require(sessions[prefix + "end0"][2] == [ZERO], prefix)
        for i in (1, 2):
            balance(sessions, prefix + f"end{i}", 0)
        require(sessions[prefix + "end3"][2][0][12:20] == image[12:20], prefix)


if __name__ == "__main__":
    scratch = load_batch(ROOT / "20261224-04")
    fixed = load_batch(ROOT / "20261224-05")
    count = matrix(scratch)
    reversible(scratch)
    permanent(fixed)
    print(
        f"{len(scratch) + len(fixed)} sessions, {count} reversible and 180 permanent data operation checks"
    )
