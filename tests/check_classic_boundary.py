"""Check transport reset and authenticated transfers across sectors 14 and 15."""

from check_classic_access import ROOT, ZERO, load_batch, require


def verify():
    folder = ROOT / "20261224-08"
    sessions = load_batch(folder)
    original = "25000000DAFFFFFF250000003EC13EC1"
    incremented = "2A000000D5FFFFFF2A0000003EC13EC1"
    trailer = "000000000000FF078069FFFFFFFFFFFF"
    expected = {
        "3A-current": ZERO,
        "3F-current": trailer,
        "recovered": trailer,
        "check-last": ZERO,
        "abort-read": ZERO,
        "seed-read": original,
        "check-dest": ZERO,
        "copy-read": original,
        "denial-readback": ZERO,
        "dest-after": original,
        "source-read": original,
        "reverse-read": incremented,
        "end58": ZERO,
        "end60": ZERO,
        "end61": ZERO,
        "end62": ZERO,
        "end63": trailer,
    }
    for name, value in expected.items():
        require(sessions[name][2] == [value], name)
    for name in (
        "3A-wrong-sector",
        "3F-wrong-sector",
        "3A-other-key",
        "3F-other-key",
        "3A-recovery",
        "3F-recovery",
        "read-other-sector",
        "failed-fresh",
    ):
        require(sessions[name][2] == ["04"], name)
    for denied, allowed, target in (
        ("stage-cross-denied", "cross-reauth", "3A"),
        ("reverse-deny", "reverse-reauth", "3F"),
    ):
        _, ops, result = sessions[denied]
        require(result == ["0A", "-", "00"], denied)
        require(
            sessions[allowed]
            == (
                "A",
                ops[:2] + ["60" + target + "FFFFFFFFFFFF", ops[2]],
                ["0A", "-", "0A", "0A"],
            ),
            allowed,
        )
        frames = (folder / (allowed + ".tsv")).read_text().splitlines()[1:]
        require(
            [line.split()[2:4] for line in frames[-6:-2]]
            == [["Rdr", "32"], ["Tag", "32"], ["Rdr", "64"], ["Tag", "32"]],
            allowed,
        )
    require(sessions["write-abort"] == ("A", ["A03E"], ["0A"]), "write-abort")
    require(sessions["staged-reset"][2] == ["0A", "-"], "staged-reset")
    require(sessions["copy-local"][2] == ["0A", "-", "0A"], "copy-local")
    for name in ("seed", "clear58", "clear61", "clear62"):
        require(sessions[name][2] == ["0A", "0A"], name)
    print(len(sessions), "boundary sessions checked")


if __name__ == "__main__":
    verify()
