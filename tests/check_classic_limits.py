"""Verify signed-value boundaries, field reset and same-mode configuration."""

from check_classic_access import ROOT, ZERO, load_batch, require


def value(n):
    raw = n.to_bytes(4, "little", signed=True)
    return (raw + bytes(b ^ 255 for b in raw) + raw).hex().upper() + "04FB04FB"


def verify():
    s = load_batch(ROOT / "20261224-06")
    high = 2**31 - 1
    low = -(2**31)
    for label, start, opcode, amount in [
        ("positive-limit", high, "C104", 1),
        ("negative-limit", low, "C004", 1),
        ("through-zero", 0, "C004", 1),
        ("back-zero", -1, "C104", 1),
        ("add-zero", 42, "C104", 0),
        ("subtract-zero", 42, "C004", 0),
        ("to-max", 0, "C104", high),
        ("to-min", -1, "C004", high),
    ]:
        result = start + (amount if opcode == "C104" else -amount)
        outside = result < low or result > high
        replies = ["0A", "04", "-"] if outside else ["0A", "-", "0A"]
        ops = [opcode, amount.to_bytes(4, "little").hex().upper(), "B004"]
        require(
            s[label + "-seed"] == ("A", ["A004", value(start)], ["0A", "0A"]), label
        )
        require(s[label + "-before"][2] == [value(start)], label)
        require(s[label + "-op"] == ("A", ops, replies), label)
        require(s[label + "-after"][2] == [value(start if outside else result)], label)
    require(s["stage-plus-one"][2] == ["0A", "-"], "stage")
    require(s["new-field-transfer"] == ("A", ["B004"], ["04"]), "reset")
    require(s["read-after-reset"][2] == [value(42)], "after reset")
    require(s["read-recovered"][2] == [value(43)], "recovery")
    for i in range(4, 7):
        require(s[f"end{i}"][2] == [ZERO], i)
    require(s["end7"][2] == ["000000000000FF078069FFFFFFFFFFFF"], "trailer")
    mode = load_batch(ROOT / "20261224-07")
    require(mode["before"][2][0][22:24] == "20", "initial mode")
    for key, reply in (("A", "0A"), ("B", "04")):
        require(mode["key-" + key.lower()] == (key, ["4301"], [reply]), key)
        require(mode["after-" + key.lower()] == mode["before"], key)
    print(len(s) + len(mode), "sessions checked")


if __name__ == "__main__":
    verify()
