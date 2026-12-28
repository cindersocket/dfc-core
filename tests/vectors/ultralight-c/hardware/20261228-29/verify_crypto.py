"""Independently check recorded Ultralight C 3DES handshakes with OpenSSL."""

import csv
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT = "49454D4B41455242214E4143554F5946"
TEST = "000102030405060708090A0B0C0D0E0F"
EQUAL_HALVES = "0123456789ABCDEF0123456789ABCDEF"
EFFECTIVE_BYTE = "49454D4B41455240214E4143554F5946"

CASES = {
    "authentication": DEFAULT,
    "auth-test": TEST,
    "auth-default": DEFAULT,
    "postlock-auth": DEFAULT,
    "parity-key-auth": DEFAULT,
    "effective-new-works": EFFECTIVE_BYTE,
    "effective-old-restored": DEFAULT,
    "des-degenerate-auth": EQUAL_HALVES,
    "des-default-auth": DEFAULT,
}


def decrypt(key, iv, data):
    result = subprocess.run(
        ["openssl", "enc", "-des-ede-cbc", "-d", "-K", key,
         "-iv", iv.hex(), "-nopad"],
        input=data, capture_output=True, check=True,
    )
    return result.stdout


def check(name, key):
    with (ROOT / (name + ".tsv")).open(newline="") as stream:
        frames = [(row["source"], bytes.fromhex(row["data_hex"]))
                  for row in csv.DictReader(stream, delimiter="\t")]
    start = next(index for index, (_, data) in enumerate(frames)
                 if data[:2] == b"\x1a\x00")
    commands = frames[start : start + 4]
    assert [side for side, _ in commands] == ["Rdr", "Tag", "Rdr", "Tag"], name
    first, challenge, continuation, result = [data for _, data in commands]
    assert first[:2] == b"\x1a\x00" and challenge[:1] == b"\xaf"
    assert continuation[:1] == b"\xaf" and result[:1] == b"\x00"
    assert [len(x) for x in (challenge, continuation, result)] == [11, 19, 11]
    rnd_b = decrypt(key, bytes(8), challenge[1:9])
    both = decrypt(key, challenge[1:9], continuation[1:17])
    rnd_a = both[:8]
    assert both[8:] == rnd_b[1:] + rnd_b[:1], name
    assert decrypt(key, continuation[9:17], result[1:9]) == rnd_a[1:] + rnd_a[:1], name


if __name__ == "__main__":
    for session, selected_key in CASES.items():
        check(session, selected_key)
    print(f"{len(CASES)} complete 3DES handshakes verified")
