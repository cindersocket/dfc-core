"""Offline reference check for Ultralight AES UID/signature pairs using OpenSSL."""

import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).parent / "vectors/ultralight-aes"


def integer(raw):
    value = raw.lstrip(b"\x00") or b"\x00"
    if value[0] & 128:
        value = b"\x00" + value
    return bytes([2, len(value)]) + value


def signature_der(raw):
    if len(raw) != 48:
        raise ValueError("Expected a 48-byte READ_SIG payload")
    pair = integer(raw[:24]) + integer(raw[24:])
    return bytes([0x30, len(pair)]) + pair


def verify(folder, point, uid, signature):
    # SubjectPublicKeyInfo for id-ecPublicKey and prime192v1.
    header = bytes.fromhex("3049301306072A8648CE3D020106082A8648CE3D030101033200")
    (folder / "point").write_bytes(header + bytes.fromhex(point))
    (folder / "uid").write_bytes(bytes.fromhex(uid))
    (folder / "signature").write_bytes(signature_der(signature))
    result = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            "point",
            "-in",
            "uid",
            "-sigfile",
            "signature",
        ],
        check=False,
        cwd=folder,
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        return True
    if result.returncode == 1 and "Signature Verification Failure" in result.stdout:
        return False
    raise RuntimeError(result.stdout + result.stderr)


def main():
    data = json.loads((ROOT / "originality.json").read_text())
    cases = data["cases"]
    for case in cases:
        origin = case["origin"]
        if origin.endswith(".tsv"):
            rows = (ROOT / origin).read_text().splitlines()
            assert rows[-1].split()[-1][:-4] == case["signature"]
            assert case["uid"] in (ROOT / origin).with_name("README.md").read_text()
        elif origin.endswith(".json"):
            example = next(
                x
                for x in json.loads((ROOT / origin).read_text())["vectors"]
                if x["id"] == "aes-originality-signature"
            )
            assert all(case[k] == example[k] for k in ("uid", "signature"))
        else:
            assert origin == "operator-pm3-info"

    accepted = rejected = 0
    with TemporaryDirectory() as path:
        for name, key in data["public_keys"].items():
            for case in cases:
                raw = bytes.fromhex(case["signature"])
                for subject in cases:
                    expected = case == subject and name == case["valid_key"]
                    actual = verify(Path(path), key["point"], subject["uid"], raw)
                    assert actual == expected, (name, subject["uid"], case["uid"])
                    accepted += int(actual)
                    rejected += int(not actual)
                changed = raw[:-1] + bytes([raw[-1] ^ 1])
                if verify(Path(path), key["point"], case["uid"], changed):
                    raise ValueError("Changed signature accepted")
                rejected += 1
    assert (accepted, rejected) == (3, 21)
    print(f"{accepted} valid pairs, {rejected} negative cases rejected")


if __name__ == "__main__":
    main()
