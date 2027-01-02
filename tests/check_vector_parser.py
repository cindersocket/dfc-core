"""Exercise malformed vector grammar through the native runner."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

HEADER = """name: parser regression
origin: synthetic
source: tests/check_vector_parser.py
uid: 04A1B2C3D4E5F6
picc-key-settings-1: 0F
picc-key-settings-2: 01
picc-auth-mode: D40
picc-key-len: 16

scan
"""

SANITIZER_MARKERS = (
    "AddressSanitizer",
    "LeakSanitizer",
    "UndefinedBehaviorSanitizer",
    "runtime error:",
)


def assert_clean_diagnostics(name: str, result: subprocess.CompletedProcess[str]) -> None:
    diagnostics = result.stdout + result.stderr
    for marker in SANITIZER_MARKERS:
        if marker in diagnostics:
            raise AssertionError(f"{name}: sanitizer diagnostic: {marker}")


def run(runner: Path, directory: Path, name: str, body: str, *, succeeds: bool = False) -> None:
    run_card(runner, directory, name, HEADER + body, succeeds)


def run_card(runner: Path, directory: Path, name: str, text: str, succeeds: bool) -> None:
    path = directory / f"{name}.vec"
    path.write_text(text + "\n", encoding="utf-8")
    result = subprocess.run([runner, path], capture_output=True, text=True, check=False)
    assert_clean_diagnostics(name, result)
    if result.returncode < 0:
        raise AssertionError(f"{name}: runner terminated by signal {-result.returncode}")
    expected = 0 if succeeds else 1
    if result.returncode != expected:
        raise AssertionError(
            f"{name}: expected exit {expected}, got {result.returncode}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    summary = "1 of 1 vectors passed" if succeeds else "0 of 1 vectors passed"
    if summary not in result.stdout:
        raise AssertionError(f"{name}: runner did not report {summary!r}")


# The proximity check of v7/hardware/..._pm3_ridvc_open80_reverse_1. The key is zero.
PROXIMITY_CARD = """name: implied random
origin: synthetic
source: tests/check_vector_parser.py
uid: 040C6F32A02290
picc-generation: EV3
picc-storage: 8192
picc-key-settings-1: 0F
picc-key-settings-2: 81
picc-auth-mode: AES
picc-key-len: 16
picc-proximity-option: 01
picc-proximity-published-response-time: 0320
picc-proximity-bitrate: 00
picc-proximity-key: 00000000000000000000000000000000
"""
UNSELECTED = """vc-iid: D2760000850100
vc-info: 04
vc-capabilities: 000C
vc-uid: 040C6F32A02290
vc-select-mac-key: 00000000000000000000000000000000
vc-select-enc-key: 00000000000000000000000000000000
vc-auth-mandatory: 1
"""
PROXIMITY_ROUND = """exchange native-apdu 90F0000000 => 010320009190
exchange native-apdu 90F200000908000102030405060700 => C5701269DCD3377F9190
"""
VERIFY = "exchange native-apdu 90FD000008C7D079452A13A52D00 => "
CARD_MAC = "0167E95F97CBCBA09190"
CARD_RANDOM = "EB8B4CD85C8260569190"


def check_implied_random(runner: Path, directory: Path) -> None:
    """The runner supplies only a random that a wrong answer cannot hide behind."""
    drawn = "scan\ninject-random C5701269DCD3377F\n" + PROXIMITY_ROUND + VERIFY
    cases = {
        # A challenge is the reply itself.
        "challenge": (
            "scan\nrandom-source finite\nexchange iso-apdu 0084000008 => E135835803F822C19000",
            True,
        ),
        # No round follows, so the card's random never reaches the wire.
        "prepare-alone": (
            "scan\nrandom-source finite\nexchange native-apdu 90F0000000 => 010320009190",
            True,
        ),
        # A round would show it, and then it has to be in the vector.
        "prepare-then-round": ("scan\nrandom-source finite\n" + PROXIMITY_ROUND, False),
    }
    for name, (body, succeeds) in cases.items():
        run_card(runner, directory, name, PROXIMITY_CARD + "\n" + body, succeeds)
    # A recording may frame only some blocks of an activation that it opened without RATS.
    select = "exchange native-apdu 905A00000300000000 => 9100\n"
    for name, count, number in (("frame-after-one", 1, 3), ("frame-after-two", 2, 2)):
        frame = f"frame-exchange 0{number}905A00000300000000 => 0{number}9100"
        run_card(
            runner, directory, name, PROXIMITY_CARD + "\nscan\n" + select * count + frame, True
        )
    run_card(
        runner,
        directory,
        "frame-without-activation",
        PROXIMITY_CARD + "\nscan\nframe-exchange 02905A00000300000000 => 029100",
        False,
    )
    # A card that was not selected answers a right proximity MAC with random octets.
    run_card(
        runner,
        directory,
        "unselected",
        PROXIMITY_CARD + UNSELECTED + "\n" + drawn + CARD_RANDOM,
        True,
    )
    run_card(
        runner,
        directory,
        "unselected-real-mac",
        PROXIMITY_CARD + UNSELECTED + "\n" + drawn + CARD_MAC,
        False,
    )
    run_card(
        runner, directory, "selected-random", PROXIMITY_CARD + "\n" + drawn + CARD_RANDOM, False
    )


def check_cut_points(runner: Path, directory: Path) -> None:
    """A wrong cut file fails the export, whatever it would leave out."""
    vectors = directory / "vectors"
    vectors.mkdir()
    vector = vectors / "cut.vec"
    vector.write_bytes((HEADER + "field-off\nscan\nfield-off\n").encode())
    checksum = f"{zlib.crc32(vector.read_bytes()):08X}"
    lines = len(vector.read_text(encoding="utf-8").splitlines())
    last = f"{lines - 1}-{lines}"
    cases = {
        "good": (f"# note\n\nvector cut.vec {checksum}\ncut {last}\n", True),
        "good-crlf": (f"vector cut.vec {checksum}\r\n\r\ncut {last}\r\n", True),
        "all": (f"vector cut.vec {checksum}\ncut all\n", True),
        "other-vector": ("vector other.vec 00000000\ncut all\n", True),
        "changed": (f"vector cut.vec 00000000\ncut {last}\n", False),
        "changed-all": ("vector cut.vec 00000000\ncut all\n", False),
        "past-end": (f"vector cut.vec {checksum}\ncut {lines}-999999\n", False),
        "backwards": (f"vector cut.vec {checksum}\ncut {lines}-{lines - 1}\n", False),
        "twice": (f"vector cut.vec {checksum}\ncut {last}\n" * 2, False),
        "no-checksum": (f"vector cut.vec\ncut {last}\n", False),
        "junk": (f"vector cut.vec {checksum} junk\ncut {last}\n", False),
        "unknown-line": ("keep 1-2\n", False),
    }
    for name, (text, succeeds) in cases.items():
        cuts = directory / f"{name}.txt"
        cuts.write_bytes(text.encode())
        plans = directory / f"plans-{name}"
        plans.mkdir()
        result = subprocess.run(
            [runner, "--export-plans", plans, "--cuts", cuts, vector],
            capture_output=True,
            text=True,
            check=False,
        )
        assert_clean_diagnostics(name, result)
        if (result.returncode == 0) != succeeds:
            raise AssertionError(f"cut file {name}: exit {result.returncode}\n{result.stderr}")
        if not succeeds and list(plans.iterdir()):
            raise AssertionError(f"cut file {name}: a plan was written")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <vector-runner>", file=sys.stderr)
        return 2
    runner = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        check_cut_points(runner, directory)
        retained = directory / "retained.vec"
        retained.write_text("replayable: false\n" + HEADER + "status 906A000000 => FF\n")
        for flags, expected, summary in (
            ([], 0, "1 skipped"),
            (["--include-nonreplayable"], 1, "retained.vec FAIL"),
        ):
            result = subprocess.run(
                [runner, *flags, retained], capture_output=True, text=True, check=False
            )
            assert_clean_diagnostics("retained", result)
            normalized = " ".join(result.stdout.split())
            if result.returncode != expected or summary not in normalized:
                raise AssertionError(f"retained vector {flags}: {result.stdout} {result.stderr}")
        false_program = shutil.which("false")
        if false_program:
            try:
                run(Path(false_program), directory, "reject-non-runner", "field-off")
            except AssertionError:
                pass
            else:
                raise AssertionError("parser harness accepted /usr/bin/false")
        diagnostic = subprocess.CompletedProcess(
            [runner], 1, "", "ERROR: AddressSanitizer: synthetic self-test"
        )
        try:
            assert_clean_diagnostics("sanitizer-self-test", diagnostic)
        except AssertionError:
            pass
        else:
            raise AssertionError("parser harness accepted a sanitizer diagnostic")
        run(
            runner,
            directory,
            "exact-end-tolerance",
            "exchange native-apdu 9060000000 => 0401010100160591AF tolerance 7+2 0",
            succeeds=True,
        )
        run(
            runner,
            directory,
            "ignored-s-block",
            "frame-exchange E080 => 0565810280\n"
            "frame-exchange 1200A4 => A2\n"
            "expect-error protocol-error frame-exchange F201\n"
            "frame-exchange 13040007D276 => A3\n"
            "frame-exchange 020000850100 => 029000",
            succeeds=True,
        )
        malformed = {
            "overflow-tolerance": (
                "exchange native-apdu 9060000000 => 0401010100160591AF "
                "tolerance 18446744073709551615+1 0"
            ),
            "overflow-tolerance-delta": (
                "exchange native-apdu 9060000000 => 0401010100160591AF "
                "tolerance 7+2 18446744073709551616"
            ),
            "unseparated-tolerances": (
                "exchange native-apdu 9060000000 => 0401010100160591AF "
                "tolerance 7+1 0tolerance 8+1 0"
            ),
            "unseparated-first-tolerance": (
                "exchange native-apdu 9060000000 => 0401010100160591AFtolerance 7+1 0"
            ),
            "past-end-tolerance": (
                "exchange native-apdu 9060000000 => 0401010100160591AF tolerance 8+2 0"
            ),
            "overlapping-tolerance": (
                "exchange native-apdu 9060000000 => 0401010100160591AF "
                "tolerance 1+2 0 tolerance 2+1 0"
            ),
            "wildcard-tolerance": (
                "exchange native-apdu 9060000000 => 04010101001605??AF tolerance 7+1 0"
            ),
            "signed-command-byte": "status -1 => 00",
            "wildcard-command-byte": "exchange native-apdu ?? => 9100",
            "wildcard-random-byte": "inject-random ??",
            "numeric-trailing-junk": "advance-time 1junk",
            "scan-extra": "scan junk",
            "field-off-extra": "field-off junk",
            "clear-dirty-extra": "clear-dirty junk",
            "advance-time-extra": "advance-time 1 junk",
            "assert-trailing-junk": "assert credential.num_apps = 0junk",
            "assert-extra": "assert credential.num_apps = 0 junk",
            "set-model-extra": "set-model credential.model_status = 0 junk",
            "indexed-path-junk": "assert apps[0junk].aid = 000000",
            "indexed-leaf-junk": "assert apps[0].keys[0]junk = 00000000000000000000000000000000",
            "roll-index-sign": "roll-model-key-set -1 0",
            "roll-index-extra": "roll-model-key-set 0 0 junk",
            "protocol-error-exchange": (
                "expect-error protocol-error exchange native-apdu 9060000000"
            ),
            "protocol-error-extra": ("expect-error protocol-error frame-exchange 1200A4 junk"),
        }
        check_implied_random(runner, directory)

        for name, body in malformed.items():
            run(runner, directory, name, body)

        bad_header = directory / "signed-header-byte.vec"
        bad_header.write_text(
            HEADER.replace("picc-key-settings-1: 0F", "picc-key-settings-1: -1") + "field-off\n",
            encoding="utf-8",
        )
        result = subprocess.run([runner, bad_header], capture_output=True, text=True, check=False)
        assert_clean_diagnostics("signed-header-byte", result)
        if result.returncode != 1:
            raise AssertionError(f"signed header byte: expected exit 1, got {result.returncode}")

        long_path = directory / "overlong-line.vec"
        long_path.write_text(HEADER + ("A" * 4096) + "\nfield-off\n", encoding="utf-8")
        result = subprocess.run([runner, long_path], capture_output=True, text=True, check=False)
        assert_clean_diagnostics("overlong-line", result)
        if result.returncode != 1:
            raise AssertionError(f"overlong line: expected exit 1, got {result.returncode}")

        compile_input = directory / "overlong-header.vec"
        compile_input.write_text("name: " + ("A" * 4096) + "\n", encoding="utf-8")
        compiled_path = directory / "overlong-header.dfcb"
        result = subprocess.run(
            [runner, "--compile-dfcb", compile_input, compiled_path],
            capture_output=True,
            text=True,
            check=False,
        )
        assert_clean_diagnostics("overlong-compile-input", result)
        if result.returncode != 1 or compiled_path.exists():
            raise AssertionError(
                "overlong compile input: expected exit 1 without an output file, "
                f"got {result.returncode}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
