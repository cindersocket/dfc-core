#!/usr/bin/env python3
"""Find the parts of the DESFire vectors that the language bindings need not replay.

A vector is split where the card is activated. Every step shows a behavior: the card
generation, the command, its status and the branches of the core it went through. The cuts
keep every behavior of the corpus in at least one replay plan, and the shortened plans still
have to match the card octet for octet. The C runner always replays the whole vectors.

    uv run --no-project --python 3.12 --with pytest scripts/find-cut-points.py

builds what it needs in build-cuts/ from tiny-crypto-c (--tiny-crypto), writes
tests/vectors/desfire/cut-points.txt and regenerates the replay plans. Run it after adding a long vector.
With --check it writes nothing and fails when the committed plans miss a behavior.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import textwrap
import zlib
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
VECTORS = TESTS / "vectors" / "desfire"
CUTS = VECTORS / "cut-points.txt"
BUILD = ROOT / "build-cuts"
LIBRARY = BUILD / "library" / ("libdfc.dylib" if sys.platform == "darwin" else "libdfc.so")
# Shorter vectors are always replayed whole.
SHORT = 60
HEADER = """\
# Parts of the vectors that the replay plans leave out, because other parts or other
# vectors show the same. Written by scripts/find-cut-points.py, do not edit. The numbers
# are lines, and a vector's name is followed by the CRC-32 of the file they belong to.
# The C runner ignores this file and replays everything.
"""

# Activations that are kept although their branches are covered elsewhere. In these the
# values decide, not the branches: mutation tests of the core found bugs that only they show.
PINNED = {
    "v7/hardware/hardware_genuine_ev1_2k_command_lengths.vec": [(623, 625)],
    "v7/hardware/hardware_genuine_ev1_2k_iso_writes.vec": [(578, 582)],
    "v7/hardware/hardware_genuine_ev1_2k_protected_transfers.vec": [(4684, 4690), (4738, 4744)],
    "v7/hardware/hardware_genuine_ev1_2k_values.vec": [(979, 1110)],
}

Behavior = tuple[str, ...]


def load_plan_tests() -> ModuleType:
    """The Python binding's own plan reader, so that there is only one."""
    sys.path.insert(0, str(ROOT / "bindings" / "python" / "src"))
    path = ROOT / "bindings" / "python" / "tests" / "test_replay_plans.py"
    spec = importlib.util.spec_from_file_location("test_replay_plans", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def build(tiny_crypto: Path) -> None:
    BUILD.mkdir(exist_ok=True)
    edges = BUILD / "edge_coverage.o"
    compiler = os.environ.get("CC", "clang")
    subprocess.run(
        [compiler, "-O2", "-fPIC", "-c", str(TESTS / "edge_coverage.c"), "-o", str(edges)],
        check=True,
    )
    exports = "-Wl,-exported_symbol,_dfc_*" if sys.platform == "darwin" else ""
    subprocess.run(
        [
            "cmake",
            *("-S", str(ROOT), "-B", str(LIBRARY.parent)),
            f"-DCMAKE_C_COMPILER={compiler}",
            "-DCMAKE_BUILD_TYPE=Release",
            # A program cannot link without the coverage callbacks, so do not try one.
            "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
            "-DCMAKE_C_FLAGS=-fsanitize-coverage=trace-pc-guard",
            f"-DCMAKE_SHARED_LINKER_FLAGS={edges} {exports}",
            *("-DDFC_BUILD_SHARED=ON", "-DDFC_BUILD_TESTS=OFF", "-DDFC_HOST_CAPACITY=ON"),
            *("-DDFC_PROFILE=full_ev3", "-DDFC_ROLE=simulator", "-DDFC_CRYPTO=tiny"),
            f"-DDFC_TINY_CRYPTO_DIR={tiny_crypto}",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    subprocess.run(
        ["cmake", "--build", str(LIBRARY.parent), "--parallel"],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def split(steps: list[list[str]]) -> list[list[int]]:
    """Step numbers of each activation. What prepares a scan belongs to it."""
    blocks: list[list[int]] = [[]]
    for number, step in enumerate(steps):
        if step[0] == "scan":
            before: list[int] = []
            while blocks[-1] and steps[blocks[-1][-1]][0] in {"random-inject", "field-off"}:
                before.insert(0, blocks[-1].pop())
            blocks.append(before)
        blocks[-1].append(number)
    return [block for block in blocks if block]


def behavior(step: list[str], generation: str, answer: bytes, edges: int) -> Behavior:
    operation, *values = step
    command = ""
    status = answer[-2:].hex()
    if operation == "exchange":
        raw = values[0]
        if raw.startswith("90"):
            # Wrapped native DESFire APDU: identified by CLA+INS, trailing SW1 SW2.
            command = raw[:4]
        elif raw.startswith("00"):
            # ISO 7816 APDU: identified by CLA+INS+P1+P2, trailing SW1 SW2.
            command = raw[:8]
        else:
            # Unwrapped native DESFire command: identified by INS, leading status octet.
            command = raw[:2]
            status = answer[:1].hex()
    elif operation == "frame":
        command = values[0][:8]
        if len(answer) >= 2 and answer[-2] not in (0x67, 0x69, 0x6A, 0x6C, 0x6D, 0x90, 0x91):
            status = answer[:2].hex()
    elif operation == "error":
        command = ":".join(values[:2])
        status = values[2][:4] if len(values) > 2 else ""
    return (generation, operation, command, status, f"{edges:x}")


class Player:
    """Replays chosen steps of one plan on the instrumented core."""

    def __init__(self, path: Path) -> None:
        self.tests = load_plan_tests()
        self.plan = self.tests.parse_plan(path)
        self.blocks = split(self.plan.steps)
        self.edges = ctypes.CDLL(str(LIBRARY))
        self.edges.dfc_edges_hash.restype = ctypes.c_uint64
        found = re.search(r"8001(0[123])8102", self.plan.credential.hex())
        self.generation = found[1] if found else "?"

    def replay(self, blocks: list[int]) -> list[set[Behavior]] | None:
        """What each block shows, or None when the card would have answered differently."""
        queue = bytearray()

        def draw(count: int) -> bytes:
            if len(queue) < count:
                raise ValueError("replay random queue exhausted")
            taken = bytes(queue[:count])
            del queue[:count]
            return taken

        shown: list[set[Behavior]] = []
        core = sys.modules["dfc_core"]
        credential = core.Credential.decode(self.plan.credential)
        activation: Any = None
        with core.VirtualPicc(credential, draw if self.plan.finite_random else None) as picc:
            for block in blocks:
                shown.append(set())
                for number in self.blocks[block]:
                    step = self.plan.steps[number]
                    operation, *values = step
                    answer = b""
                    self.edges.dfc_edges_reset()
                    if operation == "scan":
                        activation = picc.activate()
                    elif operation == "field-off":
                        picc.field_off()
                    elif operation == "clear-dirty":
                        picc.mark_persisted()
                    elif operation == "advance-time":
                        picc.advance_time(int(values[0]))
                    elif operation == "random-clear":
                        queue.clear()
                    elif operation == "random-inject":
                        queue += self.tests.parse_hex(values[0])
                    elif operation in {"exchange", "frame"}:
                        send = picc.exchange if operation == "exchange" else picc.frame_exchange
                        try:
                            answer = send(self.tests.parse_hex(values[0]))
                        except core.DfcError:
                            return None
                        if not self.tests.matches(answer, values[1], values[2:]):
                            return None
                    elif operation == "error":
                        payload = self.tests.parse_hex(values[2]) if len(values) > 2 else b""
                        error = self.tests.attempt(picc, values[1], payload)
                        wanted = values[0] == "random-source"
                        if error is None or isinstance(error, core.RandomSourceError) != wanted:
                            return None
                    elif not self.holds(picc, activation, *values):
                        return None
                    if operation not in {"clear-dirty", "random-clear", "random-inject"}:
                        edges = self.edges.dfc_edges_hash()
                        shown[-1].add(behavior(step, self.generation, answer, edges))
        return shown

    @staticmethod
    def holds(picc: Any, activation: Any, path: str, wanted: str) -> bool:
        if path == "credential.dirty":
            return bool(int(picc.snapshot().dirty) == int(wanted))
        if path == "activation.uid_len":
            return len(activation.uid) == int(wanted)
        if path.startswith("activation."):
            actual = getattr(activation, path.removeprefix("activation."))
            value = bytes.fromhex(wanted) if isinstance(actual, bytes) else int(wanted, 0)
            return bool(actual == value)
        return True


def examine(path: Path) -> tuple[Path, int, list[set[Behavior]]]:
    player = Player(path)
    if player.plan.skip is not None:
        return path, 0, []
    shown = player.replay(list(range(len(player.blocks))))
    if shown is None:
        raise SystemExit(f"{path.name}: does not replay whole")
    return path, len(player.plan.steps), shown


def shorten(
    path: Path, needed: set[Behavior], shown: list[set[Behavior]], pinned: set[int]
) -> list[int]:
    """Drops ever smaller runs of blocks as long as the rest replays and shows what is needed."""
    if not needed and not pinned:
        return []
    player = Player(path)
    keep = list(range(len(player.blocks)))
    size = max(1, len(keep) // 2)
    while size > 0:
        end = len(keep)
        while end > 0:
            start = max(0, end - size)
            rest = keep[:start] + keep[end:]
            left: set[Behavior] = set().union(*(shown[block] for block in rest))
            if needed <= left and pinned <= set(rest):
                actual = player.replay(rest)
                if actual is not None and needed <= set().union(*actual):
                    keep = rest
            end = start
        size //= 2
    return keep


IMPLIED = {
    "scan": "scan",
    "random-inject": "inject-random",
    "random-clear": "random-source",
}


def stops() -> dict[str, list[tuple[int, int]]]:
    """By vector name, the first line that a plan leaves out and the one it goes on with."""
    found: dict[str, list[tuple[int, int]]] = {}
    for line in (VECTORS / "replay-notes.txt").read_text().splitlines():
        match = re.match(r"stops \S*?([^/\s]+) (\d+) (?:resume (\d+))?", line)
        if match:
            end = int(match[3]) if match[3] else sys.maxsize
            found.setdefault(match[1], []).append((int(match[2]), end))
    return found


STOPS = stops()


def added(step: list[str], words: list[str]) -> bool:
    """Whether the runner put this step before the one of the line."""
    if step[0] in IMPLIED:
        return words[0] != IMPLIED[step[0]]
    if step[0] != "frame" or words[0] != "frame-exchange":
        return False
    return step[1] != "".join(words[1 : words.index("=>")]).upper()


def plan_name(vector: Path) -> str:
    return "-".join(vector.relative_to(VECTORS).with_suffix("").parts) + ".plan"


def block_lines(vector: Path, plan: Path) -> list[tuple[int, int]]:
    """The first and last line of each activation of the vector."""
    steps = load_plan_tests().parse_plan(plan).steps
    line_of: list[int] = []
    header = True
    for number, text in enumerate(vector.read_text().splitlines(), 1):
        words = text.split()
        if not words or words[0].startswith("#"):
            continue
        if header and words[0].endswith(":"):
            continue
        header = False
        # The replay notes leave these lines out.
        if any(first <= number < end for first, end in STOPS.get(vector.name, [])):
            continue
        # The runner scans and opens the block layer by itself where a recording does not,
        # and injects what the notes or the recorded answer say about the random.
        while added(steps[len(line_of)], words):
            line_of.append(number)
        line_of.append(number)
    if len(line_of) != len(steps):
        raise SystemExit(f"{vector}: {len(line_of)} steps in its lines, {len(steps)} in its plan")
    return [(line_of[block[0]], line_of[block[-1]]) for block in split(steps)]


def pinned_blocks(vector: Path, plan: Path) -> set[int]:
    ranges = PINNED.get(vector.relative_to(VECTORS).as_posix(), [])
    if not ranges:
        return set()
    lines = block_lines(vector, plan)
    found = {
        index
        for index, (first, last) in enumerate(lines)
        if any(first <= end and last >= start for start, end in ranges)
    }
    if len(found) < len(ranges):
        raise SystemExit(f"{vector}: pinned lines hold no activation")
    return found


def cut_lines(vector: Path, plan: Path, keep: list[int]) -> list[tuple[int, int]]:
    """The line ranges of the vector that hold the blocks not kept."""
    cuts: list[tuple[int, int]] = []
    kept = set(keep)
    for index, (first, last) in enumerate(block_lines(vector, plan)):
        if index in kept:
            continue
        if cuts and index - 1 not in kept:
            cuts[-1] = (cuts[-1][0], last)
        else:
            cuts.append((first, last))
    return cuts


def export(*options: str) -> None:
    subprocess.run(
        ["make", "-C", str(TESTS), "replay-plans", *options], check=True, stdout=subprocess.DEVNULL
    )


def check(pool: ProcessPoolExecutor, seen: set[Behavior]) -> int:
    """Whether the committed plans still show every behavior of the whole ones."""
    left: set[Behavior] = set()
    for _, _, shown in pool.map(examine, sorted((TESTS / "replay-plans").glob("*.plan"))):
        left = left.union(*shown)
    missing = sorted(seen - left)
    for behavior_ in missing[:10]:
        print("no replay plan shows", *behavior_)
    print(f"{len(seen)} behaviors, {len(missing)} missing from the replay plans")
    return 1 if missing else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    default = os.environ.get("TINY_CRYPTO_DIR", str(ROOT / "third_party" / "tiny-crypto-c"))
    parser.add_argument("--tiny-crypto", type=Path, default=Path(default))
    parser.add_argument("--check", action="store_true", help="only check the committed plans")
    options = parser.parse_args()
    crypto = options.tiny_crypto.resolve()
    build(crypto)
    os.environ["DFC_LIBRARY_PATH"] = str(LIBRARY)
    backend = ("CRYPTO_BACKEND=tiny", f"TINY_CRYPTO_DIR={crypto}")
    whole = BUILD / "whole-plans"
    shutil.rmtree(whole, ignore_errors=True)
    export(*backend, f"PLAN_DIR={whole}", "CUT_POINTS=/dev/null")

    vectors = {plan_name(path): path for path in VECTORS.glob("v[0-9]/**/*.vec")}
    with ProcessPoolExecutor() as pool:
        results = list(pool.map(examine, sorted(whole.glob("*.plan")), chunksize=4))
        results.sort(key=lambda result: (result[1], result[0].name))
        if options.check:
            return check(pool, set().union(*(block for result in results for block in result[2])))
        seen: set[Behavior] = set()
        jobs = []
        for path, steps, shown in results:
            own: set[Behavior] = set().union(*shown)
            if steps >= SHORT:
                pinned = pinned_blocks(vectors[path.name], path)
                jobs.append((path, own - seen, shown, pinned))
            seen |= own
        kept = dict(zip([job[0] for job in jobs], pool.map(shorten, *zip(*jobs)), strict=True))

    lines = [HEADER]
    for path, keep in sorted(kept.items()):
        vector = vectors[path.name]
        ranges = cut_lines(vector, path, keep) if keep else []
        if keep and not ranges:
            continue
        name = vector.relative_to(VECTORS).as_posix()
        checksum = zlib.crc32(vector.read_bytes().replace(b"\r", b""))
        lines.append(f"\nvector {name} {checksum:08X}\n")
        text = " ".join(f"{first}-{last}" for first, last in ranges) if keep else "all"
        lines += [f"cut {part}\n" for part in textwrap.wrap(text, 90)]
    CUTS.write_text("".join(lines))
    export(*backend)
    plans = sorted((TESTS / "replay-plans").glob("*.plan"))
    left = sum(path.read_text().count("\nstep ") for path in plans)
    print(
        f"{len(seen)} behaviors, {sum(result[1] for result in results)} steps cut to {left} "
        f"in {len(plans)} plans, digest {hashlib.sha256(CUTS.read_bytes()).hexdigest()[:16]}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
