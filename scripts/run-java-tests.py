#!/usr/bin/env python3
"""Discover and run every standalone Java test entry point."""

from __future__ import annotations

import argparse
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST_ROOT = ROOT / "tests/java"
MAIN = re.compile(r"public\s+static\s+void\s+main\s*\(")
PACKAGE = re.compile(r"^package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;", re.MULTILINE)


@dataclass(frozen=True)
class Invocation:
    library: str | None = None
    arguments: tuple[str, ...] = ()


SPECIAL_INVOCATIONS = {
    "DfcAdvancedApiTest": (Invocation("native"),),
    "DfcCredentialModelTest": (
        Invocation("native", ("examples/credentials", "tests/replay-plans")),
    ),
    "DfcJniNarrowingTest": (Invocation("native", ("examples/credentials/v8-minimal.dfc",)),),
    "DfcJniReplayRandomTest": (Invocation("native", ("examples/credentials/v8-minimal.dfc",)),),
    "DfcJniHandleConcurrencyTest": (
        Invocation("native", ("examples/credentials/v8-minimal.dfc",)),
    ),
    "DfcJniSmokeTest": (
        Invocation(
            "native",
            (
                "examples/credentials/v8-minimal.dfc",
                "examples/credentials/v8-maximal.dfc",
            ),
        ),
    ),
    "DfcLayoutCompatibilityTest": (
        Invocation(),
        Invocation("mismatch", ("native",)),
    ),
    "DfcMifareTest": (Invocation("native"),),
    "DfcProductionDataTest": (Invocation("native"),),
    "DfcReaderHeaderBoundsTest": (Invocation("native", ("examples/credentials/v8-minimal.dfc",)),),
    "DfcReplayPlanTest": (Invocation("native", ("tests/replay-plans",)),),
}


def discover_tests(
    test_root: Path = TEST_ROOT,
    special_invocations: dict[str, tuple[Invocation, ...]] = SPECIAL_INVOCATIONS,
) -> dict[str, str]:
    discovered: dict[str, str] = {}
    for source in sorted(test_root.glob("*Test.java")):
        text = source.read_text(encoding="utf-8")
        if MAIN.search(text) is None:
            raise ValueError(f"{source.relative_to(ROOT)} has no main entry point")
        package = PACKAGE.search(text)
        class_name = source.stem
        qualified_name = f"{package.group(1)}.{class_name}" if package else class_name
        discovered[class_name] = qualified_name
    unknown = set(special_invocations) - set(discovered)
    if unknown:
        raise ValueError(f"special Java test entries have no source: {sorted(unknown)}")
    return discovered


def run_tests(classes: Path, native: Path, mismatch_native: Path) -> None:
    for class_name, qualified_name in discover_tests().items():
        invocations = SPECIAL_INVOCATIONS.get(class_name, (Invocation(),))
        for invocation in invocations:
            command = ["java", "-Xcheck:jni"]
            if invocation.library == "native":
                command.append(f"-Djava.library.path={native}")
            elif invocation.library == "mismatch":
                command.append(f"-Djava.library.path={mismatch_native}")
            command.extend(("-cp", str(classes), qualified_name, *invocation.arguments))
            subprocess.run(command, cwd=ROOT, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--classes", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--mismatch-native", type=Path, required=True)
    args = parser.parse_args()
    run_tests(args.classes.resolve(), args.native.resolve(), args.mismatch_native.resolve())


if __name__ == "__main__":
    main()
