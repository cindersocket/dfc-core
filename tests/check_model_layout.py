#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 CinderSocket
"""Builds that declare DfcCredential differently must have different DFC_MODEL_LAYOUT values.

The builds are every switch and capacity the headers let a build override, each flipped from
several profiles. Their declarations are compared as the preprocessor leaves them, so a new
conditional field is noticed without anyone listing it here.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILES = ("MINIMAL_EV1", "FULL_EV1", "FULL_EV2", "FULL_EV3", "MINIMAL_EV3")
OVERRIDABLE = re.compile(r"^#ifndef (DFC_\w+)$", re.MULTILINE)
PROBE = """#include "dfc_model.h"
#include <stdio.h>
int main(void) {
    printf("%08lx\\n", (unsigned long)DFC_MODEL_LAYOUT);
    return 0;
}
"""


def declarations(preprocessed: str) -> str:
    """The type declarations that the project's own headers contribute."""
    own, keep = [], False
    for line in preprocessed.splitlines():
        marker = re.match(r'# \d+ "(.*)"', line)
        if marker:
            keep = Path(marker[1]).name.startswith("dfc")
        elif keep and line.strip():
            own.append(line.strip())
    text = " ".join(own)
    found = []
    for match in re.finditer(r"\b(?:typedef|struct|union|enum)\b", text):
        if found and match.start() < found[-1][1]:
            continue
        depth = 0
        for end in range(match.start(), len(text)):
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            # A semicolon outside braces ends it; a parenthesis first means a function.
            if depth == 0 and text[end] in ";(":
                break
        if text[end] == ";":
            found.append((match.start(), end + 1))
    return "\n".join(" ".join(text[start:end].split()) for start, end in found)


class Builds:
    def __init__(self, work: Path, source: Path, tiny: Path) -> None:
        self.work = work
        self.source = source
        self.options = ["-std=c11", f"-I{source}", f"-I{ROOT / 'port'}", f"-I{tiny / 'src'}"]
        self.compiler = os.environ.get("CC", "cc")
        (work / "probe.c").write_text(PROBE, encoding="utf-8")

    def build(self, item: tuple[int, dict[str, str]]) -> tuple[str, str] | None:
        """The layout value and the declarations, or nothing for a refused combination."""
        index, defines = item
        options = [*self.options, *(f"-D{name}={value}" for name, value in defines.items())]
        program = self.work / f"probe{index}"
        compiled = subprocess.run(
            [self.compiler, *options, str(self.work / "probe.c"), "-o", str(program)],
            capture_output=True,
            check=False,
        )
        if compiled.returncode != 0:
            return None
        value = subprocess.run([str(program)], capture_output=True, check=True, text=True)
        expanded = subprocess.run(
            [self.compiler, *options, "-E", str(self.work / "probe.c")],
            capture_output=True,
            check=True,
            text=True,
        )
        return value.stdout.strip(), declarations(expanded.stdout)


def variants(source: Path) -> list[dict[str, str]]:
    names = sorted(
        {
            name
            for header in source.glob("*.h")
            for name in OVERRIDABLE.findall(header.read_text(encoding="utf-8"))
            if name not in {"DFC_BUILD_PROFILE", "DFC_BUILD_ROLE"}
        }
    )
    result = []
    for profile in PROFILES:
        base = {"DFC_BUILD_PROFILE": f"DFC_PROFILE_{profile}"}
        result.append(base)
        result.append({**base, "DFC_BUILD_ROLE": "DFC_ROLE_TARGET"})
        for name in names:
            if name.startswith("DFC_ENABLE_"):
                values = ("0", "1")
            else:
                values = ("5", "13", "31", "64", "4096", "16384", "70000")
            result.extend({**base, name: value} for value in values)
    return result


def problems(source: Path, tiny: Path) -> list[str]:
    with tempfile.TemporaryDirectory() as temporary:
        builds = Builds(Path(temporary), source, tiny)
        all_variants = variants(source)
        with ThreadPoolExecutor(os.cpu_count() or 4) as pool:
            results = list(pool.map(builds.build, enumerate(all_variants)))
    seen: dict[str, tuple[str, dict[str, str]]] = {}
    failures = []
    for defines, result in zip(all_variants, results, strict=True):
        if result is None:
            # Some overrides are refused by the headers. A plain profile never is.
            if set(defines) <= {"DFC_BUILD_PROFILE", "DFC_BUILD_ROLE"}:
                failures.append(f"{defines} does not build")
            continue
        value, types = result
        if "DfcCredential;" not in types:
            return ["the DfcCredential declaration was not found"]
        other = seen.setdefault(value, (types, defines))
        if other[0] != types:
            changed = sorted(set(types.splitlines()) ^ set(other[0].splitlines()))
            failures.append(
                f"{defines} and {other[1]} share layout value {value}: {changed[0][:120]}"
            )
    built = sum(result is not None for result in results)
    if built < len(PROFILES) or len(seen) < 2:
        failures.append("too few builds to compare")
    return failures


def main() -> None:
    tiny = Path(os.environ.get("TINY_CRYPTO_DIR", ROOT / "dependencies/tiny-crypto-c")).resolve()
    failures = problems(ROOT / "src", tiny)
    if failures:
        raise SystemExit("\n".join(failures[:20]))


if __name__ == "__main__":
    main()
