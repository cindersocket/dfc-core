"""Require CMake and the native test build to compile every core C source."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def problems(cmake: str, makefile: str, source_names: set[str]) -> list[str]:
    block_match = re.search(
        r"set\(DFC_CORE_SOURCES\s+(.*?)\)\s*\n\nset\(DFC_DEFINITIONS",
        cmake,
        re.DOTALL,
    )
    if block_match is None:
        return ["CMake DFC_CORE_SOURCES block is missing"]

    listed = set(re.findall(r"src/([A-Za-z0-9_]+\.c)", block_match.group(1)))
    for append in re.findall(r"list\(APPEND DFC_CORE_SOURCES\s+([^)]*)\)", cmake, re.DOTALL):
        listed.update(re.findall(r"src/([A-Za-z0-9_]+\.c)", append))

    failures = []
    missing = sorted(source_names - listed)
    stale = sorted(listed - source_names)
    if missing:
        failures.append("CMake misses core sources: " + ", ".join(missing))
    if stale:
        failures.append("CMake lists absent core sources: " + ", ".join(stale))
    if "CORE_SRC := $(wildcard $(CORE)/*.c)" not in makefile:
        failures.append("native tests no longer consume the complete core source directory")
    return failures


def main() -> None:
    failures = problems(
        (ROOT / "CMakeLists.txt").read_text(encoding="utf-8"),
        (ROOT / "tests/Makefile").read_text(encoding="utf-8"),
        {path.name for path in (ROOT / "src").glob("*.c")},
    )
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main()
