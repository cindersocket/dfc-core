"""Keep target common code independent of hosted formatting support."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMON_C = ROOT / "src" / "dfc_common.c"
COMMON_H = ROOT / "src" / "dfc_common.h"
CORE_SOURCES = tuple((ROOT / "src").glob("*.c"))
STDIO_SYMBOLS = {
    "fprintf",
    "fwrite",
    "printf",
    "putchar",
    "puts",
    "snprintf",
    "sprintf",
    "vfprintf",
    "vprintf",
    "vsnprintf",
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(message)


def symbols(path: Path, *flags: str) -> set[str]:
    output = subprocess.run(
        [os.environ.get("NM", "nm"), *flags, str(path)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return {line.split()[-1].lstrip("_") for line in output.splitlines() if line.split()}


def main() -> None:
    source = COMMON_C.read_text(encoding="utf-8")
    header = COMMON_H.read_text(encoding="utf-8")

    require("#include <stdio.h>" not in source, "dfc_common.c includes hosted stdio")
    require("dfc_log_buffer" not in source, "dfc_common.c defines dfc_log_buffer")
    require("dfc_log_buffer" not in header, "dfc_common.h declares dfc_log_buffer")
    require("DfcAuthParameters" not in header, "dfc_common.h exposes authentication state")
    combined_sources = "\n".join(path.read_text(encoding="utf-8") for path in CORE_SOURCES)
    for obsolete_helper in (
        "static uint8_t access_nibble(",
        "static void put_le32(",
        "static void write_uint32_le(",
    ):
        require(
            obsolete_helper not in combined_sources, f"obsolete helper remains: {obsolete_helper}"
        )

    with tempfile.TemporaryDirectory() as directory:
        obj = Path(directory) / "dfc_common.o"
        subprocess.run(
            [
                os.environ.get("CC", "cc"),
                "-std=c11",
                "-DDFC_BUILD_ROLE=DFC_ROLE_TARGET",
                "-I",
                str(ROOT / "src"),
                "-I",
                str(ROOT / "port"),
                "-c",
                str(COMMON_C),
                "-o",
                str(obj),
            ],
            check=True,
        )
        hosted_symbols = symbols(obj, "-u") & STDIO_SYMBOLS
        require(
            not hosted_symbols, f"target common code uses hosted symbols: {sorted(hosted_symbols)}"
        )
        require(
            "dfc_log_buffer" not in symbols(obj, "-g"),
            "target common object exports dfc_log_buffer",
        )


if __name__ == "__main__":
    main()
