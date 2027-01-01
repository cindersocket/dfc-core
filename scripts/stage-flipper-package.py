#!/usr/bin/env python3
# SPDX-FileCopyrightText: CinderSocket
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage the small source-only package used by Flipper applications."""

from __future__ import annotations

import argparse
import json
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_README = Path("ports/flipper/README.md")
PACKAGE_HELPER = Path("ports/flipper/dfc_core.fam")
TEXT_CODEC_SOURCES = ("src/dfc_text.c", "src/dfc_text_lines.c")
PORT_HEADERS = (Path("port/dfc_bytebuf.h"), Path("port/dfc_port.h"))
FLIPPER_CDEFINES = [
    ["DFC_FIRMWARE_BUILD", "1"],
    ["DFC_CRYPTO_BACKEND_TINY", "1"],
    ["DFC_BUILD_ROLE", "DFC_ROLE_TARGET"],
    ["DFC_BUILD_PROFILE", "DFC_PROFILE_FULL_EV3"],
    ["DFC_ENABLE_TEXT_CODEC", "1"],
    ["TC_ENABLE_AES", "1"],
    ["TC_AES_ENABLE_ECB", "1"],
    ["TC_AES_ENABLE_CBC", "1"],
    ["TC_AES_ENABLE_CTR", "0"],
    ["TC_AES_ENABLE_CMAC", "1"],
    ["TC_AES_SBOX_MODE", "TC_AES_SBOX_MODE_FAST"],
    ["TC_ENABLE_DES", "1"],
    ["TC_DES_ENABLE_ECB", "1"],
    ["TC_DES_ENABLE_CBC", "1"],
    ["TC_DES_ENABLE_CTR", "0"],
    ["TC_DES_ENABLE_CMAC", "1"],
    ["TC_DES_ENABLE_TDES", "1"],
    ["TC_DES_SBOX_MODE", "TC_DES_SBOX_MODE_FAST"],
    ["TC_ENABLE_AN10922", "1"],
    ["TC_AN10922_ENABLE_AES128", "1"],
    ["TC_AN10922_ENABLE_TDEA2", "1"],
    ["TC_AN10922_ENABLE_TDEA3", "1"],
    ["TC_ENABLE_CRC", "1"],
    ["TC_CRC_ENABLE_16", "1"],
    ["TC_CRC_ENABLE_32", "1"],
    ["TC_ENABLE_SHA256", "0"],
    ["TC_ENABLE_TLV", "1"],
    ["TC_TLV_READ_PROFILES", "1"],
    ["TC_TLV_HEADER_PROFILES", "1"],
    ["TC_TLV_CURSOR_PROFILES", "0"],
    ["TC_TLV_WALK_PROFILES", "0"],
    ["TC_TLV_TREE_PROFILES", "0"],
    ["TC_TLV_STREAM_PROFILES", "0"],
    ["TC_TLV_ENCODE_PROFILES", "0"],
]


def core_sources(root: Path = ROOT) -> list[str]:
    """Read the authoritative source list from CMake."""
    cmake = (root / "CMakeLists.txt").read_text(encoding="utf-8")
    match = re.search(
        r"set\(DFC_CORE_SOURCES\s+(.*?)\)\s*\n\nset\(DFC_DEFINITIONS",
        cmake,
        re.DOTALL,
    )
    if match is None:
        raise ValueError("CMake DFC_CORE_SOURCES block is missing")
    sources = re.findall(r"src/[A-Za-z0-9_]+\.c", match.group(1))
    for append in re.findall(r"list\(APPEND DFC_CORE_SOURCES\s+([^)]*)\)", cmake, re.DOTALL):
        sources.extend(re.findall(r"src/[A-Za-z0-9_]+\.c", append))
    if len(sources) != len(set(sources)) or not sources:
        raise ValueError("CMake DFC_CORE_SOURCES contains duplicates or is empty")
    if any(not (root / source).is_file() for source in sources):
        raise ValueError("CMake DFC_CORE_SOURCES names a missing file")
    return sources


def package_manifest(root: Path = ROOT) -> dict[str, object]:
    sources = core_sources(root)
    version = json.loads((root / "release-artifacts.json").read_text(encoding="utf-8"))["version"]
    text_sources = [source for source in sources if source in TEXT_CODEC_SOURCES]
    if len(text_sources) != len(TEXT_CODEC_SOURCES):
        raise ValueError("a text codec source is missing")
    return {
        "schema": 1,
        "version": version,
        "include_dirs": ["src", "port"],
        "core_sources": [source for source in sources if source not in text_sources],
        "text_codec_sources": text_sources,
        "cdefines": FLIPPER_CDEFINES,
    }


def _regular_file(root: Path, relative: Path) -> Path:
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"unexpected package path: {relative}")
    path = root
    for part in relative.parts:
        path /= part
        if path.is_symlink():
            raise ValueError(f"symlink in package path: {relative}")
    if not path.is_file():
        raise ValueError(f"missing package file: {relative}")
    return path


def stage(destination: Path, root: Path = ROOT) -> dict[str, object]:
    if destination.is_symlink():
        raise ValueError("destination must not be a symlink")
    destination = destination.resolve()
    root = root.resolve()
    if destination == root or root in destination.parents:
        raise ValueError("destination must be outside the source tree")
    if destination.exists() and any(destination.iterdir()):
        raise ValueError("destination must be absent or empty")

    manifest = package_manifest(root)
    destination.mkdir(parents=True, exist_ok=True)
    entries = {
        Path("LICENSE"),
        PACKAGE_README,
        PACKAGE_HELPER,
        *PORT_HEADERS,
        *(Path(name) for name in manifest["core_sources"] + manifest["text_codec_sources"]),
    }
    for folder in (root / "src",):
        for header in folder.rglob("*"):
            if (
                header.is_file()
                and not header.is_symlink()
                and header.suffix in {".h", ".hpp", ".inc"}
            ):
                entries.add(header.relative_to(root))
    for relative in sorted(entries):
        source = _regular_file(root, relative)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)

    (destination / "README.md").write_bytes((root / PACKAGE_README).read_bytes())
    (destination / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="an absent or empty output directory")
    args = parser.parse_args()
    manifest = stage(args.destination)
    print(
        f"Staged dfc-core Flipper {manifest['version']}: "
        f"{len(manifest['core_sources'])} core sources, "
        f"{len(manifest['text_codec_sources'])} text codec sources"
    )


if __name__ == "__main__":
    main()
