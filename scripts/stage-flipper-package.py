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

# A plugin for each kind of card reads and writes `.dfcb` bytes. The text plugin
# turns text into those bytes and back for every card.
MIFARE_SOURCES = (
    "src/dfc_base.c",
    "src/dfc_challenge.c",
    "src/dfc_crypto.c",
    "src/dfc_crypto_disabled.c",
    "src/dfc_file.c",
    "src/dfc_mifare.c",
    "src/dfc_mifare_file.c",
    "src/dfc_tlv.c",
    "src/dfc_type_a.c",
    "src/dfc_type_a_reader.c",
)
# Each *_reader.c is empty until an app sets DFC_ENABLE_READER.
MIFARE_PLUGINS = {
    # An app emulates whatever card was saved, so these build the clones too.
    "classic": (
        ("CLASSIC", "MINI", "CLASSIC_CLONES", "GEN1A"),
        (),
        ("src/dfc_crypto1.c", "src/dfc_mfc.c", "src/dfc_mfc_reader.c"),
    ),
    "gen4": (
        ("GEN4",),
        ("DES",),
        (
            "src/dfc_crypto1.c",
            "src/dfc_gen4.c",
            "src/dfc_gen4_reader.c",
            "src/dfc_mfc.c",
            "src/dfc_mfc_reader.c",
        ),
    ),
    "ultralight": (
        ("ULTRALIGHT", "ULTRALIGHT_EV1", "ULTRALIGHT_CLONES"),
        (),
        ("src/dfc_mfu.c", "src/dfc_mfu_reader.c"),
    ),
    "ultralight_c": (
        ("ULTRALIGHT_C", "ULTRALIGHT_CLONES"),
        ("DES",),
        ("src/dfc_mfu.c", "src/dfc_mfu_reader.c"),
    ),
    "ultralight_aes": (("ULTRALIGHT_AES",), ("AES",), ("src/dfc_mfu.c", "src/dfc_mfu_reader.c")),
    "plus": (
        ("PLUS",),
        ("AES",),
        (
            "src/dfc_crypto1.c",
            "src/dfc_iso_dep_card.c",
            "src/dfc_iso_dep_reader.c",
            "src/dfc_mfc.c",
            "src/dfc_mfc_reader.c",
            "src/dfc_mfp.c",
            "src/dfc_mfp_reader.c",
            "src/dfc_mfp_session.c",
        ),
    ),
}
CIPHER_SOURCES = {
    "AES": ("src/aes_cmac.c", "src/dfc_aes_session.c"),
    "DES": ("src/des_cmac.c", "src/dfc_crypto_des_chain.c"),
}
TEXT_PLUGIN_SOURCES = (
    "src/dfc_base.c",
    "src/dfc_common.c",
    "src/dfc_credential.c",
    "src/dfc_der.c",
    "src/dfc_file.c",
    "src/dfc_mifare_file.c",
    "src/dfc_mifare_text.c",
    "src/dfc_model.c",
    "src/dfc_text.c",
    "src/dfc_text_lines.c",
    "src/dfc_tlv.c",
)
LOADER_SOURCES = ("src/dfc_file.c", "src/dfc_tlv.c")
# DESFire in two halves, for an app that never holds both at once. They pass the model
# itself, see dfc_model.h. The engine has no codec; the codec has no engine.
DESFIRE_CODEC_SOURCES = (
    "src/dfc_base.c",
    "src/dfc_common.c",
    "src/dfc_credential.c",
    "src/dfc_der.c",
    "src/dfc_file.c",
    "src/dfc_model.c",
    "src/dfc_tlv.c",
)
DESFIRE_ENGINE_CDEFINES = {
    "DFC_ENABLE_TEXT_CODEC": "0",
    "DFC_ENABLE_DER_DECODER": "0",
    "DFC_ENABLE_DER_ENCODER": "0",
}
# The development interface. Both files compile to nothing unless an app sets
# DFC_ENABLE_LOOPBACK: the line part goes with the loader, the card part with
# each card.
LOOPBACK_LINE_SOURCE = "src/dfc_loopback_line.c"
LOOPBACK_CARD_SOURCE = "src/dfc_loopback_card.c"
TINY_SOURCES = ("src/common.c", "src/crc.c", "src/tlv.c")
TINY_CIPHER_SOURCES = {
    "AES": ("src/aes.c", "src/aes_cmac.c", "src/aes_mac.c", "src/aes_modes.c"),
    "DES": ("src/des.c", "src/des_mac.c", "src/des_modes.c"),
}
TINY_CHAIN_SOURCES = ("src/an10922.c", "src/block_modes.c", "src/mac_core.c")


def _plugin(
    sources: tuple[str, ...] | list[str], ciphers: tuple[str, ...], changes: dict[str, str]
) -> dict[str, object]:
    defines = {name: value for name, value in FLIPPER_CDEFINES}
    for cipher in ("AES", "DES"):
        if cipher not in ciphers:
            defines[f"TC_ENABLE_{cipher}"] = "0"
    if len(ciphers) < 2:
        defines["TC_ENABLE_AN10922"] = "0"
    defines.update(changes)
    tiny = [*TINY_SOURCES, *(TINY_CHAIN_SOURCES if ciphers else ())]
    for cipher in ciphers:
        tiny += TINY_CIPHER_SOURCES[cipher]
    return {
        "sources": sorted(sources),
        "tiny_crypto_sources": sorted(tiny),
        "cdefines": [[name, value] for name, value in defines.items()],
    }


def plugins(core: list[str]) -> dict[str, dict[str, object]]:
    """Sources and definitions of each plugin, complete without the others."""
    result = {
        "desfire": _plugin(
            [*core, LOOPBACK_CARD_SOURCE], ("AES", "DES"), {"DFC_ENABLE_TEXT_CODEC": "0"}
        ),
        # The loopback card needs the codec, so here that source only refuses the switch.
        "desfire_engine": _plugin(
            [*(s for s in core if s != "src/dfc_der.c"), LOOPBACK_CARD_SOURCE],
            ("AES", "DES"),
            DESFIRE_ENGINE_CDEFINES,
        ),
        "desfire_codec": _plugin(DESFIRE_CODEC_SOURCES, (), {"DFC_ENABLE_TEXT_CODEC": "0"}),
        "text": _plugin(TEXT_PLUGIN_SOURCES, (), {"DFC_ENABLE_MIFARE_FILES": "1"}),
        # What an app needs to choose a plugin. It decodes no card.
        "loader": _plugin(
            (*LOADER_SOURCES, LOOPBACK_LINE_SOURCE), (), {"DFC_ENABLE_TEXT_CODEC": "0"}
        ),
    }
    for name, (cards, ciphers, extra) in MIFARE_PLUGINS.items():
        sources = {*MIFARE_SOURCES, *extra, LOOPBACK_CARD_SOURCE}
        for cipher in ciphers:
            sources.update(CIPHER_SOURCES[cipher])
        changes = {"DFC_ENABLE_DESFIRE": "0", "DFC_ENABLE_TEXT_CODEC": "0"}
        changes.update({f"DFC_ENABLE_MIFARE_{card}": "1" for card in cards})
        result[name] = _plugin(sorted(sources), ciphers, changes)
    return result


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
    if len(sources) != len(set(sources)) or not sources:
        raise ValueError("CMake DFC_CORE_SOURCES contains duplicates or is empty")
    if any(not (root / source).is_file() for source in sources):
        raise ValueError("CMake DFC_CORE_SOURCES names a missing file")
    # CMake adds these for the ciphers a build needs, and this one needs both.
    ciphers = {source for group in CIPHER_SOURCES.values() for source in group}
    return sources + sorted(ciphers - set(sources))


def package_manifest(root: Path = ROOT) -> dict[str, object]:
    sources = core_sources(root)
    version = json.loads((root / "release-artifacts.json").read_text(encoding="utf-8"))["version"]
    text_sources = [source for source in sources if source in TEXT_CODEC_SOURCES]
    if len(text_sources) != len(TEXT_CODEC_SOURCES):
        raise ValueError("a text codec source is missing")
    core = [source for source in sources if source not in text_sources]
    return {
        "schema": 1,
        "version": version,
        "include_dirs": ["src", "port"],
        "core_sources": core,
        "text_codec_sources": text_sources,
        "cdefines": FLIPPER_CDEFINES,
        "plugins": plugins(core),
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
        *(Path(name) for plugin in manifest["plugins"].values() for name in plugin["sources"]),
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
