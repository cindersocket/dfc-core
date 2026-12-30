"""Keep the Flipper submodule package small and complete."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/stage-flipper-package.py"
SPEC = importlib.util.spec_from_file_location("stage_flipper_package", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
STAGER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STAGER)

TINY = Path(os.environ.get("TINY_CRYPTO_DIR", ROOT / "dependencies/tiny-crypto-c"))
# The app supplies these for its firmware.
PORT = re.compile(r"dfc_(random|port|platform|bytebuf|assert)_")


def unresolved(work: Path, package: Path, plugin: dict) -> list[str]:
    """Compile a plugin and name the functions that no source of it defines."""
    work.mkdir()
    compiler = os.environ.get("CC", "cc")
    options = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"]
    options += ["-Wredundant-decls"]  # Flipper applications are compiled with it
    options += [f"-I{package / 'src'}", f"-I{package / 'port'}", f"-I{TINY / 'src'}"]
    options += [f"-D{name}={value}" for name, value in plugin["cdefines"]]
    objects = []
    for root, sources in ((package, plugin["sources"]), (TINY, plugin["tiny_crypto_sources"])):
        for source in sources:
            objects.append(str(work / f"{len(objects)}.o"))
            subprocess.run(
                [compiler, *options, "-c", str(root / source), "-o", objects[-1]], check=True
            )
    used, defined = set(), set()
    for line in subprocess.run(
        ["nm", "-g", *objects], check=True, capture_output=True, text=True
    ).stdout.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[-2] in {"U", "u"}:
            used.add(fields[-1].lstrip("_"))
        elif len(fields) == 3:
            defined.add(fields[-1].lstrip("_"))
    known = re.compile(r"(dfc|tc|aes|des|tdes|crc)_")
    return sorted(n for n in used - defined if known.match(n) and not PORT.match(n))


def unstorable_plans() -> set[str]:
    """Plans that a card loaded from its .dfcb file cannot replay. The list says why."""
    lines = (ROOT / "tests/handover/unstorable-plans.txt").read_text().splitlines()
    return {line for line in lines if not line.startswith("#")}


def library(
    work: Path, package: Path, plugin: dict, glue: str, defines: dict[str, str]
) -> Path:
    """Build a plugin as a shared library that exports only its entry point."""
    work.mkdir()
    output = work / "plugin.so"
    options = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"]
    options += ["-fPIC", "-fvisibility=hidden", "-ffunction-sections", "-shared"]
    # Like the Flipper linker, drop what nothing calls and refuse what nothing defines.
    options += ["-Wl,-dead_strip"] if sys.platform == "darwin" else ["-Wl,--gc-sections,-z,defs"]
    options += [f"-I{package / 'src'}", f"-I{package / 'port'}", f"-I{TINY / 'src'}"]
    options += [f"-I{ROOT / 'port/host'}"]
    options += shlex.split(os.environ.get("HANDOVER_CFLAGS", ""))
    # The port here is the host's, not the firmware's.
    merged = {**dict(plugin["cdefines"]), **defines}
    merged.pop("DFC_FIRMWARE_BUILD")
    options += [f"-D{name}={value}" for name, value in merged.items()]
    sources = [ROOT / "tests/handover" / glue]
    sources += [package / source for source in plugin["sources"]]
    sources += [TINY / source for source in plugin["tiny_crypto_sources"]]
    sources += [ROOT / "port/host/dfc_port_host.c", ROOT / "port/host/dfc_bytebuf_host.c"]
    subprocess.run(
        [os.environ.get("CC", "cc"), *options, *map(str, sources), "-o", str(output)],
        check=True,
    )
    return output


class FlipperPackageTests(unittest.TestCase):
    def test_package_is_source_only_and_has_complete_source_groups(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            app_root = Path(temporary) / "app"
            package_root = app_root / "lib/dfc-core"
            manifest = STAGER.stage(package_root)

            release_version = json.loads((ROOT / "release-artifacts.json").read_text())["version"]
            self.assertEqual(manifest["version"], release_version)
            self.assertEqual(
                set(manifest["core_sources"] + manifest["text_codec_sources"]),
                set(STAGER.core_sources()),
            )
            self.assertEqual(
                manifest["text_codec_sources"], ["src/dfc_text.c", "src/dfc_text_lines.c"]
            )
            self.assertTrue(
                {"src/aes_cmac.c", "src/des_cmac.c", "src/dfc_crypto_des_chain.c"}
                <= set(manifest["core_sources"])
            )
            self.assertTrue(
                (package_root / "src/dfc_emulator_native_command_registry.inc").is_file()
            )
            for source in manifest["core_sources"] + manifest["text_codec_sources"]:
                self.assertTrue((package_root / source).is_file(), source)
            for excluded in ("tests", "bindings", "examples", ".git", "dependencies"):
                self.assertFalse((package_root / excluded).exists(), excluded)

            staged = json.loads((package_root / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(staged, manifest)
            self.assertTrue((package_root / "README.md").is_file())
            self.assertTrue((package_root / "LICENSE").is_file())

    def test_fam_helpers_return_shared_defines_and_separate_text_codec(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            app_root = Path(temporary) / "app"
            package_root = app_root / "lib/dfc-core"
            manifest = STAGER.stage(package_root)
            helper = (package_root / "ports/flipper/dfc_core.fam").read_text(encoding="utf-8")
            namespace = {"Lib": lambda **kwargs: kwargs}
            exec(compile(helper, "dfc_core.fam", "exec"), namespace)  # noqa: S102

            defines, core = namespace["dfc_core"](app_root)
            text_codec = namespace["dfc_core_text_codec"](app_root)
            self.assertEqual(defines, [tuple(pair) for pair in manifest["cdefines"]])
            self.assertEqual(core["sources"], manifest["core_sources"])
            self.assertEqual(text_codec["sources"], ["src/dfc_text.c", "src/dfc_text_lines.c"])
            self.assertEqual(core["fap_include_paths"], ["src", "port"])

    def test_full_ev3_package_links_all_core_sources(self) -> None:
        tiny = ROOT / "dependencies/tiny-crypto-c/src"
        compiler = shutil.which("cc")
        if not tiny.is_dir() or compiler is None:
            self.skipTest("link check needs the pinned tiny-crypto-c checkout and a C compiler")
        with tempfile.TemporaryDirectory() as temporary:
            package = Path(temporary) / "package"
            manifest = STAGER.stage(package)
            tiny_sources = [
                "common.c",
                "block_modes.c",
                "mac_core.c",
                "an10922.c",
                "crc.c",
                "aes.c",
                "aes_cmac.c",
                "aes_mac.c",
                "aes_modes.c",
                "des.c",
                "des_mac.c",
                "des_modes.c",
                "tlv.c",
            ]
            command = [
                compiler,
                "-std=c11",
                "-Werror",
                "-I",
                str(package / "src"),
                "-I",
                str(package / "port"),
                "-I",
                str(ROOT / "port/host"),
                "-I",
                str(tiny),
                *(
                    f"-D{name}={value}"
                    for name, value in manifest["cdefines"]
                    if name != "DFC_FIRMWARE_BUILD"
                ),
                *(
                    str(package / source)
                    for source in manifest["core_sources"] + manifest["text_codec_sources"]
                ),
                *(str(tiny / source) for source in tiny_sources),
                str(ROOT / "port/host/dfc_port_host.c"),
                str(ROOT / "port/host/dfc_bytebuf_host.c"),
                str(ROOT / "tests/dfc_role_smoke.c"),
                "-o",
                str(Path(temporary) / "smoke"),
            ]
            build = subprocess.run(command, check=False, capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            subprocess.run([str(Path(temporary) / "smoke")], check=True, capture_output=True)

    def test_stage_rejects_nonempty_or_in_tree_destinations(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            nonempty = parent / "nonempty"
            nonempty.mkdir()
            (nonempty / "keep.txt").write_text("keep", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "absent or empty"):
                STAGER.stage(nonempty)
            with self.assertRaisesRegex(ValueError, "outside the source tree"):
                STAGER.stage(ROOT / "build-flipper-package-test")

    def test_plugins_are_described_by_the_helper(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            app_root = Path(temporary) / "app"
            package_root = app_root / "lib/dfc-core"
            manifest = STAGER.stage(package_root)
            namespace = {"Lib": lambda **kwargs: kwargs}
            helper = (package_root / "ports/flipper/dfc_core.fam").read_text(encoding="utf-8")
            exec(compile(helper, "dfc_core.fam", "exec"), namespace)  # noqa: S102
            self.assertEqual(
                set(manifest["plugins"]),
                {
                    "loader",
                    "desfire",
                    "desfire_engine",
                    "desfire_codec",
                    "text",
                    "classic",
                    "gen4",
                    "ultralight",
                    "ultralight_c",
                    "ultralight_aes",
                    "plus",
                },
            )
            for name, plugin in manifest["plugins"].items():
                defines, (core, tiny) = namespace["dfc_core_plugin"](app_root, name)
                self.assertEqual(defines, [tuple(pair) for pair in plugin["cdefines"]])
                self.assertEqual(core["sources"], plugin["sources"])
                self.assertEqual(tiny["sources"], plugin["tiny_crypto_sources"])
                # Long calls cost a loaded DESFire plugin about 7 KB of memory.
                self.assertEqual(core["cflags"], ["-mno-long-calls"])
                self.assertEqual(tiny["cflags"], ["-mno-long-calls"])
                self.assertEqual(
                    dict(defines).get("DFC_ENABLE_DESFIRE", "1") == "1",
                    name in {"loader", "desfire", "desfire_engine", "desfire_codec", "text"},
                )
                clones = {key for key in dict(defines) if key.endswith(("_CLONES", "_GEN1A"))}
                self.assertEqual(
                    clones,
                    {
                        "classic": {
                            "DFC_ENABLE_MIFARE_CLASSIC_CLONES",
                            "DFC_ENABLE_MIFARE_GEN1A",
                        },
                        "ultralight": {"DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES"},
                        "ultralight_c": {"DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES"},
                    }.get(name, set()),
                )

    def test_loopback_sources_go_where_an_app_needs_them(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            package_root = Path(temporary) / "package"
            manifest = STAGER.stage(package_root)
            for name, plugin in manifest["plugins"].items():
                with self.subTest(plugin=name):
                    sources = set(plugin["sources"])
                    self.assertEqual("src/dfc_loopback_line.c" in sources, name == "loader")
                    self.assertEqual(
                        "src/dfc_loopback_card.c" in sources,
                        name not in {"loader", "text", "desfire_codec"},
                    )
            for header in ("dfc_loopback_line.h", "dfc_loopback_card.h"):
                self.assertTrue((package_root / "src" / header).is_file(), header)
            # Off unless an application asks for it.
            self.assertNotIn("DFC_ENABLE_LOOPBACK", dict(manifest["cdefines"]))

    def test_every_plugin_uses_the_table_ciphers(self) -> None:
        # The computed S-boxes take about 240 ms to encipher 2048 octets on the
        # Flipper, and the card has under 20 ms to start its answer.
        with tempfile.TemporaryDirectory() as temporary:
            manifest = STAGER.stage(Path(temporary) / "package")
        for name, build in {"shared": manifest, **manifest["plugins"]}.items():
            defines = dict(tuple(pair) for pair in build["cdefines"])
            for cipher in ("AES", "DES"):
                with self.subTest(build=name, cipher=cipher):
                    mode = f"TC_{cipher}_SBOX_MODE"
                    self.assertEqual(defines.get(mode), f"{mode}_FAST")

    @unittest.skipUnless((TINY / "src/tlv.c").is_file(), "needs tiny-crypto-c 4 or later")
    def test_each_plugin_is_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            package_root = Path(temporary) / "package"
            plugins = STAGER.stage(package_root)["plugins"]
            with ThreadPoolExecutor(4) as pool:
                missing = pool.map(
                    lambda item: unresolved(Path(temporary) / item[0], package_root, item[1]),
                    plugins.items(),
                )
                expected = {name: [] for name in plugins}
                # Only helpers that neither codec ever calls use these. The Flipper
                # linker drops both.
                for name in ("text", "desfire_codec"):
                    expected[name] = ["dfc_crypto_aes_cbc", "dfc_crypto_des_cbc"]
                self.assertEqual(dict(zip(plugins, missing, strict=True)), expected)

    @unittest.skipUnless((TINY / "src/tlv.c").is_file(), "needs tiny-crypto-c 4 or later")
    def test_codec_and_engine_libraries_exchange_a_card(self) -> None:
        plans = sorted(str(path) for path in (ROOT / "tests/replay-plans").glob("*.plan"))
        # Room for every recording, the largest cards included.
        capacities = {"DFC_MAX_APPS": "254", "DFC_MAX_FILES": "512"}
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            package = work / "package"
            plugins = STAGER.stage(package)["plugins"]
            codec = library(
                work / "codec", package, plugins["desfire_codec"], "codec_library.c", capacities
            )
            engines = {
                name: library(
                    work / name, package, plugins["desfire_engine"], "engine_library.c", defines
                )
                for name, defines in {
                    "engine": capacities,
                    "loopback": {**capacities, "DFC_ENABLE_LOOPBACK": "1"},
                    "smaller": {},
                }.items()
            }
            host = work / "host"
            command = [os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror"]
            command += ["-D_DEFAULT_SOURCE", str(ROOT / "tests/handover/host.c"), "-o", str(host)]
            command += shlex.split(os.environ.get("HANDOVER_CFLAGS", ""))
            subprocess.run([*command, "-ldl"], check=True)

            def attempt(*arguments: str | Path) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [str(host), *map(str, arguments)], capture_output=True, text=True, check=False
                )

            def run(*arguments: str | Path) -> int:
                result = attempt(*arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                return int(result.stdout)

            unstorable = unstorable_plans()
            stored = [plan for plan in plans if Path(plan).stem not in unstorable]
            replayed = run(codec, engines["engine"], *stored)
            skipped = sum("\nskip " in Path(plan).read_text() for plan in stored)
            self.assertEqual(replayed, len(stored) - skipped)
            self.assertGreater(replayed, 900)
            self.assertEqual(len(plans) - len(stored), len(unstorable))
            for plan in plans:
                if Path(plan).stem in unstorable:
                    failed = attempt(codec, engines["engine"], plan)
                    self.assertEqual(failed.returncode, 1, plan)
            run(codec, engines["loopback"], plans[0])
            run("--refused", codec, engines["smaller"], plans[0])


if __name__ == "__main__":
    unittest.main()
