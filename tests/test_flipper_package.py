"""Keep the Flipper submodule package small and complete."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/stage-flipper-package.py"
SPEC = importlib.util.spec_from_file_location("stage_flipper_package", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
STAGER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STAGER)


class FlipperPackageTests(unittest.TestCase):
    def test_package_is_source_only_and_has_complete_source_groups(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            app_root = Path(temporary) / "app"
            package_root = app_root / "lib/dfc-core"
            manifest = STAGER.stage(package_root)

            release_version = json.loads((ROOT / "release-artifacts.json").read_text())[
                "version"
            ]
            self.assertEqual(manifest["version"], release_version)
            self.assertEqual(
                set(manifest["core_sources"] + manifest["text_codec_sources"]),
                set(STAGER.core_sources()),
            )
            self.assertEqual(manifest["text_codec_sources"], ["src/dfc_text.c"])
            self.assertTrue(
                {"src/aes_cmac.c", "src/des_cmac.c", "src/dfc_crypto_des_chain.c"}
                <= set(manifest["core_sources"])
            )
            self.assertTrue(
                (
                    package_root / "src/dfc_emulator_native_command_registry.inc"
                ).is_file()
            )
            for source in manifest["core_sources"] + manifest["text_codec_sources"]:
                self.assertTrue((package_root / source).is_file(), source)
            for excluded in ("tests", "bindings", "examples", ".git", "dependencies"):
                self.assertFalse((package_root / excluded).exists(), excluded)

            staged = json.loads(
                (package_root / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(staged, manifest)
            self.assertTrue((package_root / "README.md").is_file())
            self.assertTrue((package_root / "LICENSE").is_file())

    def test_fam_helpers_return_shared_defines_and_separate_text_codec(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            app_root = Path(temporary) / "app"
            package_root = app_root / "lib/dfc-core"
            manifest = STAGER.stage(package_root)
            helper = (package_root / "ports/flipper/dfc_core.fam").read_text(
                encoding="utf-8"
            )
            namespace = {"Lib": lambda **kwargs: kwargs}
            exec(compile(helper, "dfc_core.fam", "exec"), namespace)  # noqa: S102

            defines, core = namespace["dfc_core"](app_root)
            text_codec = namespace["dfc_core_text_codec"](app_root)
            self.assertEqual(defines, [tuple(pair) for pair in manifest["cdefines"]])
            self.assertEqual(core["sources"], manifest["core_sources"])
            self.assertEqual(text_codec["sources"], ["src/dfc_text.c"])
            self.assertEqual(core["fap_include_paths"], ["src", "port"])

    def test_full_ev3_package_links_all_core_sources(self) -> None:
        tiny = ROOT / "dependencies/tiny-crypto-c/src"
        compiler = shutil.which("cc")
        if not tiny.is_dir() or compiler is None:
            self.skipTest(
                "link check needs the pinned tiny-crypto-c checkout and a C compiler"
            )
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
                    for source in manifest["core_sources"]
                    + manifest["text_codec_sources"]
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
            subprocess.run(
                [str(Path(temporary) / "smoke")], check=True, capture_output=True
            )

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


if __name__ == "__main__":
    unittest.main()
