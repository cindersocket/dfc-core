"""Keep the Flipper submodule package small and complete."""

from __future__ import annotations

import importlib.util
import json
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

            release_version = json.loads((ROOT / "release-artifacts.json").read_text())["version"]
            self.assertEqual(manifest["version"], release_version)
            self.assertEqual(
                set(manifest["core_sources"] + manifest["text_codec_sources"]),
                set(STAGER.core_sources()),
            )
            self.assertEqual(manifest["text_codec_sources"], ["src/dfc_text.c"])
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
            self.assertEqual(text_codec["sources"], ["src/dfc_text.c"])
            self.assertEqual(core["fap_include_paths"], ["src", "port"])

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
