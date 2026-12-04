"""Tests for native source ownership checks."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "check_source_inventory", ROOT / "tests/check_source_inventory.py"
)
assert SPEC is not None and SPEC.loader is not None
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


class SourceInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        cls.makefile = (ROOT / "tests/Makefile").read_text(encoding="utf-8")
        cls.sources = {path.name for path in (ROOT / "src").glob("*.c")}

    def test_current_inventory_is_complete(self) -> None:
        self.assertEqual(CHECK.problems(self.cmake, self.makefile, self.sources), [])

    def test_missing_cmake_source_is_rejected(self) -> None:
        source = "dfc_reader.c"
        mutant = self.cmake.replace(f"    src/{source}\n", "", 1)
        self.assertTrue(
            any(
                source in failure for failure in CHECK.problems(mutant, self.makefile, self.sources)
            )
        )

    def test_make_wildcard_is_required(self) -> None:
        mutant = self.makefile.replace("CORE_SRC := $(wildcard $(CORE)/*.c)", "CORE_SRC :=")
        self.assertTrue(
            any(
                "complete core source" in failure
                for failure in CHECK.problems(self.cmake, mutant, self.sources)
            )
        )

    def test_shipped_jni_uses_the_host_library_hardening_policy(self) -> None:
        helper = self.cmake.split("function(dfc_configure_host_library_hardening target)", 1)[
            1
        ].split("endfunction()", 1)[0]
        jni = self.cmake.split("if(DFC_BUILD_JNI)", 1)[1]

        for flag in (
            "${DFC_WARNINGS}",
            "/GS",
            "/DYNAMICBASE /NXCOMPAT /guard:cf",
            "-fstack-protector-strong",
            "_FORTIFY_SOURCE=2",
            "-Wl,-z,relro,-z,now",
        ):
            with self.subTest(flag=flag):
                self.assertIn(flag, helper)
        self.assertIn("target_compile_options(${target} PRIVATE ${DFC_WARNINGS})", helper)
        self.assertIn(
            'option(DFC_WARNINGS_AS_ERRORS "Treat dfc-core warnings as errors" OFF)',
            self.cmake,
        )
        self.assertIn("dfc_configure_host_library_hardening(dfc_jni)", jni)


if __name__ == "__main__":
    unittest.main()
