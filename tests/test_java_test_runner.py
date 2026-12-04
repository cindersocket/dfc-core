"""Regression tests for standalone Java test discovery."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/run-java-tests.py"
SPEC = importlib.util.spec_from_file_location("run_java_tests", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot import Java test runner")
RUNNER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = RUNNER
SPEC.loader.exec_module(RUNNER)


class JavaTestRunnerTests(unittest.TestCase):
    def test_every_test_source_is_discovered(self) -> None:
        expected = {path.stem for path in (ROOT / "tests/java").glob("*Test.java")}
        self.assertEqual(set(RUNNER.discover_tests()), expected)

    def test_new_no_argument_test_is_discovered_without_a_manifest_entry(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "NewBehaviorTest.java"
            source.write_text(
                "package sample;\n"
                "public final class NewBehaviorTest {\n"
                "  public static void main(String[] arguments) {}\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(
                RUNNER.discover_tests(Path(directory), {}),
                {"NewBehaviorTest": "sample.NewBehaviorTest"},
            )

    def test_special_entries_name_real_tests(self) -> None:
        self.assertLessEqual(set(RUNNER.SPECIAL_INVOCATIONS), set(RUNNER.discover_tests()))

    def test_every_discovered_test_enables_jni_validation(self) -> None:
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn('command = ["java", "-Xcheck:jni"]', source)
        java_script = (ROOT / "scripts/test-java.sh").read_text(encoding="utf-8")
        self.assertIn("java -Xcheck:jni -Djava.library.path=", java_script)


if __name__ == "__main__":
    unittest.main()
