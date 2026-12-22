"""Compile-time dependency checks for public build configuration gates."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent


class BuildConfigGateTests(unittest.TestCase):
    def test_transaction_timer_rejects_missing_capability_data(self) -> None:
        compiler = os.environ.get("CC", "cc")
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [
                    compiler,
                    "-std=c11",
                    "-I",
                    str(ROOT / "src"),
                    "-DDFC_BUILD_PROFILE=DFC_PROFILE_FULL_EV3",
                    "-DDFC_ENABLE_TRANSACTION_TIMER=1",
                    "-DDFC_ENABLE_APPLICATION_CAPABILITY_DATA=0",
                    "-x",
                    "c",
                    "-c",
                    "-o",
                    str(Path(directory) / "invalid.o"),
                    "-",
                ],
                input='#include "dfc_build_config.h"\n',
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Transaction timer requires application capability data", result.stderr)

    def test_full_ev3_defaults_allow_transaction_timer(self) -> None:
        compiler = os.environ.get("CC", "cc")
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [
                    compiler,
                    "-std=c11",
                    "-I",
                    str(ROOT / "src"),
                    "-DDFC_BUILD_PROFILE=DFC_PROFILE_FULL_EV3",
                    "-x",
                    "c",
                    "-c",
                    "-o",
                    str(Path(directory) / "valid.o"),
                    "-",
                ],
                input='#include "dfc_build_config.h"\n',
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
