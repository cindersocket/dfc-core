"""Compile-time dependency checks for public build configuration gates."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MIFARE_TECHNOLOGIES = (
    "CLASSIC",
    "MINI",
    "ULTRALIGHT",
    "ULTRALIGHT_C",
    "ULTRALIGHT_EV1",
    "ULTRALIGHT_AES",
    "PLUS",
    "GEN4",
)
# Behavior of cards that are not NXP's, and a card it can belong to.
MIFARE_CLONES = {
    "CLASSIC_CLONES": "CLASSIC",
    "GEN1A": "CLASSIC",
    "ULTRALIGHT_CLONES": "ULTRALIGHT_C",
}


class BuildConfigGateTests(unittest.TestCase):
    def test_ci_matrix_covers_independent_feature_gates(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        matrix = workflow.split("  feature-gates:", 1)[1].split("\n  unit:", 1)[0]
        gates = set(re.findall(r"DFC_ENABLE_[A-Z0-9_]+=0", matrix))
        expected = {
            "DFC_ENABLE_AUTH_D40=0",
            "DFC_ENABLE_AUTH_ISO=0",
            "DFC_ENABLE_ISO7816=0",
            "DFC_ENABLE_ISO7816_AUTH=0",
            "DFC_ENABLE_EV2_SECURE_MESSAGING=0",
            "DFC_ENABLE_SPECIAL_KEY_STATUS=0",
            "DFC_ENABLE_BACKUP_FILES=0",
            "DFC_ENABLE_VALUE_FILES=0",
            "DFC_ENABLE_RECORD_FILES=0",
            "DFC_ENABLE_TRANSACTION_MAC=0",
            "DFC_ENABLE_SDM=0",
            "DFC_ENABLE_PROXIMITY_CHECK=0",
            "DFC_ENABLE_VIRTUAL_CARD=0",
            "DFC_ENABLE_KEY_SETS=0",
            "DFC_ENABLE_DELEGATED_APPLICATIONS=0",
            "DFC_ENABLE_TRANSACTION_TIMER=0",
            "DFC_ENABLE_STATIC_SIGNATURE=0",
            "DFC_ENABLE_DER_DECODER=0",
            "DFC_ENABLE_DER_ENCODER=0",
            "DFC_ENABLE_TEXT_CODEC=0",
            "DFC_ENABLE_BINARY_CODEC=0",
            "DFC_ENABLE_EMULATOR=0",
            "DFC_ENABLE_READER=0",
            "DFC_ENABLE_FFI=0",
        }
        self.assertTrue(expected.issubset(gates), expected - gates)
        self.assertIn(
            '"DFC_ENABLE_EV2_SECURE_MESSAGING=0;DFC_ENABLE_TRANSACTION_MAC=0;'
            "DFC_ENABLE_TRANSACTION_TIMER=0;DFC_ENABLE_KEY_SETS=0;"
            'DFC_ENABLE_DELEGATED_APPLICATIONS=0"',
            matrix,
        )
        self.assertIn('"DFC_ENABLE_EMULATOR=0;DFC_ENABLE_READER=1"', matrix)
        for technology in MIFARE_TECHNOLOGIES:
            self.assertIn(f'"DFC_ENABLE_DESFIRE=0;DFC_ENABLE_MIFARE_{technology}=1"', matrix)

        for clone, card in MIFARE_CLONES.items():
            self.assertIn(
                f'"DFC_ENABLE_DESFIRE=0;DFC_ENABLE_MIFARE_{card}=1;'
                f'DFC_ENABLE_MIFARE_{clone}=1"',
                matrix,
            )

    def test_clones_need_their_card_and_are_off(self) -> None:
        target = "DFC_BUILD_ROLE=DFC_ROLE_TARGET"
        for clone, card in MIFARE_CLONES.items():
            with self.subTest(clone=clone):
                switch = f"DFC_ENABLE_MIFARE_{clone}"
                alone = self.check_configuration(target, f"{switch}=1")
                self.assertNotEqual(alone.returncode, 0)
                self.assertIn("clones", alone.stderr)
                together = self.check_configuration(
                    target, f"{switch}=1", f"DFC_ENABLE_MIFARE_{card}=1"
                )
                self.assertEqual(together.returncode, 0, together.stderr)
        header = (ROOT / "src/dfc_build_config.h").read_text(encoding="utf-8")
        for name in (*MIFARE_TECHNOLOGIES, *MIFARE_CLONES):
            self.assertIn(f"#define DFC_ENABLE_MIFARE_{name} 0\n", header)

    def check_configuration(self, *definitions: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                os.environ.get("CC", "cc"),
                "-std=c11",
                "-fsyntax-only",
                "-I",
                str(ROOT / "src"),
                *(f"-D{definition}" for definition in definitions),
                "-x",
                "c",
                "-",
            ],
            input='#include "dfc_build_config.h"\n',
            capture_output=True,
            text=True,
            check=False,
        )

    def test_technologies_are_independent(self) -> None:
        target = "DFC_BUILD_ROLE=DFC_ROLE_TARGET"
        classic = "DFC_ENABLE_MIFARE_CLASSIC=1"
        no_desfire = "DFC_ENABLE_DESFIRE=0"
        for definitions in (
            (target,),
            (target, classic),
            (target, classic, no_desfire),
            *(
                (target, f"DFC_ENABLE_MIFARE_{technology}=1", no_desfire)
                for technology in MIFARE_TECHNOLOGIES
            ),
        ):
            with self.subTest(definitions=definitions):
                result = self.check_configuration(*definitions)
                self.assertEqual(result.returncode, 0, result.stderr)
        for definitions, message in (
            ((target, no_desfire), "A build needs at least one card technology"),
            (
                (target, classic, no_desfire, "DFC_ENABLE_AUTH_D40=1"),
                "DESFire features require DFC_ENABLE_DESFIRE",
            ),
            (
                ("DFC_BUILD_ROLE=DFC_ROLE_HOST", classic),
                "MIFARE technologies require the emulator",
            ),
        ):
            with self.subTest(definitions=definitions):
                result = self.check_configuration(*definitions)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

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

    def test_transaction_timer_rejects_missing_ev2_secure_messaging(self) -> None:
        compiler = os.environ.get("CC", "cc")
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [
                    compiler,
                    "-std=c11",
                    "-I",
                    str(ROOT / "src"),
                    "-DDFC_BUILD_PROFILE=DFC_PROFILE_FULL_EV3",
                    "-DDFC_ENABLE_EV2_SECURE_MESSAGING=0",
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
        self.assertIn("Transaction timer requires EV2 secure messaging", result.stderr)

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
