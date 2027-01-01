#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 CinderSocket
"""The loopback client against the host program, as it would drive a device."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("dfc_loopback", ROOT / "scripts/dfc-loopback.py")
assert SPEC is not None and SPEC.loader is not None
CLIENT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CLIENT)

CREDENTIALS = ROOT / "examples/credentials"


class Comparison(unittest.TestCase):
    def test_wildcards_and_tolerances(self) -> None:
        self.assertTrue(CLIENT.matches(b"\x01\x02", "01??", []))
        self.assertFalse(CLIENT.matches(b"\x01", "01??", []))
        self.assertTrue(CLIENT.matches(b"", "-", []))
        self.assertTrue(CLIENT.matches(b"\x05\x00\x91", "030091", ["tol=0+2:2"]))
        self.assertFalse(CLIENT.matches(b"\x06\x00\x91", "030091", ["tol=0+2:2"]))

    def test_answer_fields(self) -> None:
        answer = CLIENT.fields("OK type=mini dirty=0 name=a card.dfcb")
        self.assertEqual(answer, {"type": "mini", "dirty": "0", "name": "a card.dfcb"})


@unittest.skipUnless(CLIENT.HOST.is_file(), "make -C tests dfc_loopback_host")
class Session(unittest.TestCase):
    def setUp(self) -> None:
        self.link = CLIENT.HostLink()
        self.addCleanup(self.link.close)

    def test_upload_and_dump(self) -> None:
        for name in ("v8-minimal.dfcb", "v8-classic-1k.dfcb"):
            content = (CREDENTIALS / name).read_bytes()
            self.assertIn("type", CLIENT.upload(self.link, content))
            self.assertEqual(CLIENT.dump(self.link)[:1], b"\x60")

    def test_every_blank_card_opens(self) -> None:
        names = self.link.command("types")["types"].split(",")
        self.assertIn("desfire-ev3", names)
        for name in names:
            with self.subTest(card=name):
                self.assertIn("type", self.link.command(f"blank {name}"))
                self.link.command("select")

    def test_an_error_is_an_exception(self) -> None:
        with self.assertRaises(CLIENT.LoopbackError):
            self.link.command("apdu 9060000000")

    def test_text_is_converted_for_install(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            link = CLIENT.HostLink()
            try:
                link.command("blank desfire-ev3")
                path = Path(directory) / "card.dfc"
                link.command(f"save {path}")
                self.assertTrue(link.run(f"save {path}")[-1].startswith("ERR exists"))
            finally:
                link.close()
            self.assertEqual(CLIENT.binary_of(path)[:1], b"\x60")

    def replay(self, *arguments: str) -> str:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = CLIENT.main(["replay", *arguments])
        self.assertEqual(status, 0, output.getvalue())
        return output.getvalue()

    def test_desfire_recordings_replay(self) -> None:
        # Secure messaging with scripted challenges, SDM, and a plan with frames.
        plans = ROOT / "tests/replay-plans"
        names = [
            plans / "v4-hardware-hardware_genuine_ev3_4k_sdm_counter.plan",
            plans / "v6-hardware-hardware_physical_ev3_2k_ev2_full_native_chaining.plan",
            plans / "v6-emulator-hardware_physical_ev3_2k_sm_disable_ev2_iso_dep_write_replay.plan",
        ]
        self.assertIn("3 replayed, 0 failures", self.replay(*map(str, names)))

    def test_mifare_recordings_replay(self) -> None:
        for directory in ("ultralight", "ultralight-ev1"):
            output = self.replay(str(ROOT / "tests/vectors" / directory))
            self.assertIn(" 0 failures, 0 skipped", output)


if __name__ == "__main__":
    unittest.main()
