"""Make sure checks reject changed expectations even with regenerated hashes."""

import re
import unittest

from check_classic_access import ROOT, load_batch, matrix, permanent


class TrailerEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = load_batch(ROOT / "20261224-04")
        cls.fixed = load_batch(ROOT / "20261224-05")

    def test_rewrite_denial(self):
        name = "t3d0-a-rewrite"
        key, ops, _ = self.scratch[name]
        with self.assertRaisesRegex(ValueError, name):
            matrix({**self.scratch, name: (key, ops, ["0A", "0A"])})

    def test_read_visibility(self):
        name = "t3d0-a-trailer"
        with self.assertRaisesRegex(ValueError, name):
            matrix({**self.scratch, name: ("A", ["3007"], ["04"])})

    def test_transition_key_and_status(self):
        name = "t3d1-set"
        key, ops, results = self.scratch[name]
        for alternative in (("A", ops, results), (key, ops, ["04", "-"])):
            with self.assertRaisesRegex(ValueError, name):
                matrix({**self.scratch, name: alternative})

    def test_factory_attempt(self):
        name = "s2-a-factory-attempt"
        key, ops, results = self.fixed[name]
        for alternative in (
            ("B", ops, results),
            (key, self.fixed["s2-freeze"][1], results),
        ):
            with self.assertRaisesRegex(ValueError, name):
                permanent({**self.fixed, name: alternative})


ANSWERS = {"0A": "ack", "04": "nak", "silence": "silent"}
# Steps of `classic/commands` that the log beside them leaves out.
UNLOGGED = {
    ("read_sector", "3005", "0" * 32),
    ("read_sector", "3006", "0" * 32),
    ("readable_key_b_refused", "3008", "0" * 32),
    ("value_block_invalid", "3006", "0" * 32),
    ("value_block_invalid", "3004", "silent"),
    ("value_block_decrement", "05000000FAFFFFFF0500000004FB04FB", "ack"),
    ("value_block_restore_transfer", "03000000FCFFFFFF0300000004FB04FB", "ack"),
}


class CommandEvidence(unittest.TestCase):
    """The files of `classic/commands` say what the log beside them says."""

    ROOT = ROOT.parent / "commands"

    def test_steps_are_in_the_log(self):
        line = re.compile(r" {4}([0-9A-F]+(?:/7)?)(?: \+crc)? +-> (\S+)")
        logged = {
            (sent, ANSWERS.get(answer, answer))
            for sent, answer in line.findall((self.ROOT / "ev1_1k_capture.log").read_text())
        }
        step = re.compile(r"^(?:send|raw crc|raw) (\S+) => (\S+)$", re.MULTILINE)
        unlogged, files = set(), sorted(self.ROOT.glob("*.vec"))
        for path in files:
            name = path.stem.removeprefix("hardware_ev1_1k_")
            for sent, answer in step.findall(path.read_text()):
                if (sent, answer) not in logged:
                    unlogged.add((name, sent, answer))
        self.assertEqual(len(files), 15)
        self.assertEqual(unlogged, UNLOGGED)


if __name__ == "__main__":
    unittest.main()
