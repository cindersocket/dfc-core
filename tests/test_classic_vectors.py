"""Make sure checks reject changed expectations even with regenerated hashes."""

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


if __name__ == "__main__":
    unittest.main()
