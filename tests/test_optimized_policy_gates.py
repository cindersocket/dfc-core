"""Keep release policy checks active when Python optimization is enabled."""

from __future__ import annotations

import ast
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GATES = (
    ROOT / "tests/check_common_runtime.py",
    ROOT / "scripts/check-release-inventory.py",
)


class OptimizedPolicyGateTests(unittest.TestCase):
    def test_gates_do_not_use_strippable_assert_statements(self) -> None:
        for gate in GATES:
            with self.subTest(gate=gate.relative_to(ROOT)):
                tree = ast.parse(gate.read_text(encoding="utf-8"), filename=str(gate))
                self.assertFalse(any(isinstance(node, ast.Assert) for node in ast.walk(tree)))

    def test_gates_pass_under_optimized_python(self) -> None:
        for gate in GATES:
            with self.subTest(gate=gate.relative_to(ROOT)):
                subprocess.run([sys.executable, "-O", str(gate)], check=True, cwd=ROOT)


if __name__ == "__main__":
    unittest.main()
