import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "bindings" / "feature-parity.json"
BINDINGS = {"python", "rust", "java_android", "dotnet"}


class BindingFeatureParityTests(unittest.TestCase):
    def test_binding_feature_inventory_is_complete_and_current(self) -> None:
        features = json.loads(INVENTORY.read_text())
        self.assertTrue(features)

        for feature, surfaces in features.items():
            self.assertEqual(set(surfaces), BINDINGS, f"{feature} has incomplete binding coverage")
            for binding, (relative_path, public_identifier) in surfaces.items():
                source = ROOT / relative_path
                self.assertTrue(source.is_file(), f"{feature}/{binding} source does not exist")
                self.assertIn(
                    public_identifier,
                    source.read_text(),
                    f"{feature}/{binding} no longer exposes {public_identifier}",
                )


if __name__ == "__main__":
    unittest.main()
