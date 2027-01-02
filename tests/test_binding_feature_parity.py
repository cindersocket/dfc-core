"""Every function and structure field of the C interface must reach every binding.

The list comes from the headers, so a new function or field fails here until each
binding uses it or `bindings/feature-parity.json` says why it does not. Only
hand-written sources count: generated declarations would satisfy any name. This
finds names, not behaviour; the binding tests cover that.
"""

import json
import re
import unittest
from fnmatch import fnmatchcase
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "bindings" / "feature-parity.json"
HEADERS = ("ffi/dfc_ffi.h", "ffi/dfc_ffi_mifare.h", "ffi/dfc_target_ffi.h")
# Java reaches the library only through the JNI bridge.
BINDINGS = {
    "python": ("bindings/python/src/dfc_core/*.py",),
    "rust": ("bindings/rust/dfc-core/src/*.rs",),
    "java_android": ("bindings/jni/*.c", "bindings/java/src/main/java/**/*.java"),
    "dotnet": ("bindings/dotnet/src/Dfc/**/*.cs",),
}
GENERATED = re.compile(
    r"(_generated\.py|\.Generated\.cs|/(_layout\.py|layout\.rs|DfcLayout\.java))$"
)
# These mirror the structures, so naming a field there exposes nothing.
MIRRORS = re.compile(r"(dfc_core/_native\.py|Interop/NativeStructs\.cs)$")
BUILD_OUTPUT = {"bin", "obj"}


def strip_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.DOTALL)


def header_names(text: str) -> tuple[set[str], set[tuple[str, str]]]:
    """Exported functions, and (structure, field) pairs."""

    text = strip_comments(text)
    functions = set(re.findall(r"\b(dfc_(?:ffi|target)_\w+)\s*\(", text))
    fields = set()
    for body, structure in re.findall(r"typedef\s+struct\s*\{(.*?)\}\s*(\w+)\s*;", text, re.DOTALL):
        for declaration in body.split(";"):
            match = re.search(r"([A-Za-z_]\w*)\s*(\[\w+\])?\s*$", declaration)
            if match:
                fields.add((structure, match.group(1)))
    return functions, fields


def sources(binding: str, fields: bool = False) -> list[str]:
    texts = []
    for pattern in BINDINGS[binding]:
        for path in sorted(ROOT.glob(pattern)):
            relative = path.relative_to(ROOT)
            if BUILD_OUTPUT & set(relative.parts) or GENERATED.search(relative.as_posix()):
                continue
            if fields and MIRRORS.search(relative.as_posix()):
                continue
            texts.append(strip_comments(path.read_text(encoding="utf-8")))
    return texts


def calls(name: str, text: str) -> bool:
    """Whether one source uses a function, spelled out or through a name built at run time."""

    # A declaration on its own wraps nothing.
    used = re.sub(r"^.*\bstatic\b[^\n(]*\b(partial|extern)\b.*$", "", text, flags=re.MULTILINE)
    if re.search(rf"\b{name}\b", used):
        return True
    for prefix, suffix in re.findall(r'f"(dfc_\w*?)\{\w+\}(\w*)"', text):
        middle = name[len(prefix) : len(name) - len(suffix)]
        if (
            name.startswith(prefix)
            and name.endswith(suffix)
            and re.search(rf"[\"']{middle}[\"']", text)
        ):
            return True
    return False


def normalized(name: str) -> str:
    return name.replace("_", "").lower()


def missing_names() -> dict[str, set[str]]:
    """For each binding, the functions and `Structure.field`s it does not use."""

    functions: set[str] = set()
    fields: set[tuple[str, str]] = set()
    for header in HEADERS:
        found = header_names((ROOT / header).read_text(encoding="utf-8"))
        functions |= found[0]
        fields |= found[1]
    missing = {}
    for binding in BINDINGS:
        texts = sources(binding)
        words = {
            normalized(word)
            for text in sources(binding, fields=True)
            for word in re.findall(r"\w+", text)
        }
        missing[binding] = {name for name in functions if not any(calls(name, t) for t in texts)}
        # Bindings spell fields in their own case.
        missing[binding] |= {
            f"{structure}.{field}" for structure, field in fields if normalized(field) not in words
        }
    return missing


class BindingFeatureParityTests(unittest.TestCase):
    def test_binding_feature_inventory_is_complete_and_current(self) -> None:
        features = json.loads(INVENTORY.read_text())["features"]
        self.assertTrue(features)

        for feature, surfaces in features.items():
            self.assertEqual(
                set(surfaces), set(BINDINGS), f"{feature} has incomplete binding coverage"
            )
            for binding, (relative_path, public_identifier) in surfaces.items():
                source = ROOT / relative_path
                self.assertTrue(source.is_file(), f"{feature}/{binding} source does not exist")
                self.assertIn(
                    public_identifier,
                    source.read_text(),
                    f"{feature}/{binding} no longer exposes {public_identifier}",
                )

    def test_every_header_name_reaches_every_binding(self) -> None:
        exempt: dict[str, list[str]] = {binding: [] for binding in BINDINGS}
        for entry in json.loads(INVENTORY.read_text())["exemptions"]:
            self.assertTrue(entry["reason"])
            for binding in entry["bindings"]:
                exempt[binding].extend(entry["names"])

        for binding, missing in missing_names().items():
            with self.subTest(binding=binding):
                patterns = exempt[binding]
                unexplained = [n for n in missing if not any(fnmatchcase(n, p) for p in patterns)]
                stale = [p for p in patterns if not any(fnmatchcase(n, p) for n in missing)]
                self.assertEqual(sorted(unexplained), [], "not wrapped")
                self.assertEqual(sorted(stale), [], "stale exemption")

    def test_the_check_sees_a_gap(self) -> None:
        functions, fields = header_names(
            "DFC_FFI_EXPORT void dfc_ffi_new_thing(void);\ntypedef struct { uint8_t added[7]; } S;"
        )
        self.assertEqual(functions, {"dfc_ffi_new_thing"})
        self.assertEqual(fields, {("S", "added")})
        self.assertFalse(
            calls("dfc_ffi_new_thing", "internal static partial void dfc_ffi_new_thing();")
        )
        self.assertTrue(calls("dfc_ffi_new_thing", 'for k in ("thing",): f"dfc_ffi_new_{k}"'))


if __name__ == "__main__":
    unittest.main()
