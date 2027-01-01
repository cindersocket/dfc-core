#!/usr/bin/env python3
"""Keep the manual release checklist complete and reproducible."""

from __future__ import annotations

import re
import subprocess
import tempfile
import unittest
from os import environ
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class ReleaseProcessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.guide = (ROOT / "RELEASING.md").read_text(encoding="utf-8")
        cls.preflight = (ROOT / "scripts/release-preflight.sh").read_text(encoding="utf-8")
        cls.release_workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")

    def test_requires_the_repository_validation_gates(self) -> None:
        required = (
            "./scripts/check-format.sh",
            "python3 tests/test_check_docs.py",
            "python3 tests/test_binding_documentation_ci.py",
            "python3 tests/check_desfire_vectors.py",
            "python3 tests/check_iso_dep_block_numbers.py",
            "python3 tests/test_check_stack_usage.py",
            "python3 tests/test_ci_unit_workflow.py",
            "python3 tests/test_act_runner.py",
            "python3 tests/test_binding_feature_parity.py",
            "python3 tests/check_source_inventory.py",
            "python3 tests/test_source_inventory.py",
            "python3 tests/test_check_version.py",
            "python3 tests/test_release_process.py",
            "python3 scripts/check-docs.py",
            "python3 scripts/check-version.py",
            'DFC_CMAKE_PIC_BUILD_DIR="$pic_build_dir"',
            "python3 scripts/check-cmake-pic.py",
            'TINY_CRYPTO_DIR="$tiny_dir" ./scripts/check-embedded-footprint.sh',
            "run_unit_profile CRYPTO_BACKEND=mbedtls",
            "run_unit_profile CRYPTO_BACKEND=tiny",
            "SANITIZE=address,undefined",
            "SANITIZE=memory CC=clang",
            "RELEASE=1",
            "cargo test --workspace",
            'DfcNativeDirectory="$pic_build_dir/shared" bash scripts/test-dotnet.sh',
            "./scripts/check-cargo-package.sh",
        )
        self.assertEqual(self.guide.count("./scripts/release-preflight.sh"), 1)
        for command in required:
            with self.subTest(command=command):
                self.assertIn(command, self.preflight)

    def test_embedded_footprint_has_deterministic_tiny_sbox_modes(self) -> None:
        footprint = (ROOT / "scripts/check-embedded-footprint.sh").read_text(encoding="utf-8")
        self.assertIn("aes_sbox_mode=${DFC_TINY_AES_SBOX_MODE:-constant_time}", footprint)
        self.assertIn("des_sbox_mode=${DFC_TINY_DES_SBOX_MODE:-fast}", footprint)
        self.assertIn('-DDFC_TINY_AES_SBOX_MODE="$aes_sbox_mode"', footprint)
        self.assertIn('-DDFC_TINY_DES_SBOX_MODE="$des_sbox_mode"', footprint)

    def test_requires_every_ci_job(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        jobs_section = workflow.split("\njobs:\n", 1)[1]
        workflow_jobs = set(re.findall(r"^  ([a-z][a-z0-9-]*):$", jobs_section, re.MULTILINE))
        documented = re.search(
            r"Required CI jobs \(exact IDs\):\n\n((?:- `[a-z][a-z0-9-]*`\n)+)",
            self.guide,
        )
        self.assertIsNotNone(documented)
        documented_jobs = set(re.findall(r"^- `([^`]+)`$", documented.group(1), re.MULTILINE))
        self.assertEqual(documented_jobs, workflow_jobs)

    def test_uses_one_dependency_pin_for_immutable_checkout(self) -> None:
        cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        fetcher = (ROOT / "scripts/fetch-tiny-crypto.sh").read_text(encoding="utf-8")
        revision = (ROOT / "tiny-crypto-c.rev").read_text(encoding="utf-8").strip()
        self.assertRegex(revision, r"^[0-9a-f]{40}$")
        self.assertIn("GIT_TAG ${DFC_TINY_CRYPTO_REVISION}", cmake)
        self.assertIn('tiny-crypto-c.rev" DFC_TINY_CRYPTO_REVISION', cmake)
        required = (
            "revision=$(tr -d '[:space:]' < \"$repo_root/tiny-crypto-c.rev\")",
            'git init "$tiny_dir"',
            'git -C "$tiny_dir" remote add origin https://github.com/mistial-dev/tiny-crypto-c.git',
            'git -C "$tiny_dir" fetch --depth=1 origin "$revision"',
            'git -C "$tiny_dir" checkout --detach "$revision"',
            '"$repo_root/scripts/verify-tiny-crypto.sh" "$tiny_dir"',
        )
        for command in required:
            with self.subTest(command=command):
                self.assertIn(command, fetcher)
        self.assertNotIn(revision, cmake)
        self.assertNotIn(revision, self.guide)

    def test_creates_notes_from_the_reviewed_changelog_section(self) -> None:
        command = 'python3 scripts/release-notes.py "$version" > release-notes.md'
        self.assertIn(command, self.guide)
        result = subprocess.run(
            ["python3", str(ROOT / "scripts/release-notes.py"), "2.0.0"],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("- Add Java and Android JNI bindings", result.stdout)

    def test_requires_signed_tag_source_artifacts_and_github_release(self) -> None:
        guide_required = (
            "git tag -s -a",
            "git tag -v",
            "python3 scripts/checksums.py check",
            "gh workflow run release.yml",
            "publish=true",
            "complete verified artifact bundle",
        )
        for text in guide_required:
            with self.subTest(text=text):
                self.assertIn(text, self.guide)

        self.assertNotIn("git archive", self.guide)
        self.assertNotIn("git archive", self.preflight)
        ci_workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        archive_command = './scripts/create-source-archives.sh "$VERSION" dist'
        self.assertIn(archive_command, self.release_workflow)
        self.assertIn('./scripts/create-source-archives.sh "$version" dist', ci_workflow)
        self.assertNotIn("git archive", self.release_workflow)
        self.assertEqual(self.release_workflow.count("python3 scripts/checksums.py create"), 1)

    def test_github_release_commands_have_repository_context(self) -> None:
        publish_job = self.release_workflow.split("\n  publish-github:\n", 1)[1].split(
            "\n  publish-pypi:\n", 1
        )[0]
        self.assertIn("GH_REPO: ${{ github.repository }}", publish_job)

    def test_preflight_requires_a_clean_checkout_and_defers_linux_only_msan(self) -> None:
        self.assertIn("git status --porcelain --untracked-files=all", self.preflight)
        self.assertIn("release preflight requires a clean checkout", self.preflight)
        self.assertIn("if [[ $(uname -s) == Linux ]]", self.preflight)
        self.assertIn("MemorySanitizer is enforced by the Linux CI unit matrix.", self.preflight)

    def test_defines_the_complete_distribution_policy(self) -> None:
        published = (
            "dfc-core-$version.tar.gz",
            "dfc-core-$version.zip",
            "SHA256SUMS",
        )
        package_outputs = (
            "native libraries",
            "Android AAR",
            "NuGet package",
            "Python wheel",
            "Java/JNI",
            "Rust crates",
        )
        for artifact in published + package_outputs:
            with self.subTest(artifact=artifact):
                self.assertIn(artifact, self.guide)
        self.assertIn("release-artifacts.json", self.guide)
        self.assertIn("PyPI, NuGet, and crates.io use trusted publishing", self.guide)

    def test_requires_archive_inspection_and_source_entry_point_smokes(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        required = (
            "python3 scripts/check-release-artifacts.py inspect",
            "python3 scripts/check-release-artifacts.py smoke",
            "source-archives",
        )
        for text in required:
            with self.subTest(text=text):
                self.assertIn(text, self.guide + workflow)

    def test_android_archive_smoke_uses_shared_ndk_version_without_retries(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        gradle_properties = (ROOT / "bindings/android/gradle.properties").read_text(
            encoding="utf-8"
        )
        android_build = (ROOT / "bindings/android/dfc/build.gradle.kts").read_text(encoding="utf-8")

        installer = (ROOT / "scripts/install-android-ndk.sh").read_text(encoding="utf-8")

        self.assertRegex(gradle_properties, r"(?m)^dfc\.ndkVersion=\d+(?:\.\d+)+$")
        self.assertIn('providers.gradleProperty("dfc.ndkVersion").get()', android_build)
        self.assertEqual(workflow.count("./scripts/install-android-ndk.sh"), 2)
        self.assertEqual(workflow.count("cache: gradle"), 2)
        self.assertNotIn("for attempt in 1 2 3", workflow)
        self.assertNotIn("Android build attempt $attempt/3 failed", workflow)
        self.assertIn("if: matrix.entry_point == 'android'", workflow)
        self.assertNotIn("max_attempts", installer)
        self.assertNotIn('rm -rf "$ANDROID_SDK_ROOT/ndk/$ndk_version"', installer)

    def test_android_ndk_installer_fails_after_one_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sdk = root / "sdk"
            partial = sdk / "ndk" / "28.2.13676358"
            partial.mkdir(parents=True)
            (partial / "partial-download").touch()
            attempts = root / "attempts"
            fake_sdkmanager = sdk / "cmdline-tools" / "latest" / "bin" / "sdkmanager"
            fake_sdkmanager.parent.mkdir(parents=True)
            fake_sdkmanager.write_text(
                "#!/usr/bin/env bash\n"
                "count=0\n"
                '[[ -f "$SDKMANAGER_ATTEMPTS" ]] && count="$(cat "$SDKMANAGER_ATTEMPTS")"\n'
                "count=$((count + 1))\n"
                'printf "%s" "$count" > "$SDKMANAGER_ATTEMPTS"\n'
                "exit 1\n",
                encoding="utf-8",
            )
            fake_sdkmanager.chmod(0o755)
            environment = environ.copy()
            environment.update(
                {
                    "ANDROID_SDK_ROOT": str(sdk),
                    "SDKMANAGER_ATTEMPTS": str(attempts),
                }
            )

            result = subprocess.run(
                [str(ROOT / "scripts/install-android-ndk.sh")],
                check=False,
                env=environment,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(attempts.read_text(encoding="utf-8"), "1")
            self.assertTrue(partial.exists())

    def test_release_consumers_use_portable_install_locations(self) -> None:
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        native = (ROOT / "bindings/python/src/dfc_core/_native.py").read_text(encoding="utf-8")
        attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
        cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")

        self.assertIn('root="$PWD/stage/dfc-core-native-', workflow)
        self.assertIn('PATH="$root/bin:$PATH" ctest', workflow)
        self.assertIn("CIBW_ARCHS_WINDOWS: AMD64", workflow)
        self.assertIn("wheel_pattern='*cp312*win_amd64.whl'", workflow)
        self.assertIn('("libdfc.dll", "dfc.dll")', native)
        self.assertIn('package_path / "bin" / name', native)
        self.assertIn('package_path / "lib64" / name', native)
        self.assertIn('package_path.parent / "bin" / name', native)
        self.assertIn('package_path.parent / "lib64" / name', native)
        self.assertIn("*.dfc text eol=lf", attributes.splitlines())
        self.assertIn('CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded', cmake)

    def test_rust_package_owns_its_test_fixtures(self) -> None:
        fixture_dir = ROOT / "bindings/rust/dfc-core/tests/fixtures"
        fixtures = {
            "authentication-boundaries.txt": ROOT / "tests/authentication-boundaries.txt",
            "v8-minimal.dfcb": ROOT / "examples/credentials/v8-minimal.dfcb",
            "v8-minimal.dfc": ROOT / "examples/credentials/v8-minimal.dfc",
            "v8-maximal.dfcb": ROOT / "examples/credentials/v8-maximal.dfcb",
            "v8-maximal.dfc": ROOT / "examples/credentials/v8-maximal.dfc",
            "v8-auth-commands.dfcb": ROOT / "examples/credentials/v8-auth-commands.dfcb",
            "command-constructor-vectors.txt": ROOT / "tests/command-constructor-vectors.txt",
            "command-constructor-boundaries.txt": ROOT / "tests/command-constructor-boundaries.txt",
            "iso7816-helper-vectors.txt": ROOT / "tests/iso7816-helper-vectors.txt",
        }
        for name, canonical in fixtures.items():
            with self.subTest(fixture=name):
                self.assertEqual((fixture_dir / name).read_bytes(), canonical.read_bytes())

        sources = "\n".join(
            path.read_text(encoding="utf-8")
            for path in (ROOT / "bindings/rust/dfc-core/src").glob("*.rs")
        )
        self.assertNotIn("../../../../examples/", sources)
        self.assertNotIn("../../../../tests/", sources)

        manifest = (ROOT / "bindings/rust/dfc-core/Cargo.toml").read_text(encoding="utf-8")
        # These tests read files outside the package (the generated bindings, the committed
        # replay plans, the example credentials), so none may ship in the published crate.
        self.assertIn(
            'exclude = ["tests/generated_bindings.rs", "tests/replay_plans.rs", "tests/mifare.rs"]',
            manifest,
        )

    def test_rust_sys_package_contains_native_dependency_revision(self) -> None:
        manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn('"/tiny-crypto-c.rev"', manifest)


if __name__ == "__main__":
    unittest.main()
