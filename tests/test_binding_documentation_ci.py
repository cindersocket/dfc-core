"""Keep strict binding API-documentation gates in their intended CI jobs."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
DOTNET_SCRIPT = (ROOT / "scripts/test-dotnet.sh").read_text(encoding="utf-8")
JAVA_SCRIPT = (ROOT / "scripts/test-java.sh").read_text(encoding="utf-8")

JAVA_DOCS = """javadoc -quiet -public -Xdoclint:all -Werror \\
    -d "$build_dir/javadoc" \\
    bindings/java/src/main/java/com/cindersocket/dfc/*.java"""
JAVA_DOCS_README = JAVA_DOCS.replace('"$build_dir/javadoc"', "build-jni/javadoc")
ANDROID_DOCS = "./gradlew --no-daemon :dfc:androidJavadocs"
DOTNET_BUILD = "dotnet test bindings/dotnet/Dfc.sln -c Release"
DOTNET_TEST_RUNNER = "bash scripts/test-dotnet.sh"
PYTHON_DOCS = "python3 scripts/check-docs.py"
RUSTDOC_HOSTED = "cargo rustdoc -p dfc-core --lib -- -D warnings"
RUSTDOC_TARGET = """cargo rustdoc -p dfc-core --lib --no-default-features \\
            --features system,role-target,profile-full-ev3 -- -D warnings"""

JOB_COMMANDS = {
    "java": (JAVA_DOCS,),
    "android": (ANDROID_DOCS,),
    "dotnet": (DOTNET_TEST_RUNNER,),
    "python": (PYTHON_DOCS,),
    "rust": (RUSTDOC_HOSTED, RUSTDOC_TARGET),
    "rust-msrv": (RUSTDOC_HOSTED, RUSTDOC_TARGET),
}


def normalized(value: str) -> str:
    """Collapse YAML shell layout while preserving command token order."""

    return " ".join(value.replace("\\\n", " ").split())


def job_body(workflow: str, job: str) -> str:
    """Return one top-level workflow job without neighboring job content."""

    match = re.search(
        rf"(?ms)^  {re.escape(job)}:\n(?P<body>.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
        workflow,
    )
    if match is None:
        raise AssertionError(f"missing workflow job: {job}")
    return match.group("body")


def documentation_gate_failures(workflow: str, java_script: str = JAVA_SCRIPT) -> list[str]:
    """Report required commands that moved out of or vanished from their job."""

    failures: list[str] = []
    for job, commands in JOB_COMMANDS.items():
        body = normalized(job_body(workflow, job))
        command_source = normalized(java_script) if job == "java" else body
        if job == "java" and "run: ./scripts/test-java.sh" not in body:
            failures.append("java: ./scripts/test-java.sh")
        for command in commands:
            if normalized(command) not in command_source:
                failures.append(f"{job}: {normalized(command)}")
    return failures


class BindingDocumentationCiTests(unittest.TestCase):
    def test_strict_commands_run_in_their_intended_jobs(self) -> None:
        self.assertEqual(documentation_gate_failures(WORKFLOW), [])

    def test_moving_any_command_to_another_job_is_rejected(self) -> None:
        for job, commands in JOB_COMMANDS.items():
            for command in commands:
                with self.subTest(job=job, command=normalized(command)):
                    body = job_body(WORKFLOW, job)
                    source = JAVA_SCRIPT if job == "java" else body
                    self.assertIn(command, source)
                    moved_source = source.replace(command, "", 1)
                    mutated = WORKFLOW + "\n" + command
                    java_script = moved_source if job == "java" else JAVA_SCRIPT
                    if job != "java":
                        mutated = WORKFLOW.replace(body, moved_source, 1) + "\n" + command
                    self.assertIn(
                        f"{job}: {normalized(command)}",
                        documentation_gate_failures(mutated, java_script),
                    )

    def test_removing_any_command_is_rejected(self) -> None:
        for job, commands in JOB_COMMANDS.items():
            for command in commands:
                with self.subTest(job=job, command=normalized(command)):
                    body = job_body(WORKFLOW, job)
                    source = JAVA_SCRIPT if job == "java" else body
                    self.assertIn(command, source)
                    removed_source = source.replace(command, "", 1)
                    mutated = WORKFLOW
                    java_script = removed_source if job == "java" else JAVA_SCRIPT
                    if job != "java":
                        mutated = WORKFLOW.replace(body, removed_source, 1)
                    self.assertIn(
                        f"{job}: {normalized(command)}",
                        documentation_gate_failures(mutated, java_script),
                    )

    def test_java_script_cannot_be_removed_from_its_job(self) -> None:
        mutated = WORKFLOW.replace("run: ./scripts/test-java.sh", "run: true", 1)
        self.assertIn("java: ./scripts/test-java.sh", documentation_gate_failures(mutated))

    def test_java_javadocs_are_strict_and_documented_locally(self) -> None:
        readme = normalized((ROOT / "bindings/java/README.md").read_text(encoding="utf-8"))
        self.assertIn(normalized(JAVA_DOCS_README), readme)

    def test_android_javadocs_are_strict_and_documented_locally(self) -> None:
        readme = (ROOT / "bindings/android/README.md").read_text(encoding="utf-8")
        self.assertIn(ANDROID_DOCS, readme)
        gradle = (ROOT / "bindings/android/dfc/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn('addBooleanOption("Xdoclint:all", true)', gradle)
        self.assertIn('addBooleanOption("Werror", true)', gradle)
        self.assertIn("isFailOnError = true", gradle)

    def test_rustdoc_commands_are_documented_locally(self) -> None:
        readme = normalized((ROOT / "bindings/rust/README.md").read_text(encoding="utf-8"))
        self.assertIn(normalized(RUSTDOC_HOSTED), readme)
        self.assertIn(normalized(RUSTDOC_TARGET), readme)

    def test_python_public_docs_are_checked_and_documented_locally(self) -> None:
        readme = (ROOT / "bindings/python/README.md").read_text(encoding="utf-8")
        self.assertIn(PYTHON_DOCS, readme)

    def test_dotnet_xml_docs_and_missing_comment_errors_are_enabled(self) -> None:
        project = (ROOT / "bindings/dotnet/src/Dfc/Dfc.csproj").read_text(encoding="utf-8")
        readme = (ROOT / "bindings/dotnet/README.md").read_text(encoding="utf-8")
        self.assertIn("<GenerateDocumentationFile>true</GenerateDocumentationFile>", project)
        self.assertIn("<WarningsAsErrors>$(WarningsAsErrors);CS1591</WarningsAsErrors>", project)
        self.assertIn(DOTNET_BUILD, DOTNET_SCRIPT)
        self.assertIn(DOTNET_BUILD, readme)
        for source in (ROOT / "bindings/dotnet/src/Dfc").rglob("*.cs"):
            if "bin" in source.parts or "obj" in source.parts:
                continue
            self.assertNotIn("#pragma warning disable CS1591", source.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
