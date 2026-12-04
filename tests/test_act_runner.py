"""Keep local act support isolated from hosted GitHub runners."""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class ActRunnerTests(unittest.TestCase):
    def test_local_image_is_pinned_and_supplies_cmake(self) -> None:
        dockerfile = (ROOT / ".act/Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(dockerfile.splitlines()[0], r"^FROM [^\s]+@sha256:[0-9a-f]{64}$")
        self.assertIn("install --yes --no-install-recommends cmake", dockerfile)

    def test_act_options_do_not_modify_the_github_workflow(self) -> None:
        config = (ROOT / ".actrc").read_text(encoding="utf-8")
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("-P ubuntu-24.04=dfc-core-act:24.04", config)
        self.assertIn("--container-architecture linux/amd64", config)
        self.assertIn("--pull=false", config)
        self.assertNotIn("dfc-core-act", workflow)

    def test_wrapper_builds_the_image_before_act(self) -> None:
        wrapper = (ROOT / "scripts/act-ci.sh").read_text(encoding="utf-8")
        self.assertLess(wrapper.index("docker build"), wrapper.index('exec act "$@"'))

    def test_source_archives_snapshot_dirty_act_worktrees_only(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        archive = (ROOT / "scripts/create-source-archives.sh").read_text(encoding="utf-8")
        self.assertIn('./scripts/create-source-archives.sh "$version" dist', workflow)
        self.assertIn('if [[ "${ACT:-}" == "true" ]]', archive)
        self.assertIn('export GIT_INDEX_FILE="$temporary_index_directory/index"', archive)
        self.assertIn("git add -A", archive)
        self.assertIn('archive_ref="$(git write-tree)"', archive)
        self.assertIn("archive_ref=HEAD", archive)

    def test_layout_fixture_stays_local_under_act(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("./scripts/build-layout-mismatch.sh mismatch", workflow)
        self.assertIn("if: ${{ !env.ACT }}", workflow)
        self.assertGreaterEqual(workflow.count("if: ${{ env.ACT }}"), 4)


if __name__ == "__main__":
    unittest.main()
