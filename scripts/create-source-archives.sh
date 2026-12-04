#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 VERSION OUTPUT_DIRECTORY" >&2
    exit 2
fi

readonly version="$1"
readonly output_directory="$2"
readonly root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
archive_ref=HEAD
temporary_index_directory=

cleanup() {
    if [[ -n "$temporary_index_directory" ]]; then
        rm -rf -- "$temporary_index_directory"
    fi
}
trap cleanup EXIT

cd "$root"
if [[ "${ACT:-}" == "true" ]]; then
    temporary_index_directory="$(mktemp -d)"
    export GIT_INDEX_FILE="$temporary_index_directory/index"
    git read-tree HEAD
    git add -A
    archive_ref="$(git write-tree)"
    echo "act: source archives include the current tracked and unignored worktree"
fi

mkdir -p "$output_directory"
git archive --format=tar.gz --prefix="dfc-core-$version/" \
    -o "$output_directory/dfc-core-$version.tar.gz" "$archive_ref"
git archive --format=zip --prefix="dfc-core-$version/" \
    -o "$output_directory/dfc-core-$version.zip" "$archive_ref"
