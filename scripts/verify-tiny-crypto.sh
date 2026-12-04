#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
tiny_dir=${1:-"$repo_root/dependencies/tiny-crypto-c"}
revision=$(tr -d '[:space:]' < "$repo_root/tiny-crypto-c.rev")

if [[ ! $revision =~ ^[0-9a-f]{40}$ ]]; then
    echo "tiny-crypto-c.rev must contain one full commit revision" >&2
    exit 2
fi
if [[ ! -f "$tiny_dir/src/aes.c" || ! -d "$tiny_dir/.git" ]]; then
    echo "tiny-crypto-c checkout not found at $tiny_dir" >&2
    exit 2
fi
if [[ $(git -C "$tiny_dir" rev-parse HEAD) != "$revision" ]]; then
    echo "tiny-crypto-c must be checked out at $revision" >&2
    exit 2
fi
if [[ -n $(git -C "$tiny_dir" status --porcelain --untracked-files=all -- src) ]]; then
    echo "tiny-crypto-c source checkout must be clean" >&2
    exit 2
fi
