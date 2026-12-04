#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
tiny_dir=${1:-"$repo_root/dependencies/tiny-crypto-c"}
revision=$(tr -d '[:space:]' < "$repo_root/tiny-crypto-c.rev")

mkdir -p "$(dirname "$tiny_dir")"
if [[ ! -d "$tiny_dir/.git" ]]; then
    git init "$tiny_dir"
    git -C "$tiny_dir" remote add origin https://github.com/mistial-dev/tiny-crypto-c.git
fi
git -C "$tiny_dir" fetch --depth=1 origin "$revision"
git -C "$tiny_dir" checkout --detach "$revision"
"$repo_root/scripts/verify-tiny-crypto.sh" "$tiny_dir"
