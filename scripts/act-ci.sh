#!/usr/bin/env bash
set -euo pipefail

readonly image="dfc-core-act:24.04"
readonly root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

docker build --platform linux/amd64 --tag "$image" "$root/.act"

cd "$root"
exec act "$@"
