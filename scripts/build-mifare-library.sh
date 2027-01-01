#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 CinderSocket
# Builds a shared library with every MIFARE card, for the binding tests that need one.
set -euo pipefail

readonly root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly output="${1:-$root/build-mifare}"

cmake -S "$root" -B "$output" -DCMAKE_BUILD_TYPE=Release \
    -DDFC_ROLE=simulator -DDFC_PROFILE=full_ev3 -DDFC_CRYPTO=tiny \
    -DDFC_TINY_CRYPTO_DIR="${TINY_CRYPTO_DIR:-$root/dependencies/tiny-crypto-c}" \
    -DDFC_BUILD_TESTS=OFF -DDFC_WARNINGS_AS_ERRORS=ON \
    -DDFC_FEATURE_DEFINITIONS="$(bash "$root/scripts/mifare-definitions.sh")"
cmake --build "$output" --parallel --target dfc
