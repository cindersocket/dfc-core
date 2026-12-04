#!/usr/bin/env bash
set -euo pipefail

readonly root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly output="${1:-$root/mismatch}"

cmake -S "$root" -B "$root/build-mismatch" -DCMAKE_BUILD_TYPE=Release \
    -DDFC_ROLE=simulator -DDFC_PROFILE=full_ev3 -DDFC_CRYPTO=tiny \
    -DDFC_TINY_CRYPTO_DIR="$root/dependencies/tiny-crypto-c" \
    -DDFC_BUILD_TESTS=OFF \
    -DCMAKE_C_FLAGS=-DDFC_FFI_TEST_LAYOUT_FINGERPRINT_XOR=1
cmake --build "$root/build-mismatch" --parallel --target dfc
mkdir -p "$output"
cp "$root/build-mismatch/libdfc.so" "$output/"
cp "$root/build-mismatch/libdfc.so.2" "$output/"
