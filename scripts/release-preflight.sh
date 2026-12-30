#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
tiny_dir="$repo_root/dependencies/tiny-crypto-c"
pic_build_dir="$repo_root/build-cmake-pic"

cd "$repo_root"
if [[ -n $(git status --porcelain --untracked-files=all) ]]; then
    echo "release preflight requires a clean checkout" >&2
    exit 2
fi

./scripts/check-format.sh
python3 tests/test_check_c_format.py
python3 tests/test_check_decoder_registry.py
python3 tests/test_check_docs.py
python3 tests/test_binding_documentation_ci.py
python3 tests/check_desfire_vectors.py
python3 tests/test_check_desfire_vectors.py
python3 tests/check_iso_dep_block_numbers.py
python3 tests/test_check_iso_dep_block_numbers.py
python3 tests/test_check_virtual_picc_staging.py
python3 tests/test_check_physical_vectors.py
python3 tests/test_check_stack_usage.py
python3 tests/test_ci_unit_workflow.py
python3 tests/test_act_runner.py
python3 tests/test_binding_feature_parity.py
python3 tests/test_rust_target_init.py
python3 tests/test_makefile_contract.py
python3 tests/test_build_config_gates.py
python3 tests/check_source_inventory.py
python3 tests/test_source_inventory.py
python3 tests/test_native_coverage.py
python3 tests/test_format_tooling.py
python3 tests/test_ffi_generator.py
python3 tests/test_android_minification.py
python3 tests/test_check_version.py
python3 tests/test_checksums.py
python3 tests/test_release_artifacts.py
python3 tests/test_release_process.py
python3 tests/test_release_inventory.py
python3 tests/test_dependency_graph.py
python3 tests/test_dependabot_config.py
python3 tests/test_security_policy.py
python3 tests/test_optimized_policy_gates.py
python3 tests/test_java_test_runner.py
python3 scripts/check-docs.py
python3 scripts/check-version.py
./scripts/check-cargo-package.sh

./scripts/fetch-tiny-crypto.sh "$tiny_dir"
python3 tests/test_flipper_package.py
TINY_CRYPTO_DIR="$tiny_dir" DFC_CMAKE_PIC_BUILD_DIR="$pic_build_dir" \
    python3 scripts/check-cmake-pic.py
TINY_CRYPTO_DIR="$tiny_dir" ./scripts/check-embedded-footprint.sh
TINY_CRYPTO_DIR="$tiny_dir" python3 tests/test_flipper_package.py

run_unit_profile() {
    make -C tests clean
    make -C tests test "$@"
}

run_unit_profile CRYPTO_BACKEND=mbedtls
run_unit_profile CRYPTO_BACKEND=mbedtls SANITIZE=address,undefined
run_unit_profile CRYPTO_BACKEND=tiny TINY_CRYPTO_DIR=../dependencies/tiny-crypto-c
run_unit_profile CRYPTO_BACKEND=tiny TINY_CRYPTO_DIR=../dependencies/tiny-crypto-c \
    SANITIZE=address,undefined
if [[ $(uname -s) == Linux ]]; then
    run_unit_profile CRYPTO_BACKEND=tiny TINY_CRYPTO_DIR=../dependencies/tiny-crypto-c \
        SANITIZE=memory CC=clang
else
    echo "MemorySanitizer is enforced by the Linux CI unit matrix."
fi
run_unit_profile CRYPTO_BACKEND=tiny TINY_CRYPTO_DIR=../dependencies/tiny-crypto-c RELEASE=1

cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p dfc-core --features mifare --test mifare
cargo clippy -p dfc-core --features mifare --all-targets -- -D warnings
./scripts/check-binding-examples.sh
DfcNativeDirectory="$pic_build_dir/shared" bash scripts/test-dotnet.sh
(cd bindings/python && uv run --frozen --extra test pytest)
./scripts/test-java.sh
(cd bindings/android && ./gradlew --no-daemon \
    :dfc:assembleRelease :sample:assembleRelease :dfc:lintRelease :dfc:testMismatchUnitTest)

echo "Release preflight passed. Require the complete GitHub Actions matrix before tagging."
