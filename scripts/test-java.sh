#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
build_dir=${DFC_JAVA_BUILD_DIR:-"$repo_root/build-jni"}
mismatch_dir=${DFC_JAVA_MISMATCH_BUILD_DIR:-"$repo_root/build-jni-mismatch"}
classes_dir="$build_dir/java"

cd "$repo_root"
mifare=$(bash scripts/mifare-definitions.sh)
export DFC_EXPECT_MIFARE=1
cmake -S . -B "$build_dir" -DCMAKE_BUILD_TYPE=Release \
    -DDFC_BUILD_SHARED=OFF -DDFC_BUILD_TESTS=OFF -DDFC_BUILD_JNI=ON \
    -DDFC_WARNINGS_AS_ERRORS=ON -DDFC_FEATURE_DEFINITIONS="$mifare" \
    -DDFC_ROLE=simulator -DDFC_PROFILE=full_ev3 -DDFC_CRYPTO=mbedtls
cmake --build "$build_dir" --parallel
cmake -S . -B "$mismatch_dir" -DCMAKE_BUILD_TYPE=Release \
    -DDFC_BUILD_SHARED=OFF -DDFC_BUILD_TESTS=OFF -DDFC_BUILD_JNI=ON \
    -DDFC_WARNINGS_AS_ERRORS=ON -DDFC_FEATURE_DEFINITIONS="$mifare" \
    -DDFC_ROLE=simulator -DDFC_PROFILE=full_ev3 -DDFC_CRYPTO=mbedtls \
    -DCMAKE_C_FLAGS=-DDFC_FFI_TEST_LAYOUT_FINGERPRINT_XOR=1
cmake --build "$mismatch_dir" --parallel

mkdir -p "$classes_dir"
javac --release 17 -d "$classes_dir" \
    bindings/java/src/main/java/com/cindersocket/dfc/*.java \
    tests/java/*.java \
    examples/java/DfcTransceiveExample.java
python3 scripts/run-java-tests.py \
    --classes "$classes_dir" \
    --native "$build_dir" \
    --mismatch-native "$mismatch_dir"
java -Xcheck:jni -Djava.library.path="$build_dir" -cp "$classes_dir" DfcTransceiveExample \
    examples/credentials/v8-minimal.dfc
javadoc -quiet -public -Xdoclint:all -Werror \
    -d "$build_dir/javadoc" \
    bindings/java/src/main/java/com/cindersocket/dfc/*.java
