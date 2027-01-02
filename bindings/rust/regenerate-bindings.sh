#!/bin/sh
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
if ! command -v bindgen >/dev/null 2>&1 ||
    [ "$(bindgen --version)" != "bindgen 0.73.2" ]; then
    cargo install bindgen-cli --version 0.73.2 --locked
fi
# The MIFARE header includes dfc_ffi.h, so this covers both.
bindgen "$repo/ffi/dfc_ffi_mifare.h" \
    --allowlist-function 'dfc_.*' \
    --allowlist-type 'DfcFfi.*' \
    --allowlist-var 'DFC_FFI_.*' \
    --use-core \
    --no-layout-tests \
    --with-derive-default \
    --no-copy 'DfcFfiDiagnosticSnapshot' \
    --no-debug 'DfcFfiDiagnosticSnapshot' \
    --no-default 'DfcFfiDiagnosticSnapshot' \
    --formatter prettyplease \
    --output "$repo/bindings/rust/dfc-core-sys/src/bindings.rs"
