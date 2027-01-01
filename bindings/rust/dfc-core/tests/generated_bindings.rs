use std::{fs, path::Path};

#[test]
fn checked_in_bindings_match_the_complete_c_header() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo = crate_dir.join("../../..");
    // The MIFARE header includes dfc_ffi.h, so this covers both.
    let header = repo.join("ffi/dfc_ffi_mifare.h");
    let checked_in = repo.join("bindings/rust/dfc-core-sys/src/bindings.rs");

    let generated = bindgen::Builder::default()
        .header(header.to_string_lossy())
        .allowlist_function("dfc_.*")
        .allowlist_type("DfcFfi.*")
        .allowlist_var("DFC_FFI_.*")
        .use_core()
        .layout_tests(false)
        .derive_default(true)
        .no_copy("DfcFfiDiagnosticSnapshot")
        .no_debug("DfcFfiDiagnosticSnapshot")
        .no_default("DfcFfiDiagnosticSnapshot")
        .formatter(bindgen::Formatter::Prettyplease)
        .generate()
        .expect("generate Rust bindings from ffi/dfc_ffi.h")
        .to_string();
    let checked_in = fs::read_to_string(checked_in).expect("read checked-in Rust bindings");

    if checked_in != generated {
        let mismatch = checked_in
            .lines()
            .zip(generated.lines())
            .position(|(checked_in, generated)| checked_in != generated)
            .map_or_else(
                || checked_in.lines().count().min(generated.lines().count()) + 1,
                |index| index + 1,
            );
        let checked_in_line = checked_in
            .lines()
            .nth(mismatch - 1)
            .unwrap_or("<end of file>");
        let generated_line = generated
            .lines()
            .nth(mismatch - 1)
            .unwrap_or("<end of file>");
        panic!(
            "checked-in Rust bindings differ from pinned bindgen 0.73.2 at line {mismatch}: \
             checked in `{checked_in_line}`, generated `{generated_line}`; run \
             bindings/rust/regenerate-bindings.sh and commit the complete generated output"
        );
    }
}
