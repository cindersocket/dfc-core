use std::{collections::BTreeMap, fs, path::Path};

fn is_reader_status(name: &str) -> bool {
    name.starts_with("DFC_FFI_READER_")
        && !name.starts_with("DFC_FFI_READER_FRAMING_")
        && name != "DFC_FFI_READER_MAX_CLEAR_HEADER_LENGTH"
}

fn parse_header(path: &Path) -> BTreeMap<String, u32> {
    let source = fs::read_to_string(path).expect("read dfc_ffi.h");
    source
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "#define" {
                return None;
            }
            let name = fields.next()?;
            if !is_reader_status(name) {
                return None;
            }
            let value = fields
                .next()?
                .parse()
                .unwrap_or_else(|_| panic!("{name} must have an integer value"));
            Some((name.to_owned(), value))
        })
        .collect()
}

fn parse_rust_bindings(path: &Path) -> BTreeMap<String, u32> {
    let source = fs::read_to_string(path).expect("read checked-in Rust bindings");
    source
        .lines()
        .filter_map(|line| {
            let line = line.strip_prefix("pub const DFC_FFI_READER_")?;
            let (suffix, value) = line.split_once(": u32 = ")?;
            let name = format!("DFC_FFI_READER_{suffix}");
            if !is_reader_status(&name) {
                return None;
            }
            let value = value
                .strip_suffix(';')?
                .parse()
                .unwrap_or_else(|_| panic!("DFC_FFI_READER_{suffix} must have an integer value"));
            Some((name, value))
        })
        .collect()
}

#[test]
fn checked_in_reader_status_bindings_match_the_c_header() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo = crate_dir.join("../../..");
    let header = parse_header(&repo.join("ffi/dfc_ffi.h"));
    let bindings = parse_rust_bindings(&repo.join("bindings/rust/dfc-core-sys/src/bindings.rs"));

    assert_eq!(bindings, header, "regenerate the checked-in Rust bindings");
    assert_eq!(header.get("DFC_FFI_READER_OK"), Some(&0));
    assert_eq!(header.get("DFC_FFI_READER_PENDING"), Some(&1));
    assert_eq!(header.len(), 8, "reader status family changed");
}

#[test]
fn reader_result_data_uses_a_mutable_exchange_handle() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo = crate_dir.join("../../..");
    let bindings = fs::read_to_string(repo.join("bindings/rust/dfc-core-sys/src/bindings.rs"))
        .expect("read checked-in Rust bindings");
    let declaration = bindings
        .split("pub fn dfc_ffi_reader_result_data(")
        .nth(1)
        .and_then(|tail| tail.split(");").next())
        .expect("reader result-data declaration");
    assert!(declaration.contains("exchange: *mut DfcFfiReaderExchange"));
    assert!(!declaration.contains("exchange: *const DfcFfiReaderExchange"));
}
