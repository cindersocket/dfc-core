//! A credential rebuilt from the structures keeps everything.

use dfc_core::{Credential, raw};

fn rebuild(source: &Credential) -> Credential {
    let mut copy = Credential::new().expect("empty credential");
    copy.set_card(&source.card().expect("card")).expect("card");
    let picc = source.picc_settings().expect("PICC");
    copy.set_picc_settings(&picc).expect("PICC");
    let applications: Vec<_> = (0..source.application_count())
        .map(|index| source.application(index).expect("application"))
        .collect();
    for application in &applications {
        copy.add_application(application).expect("application");
    }
    for index in 0..source.file_count() {
        let file = source.file(index).expect("file");
        let added = copy.add_file(&file).expect("file");
        let data = source.file_data(index).expect("data");
        if !data.is_empty() {
            copy.set_file_data(added, &data).expect("data");
        }
    }
    let owners = core::iter::once((raw::DFC_FFI_OWNER_PICC, picc.num_keys, 1)).chain(
        applications.iter().enumerate().map(|(index, application)| {
            let sets = application.num_key_sets.max(1);
            (index as i32, application.num_keys, sets)
        }),
    );
    for (owner, keys, sets) in owners {
        for set in 0..sets {
            for slot in 0..keys {
                let key = source.key(owner, set, slot).expect("key");
                copy.set_key(owner, set, slot, &key).expect("key");
            }
        }
    }
    copy.set_optional_fields(&source.optional_fields().expect("optional fields"))
        .expect("optional fields");
    copy.finish().expect("valid copy");
    copy
}

#[test]
fn rebuilding_keeps_sdm_settings() {
    let source = Credential::parse_text(include_str!("fixtures/v8-maximal.dfc")).expect("fixture");
    let text = source.write_text().expect("text");
    assert!(text.contains("Application 00 File 00 SDM Counter Limit: 1000\n"));
    assert_eq!(rebuild(&source).write_text().expect("text"), text);
}

#[test]
fn rebuilding_keeps_the_optional_fields() {
    const DEFAULT_KEY: &str = "PICC Default Key: 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 \
                               00 00 00 00 00 00 00 00 02\n";
    let text = format!(
        "Filetype: DFC Credential\n\
         Version: 8\n\
         Card Generation: EV1\n\
         Card Storage: 2048\n\
         UID: 04 22 33 44 55 66 77\n\
         UID Provenance: Random\n\
         PICC Key Settings 1: 0F\n\
         PICC Key Settings 2: 01\n\
         PICC Authentication Commands: D40, ISO\n\
         PICC Preferred Authentication Command: D40\n\
         PICC Key Count: 1\n\
         PICC Key 00: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\n\
         PICC Key 00 Version: 00\n\
         {DEFAULT_KEY}\
         PICC File Count: 0\n\
         Application Count: 0\n"
    );
    let source = Credential::parse_text(&text).expect("default key");
    assert!(!source.optional_fields().expect("fields").is_empty());
    let mut copy = rebuild(&source);
    assert!(copy.write_text().expect("text").contains(DEFAULT_KEY));
    copy.set_optional_fields(&[]).expect("remove");
    assert!(
        !copy
            .write_text()
            .expect("text")
            .contains("PICC Default Key")
    );
}
