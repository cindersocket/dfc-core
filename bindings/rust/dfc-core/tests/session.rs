//! End-to-end reader sessions against the emulated card.

use dfc_core::{
    AuthenticationMode, Command, CommunicationMode, Credential, Error, Framing, Reader, ReaderCard,
    ReaderError, Response, Transport, VirtualPicc, raw,
};

const MAXIMAL: &str = include_str!("fixtures/v8-maximal.dfc");
const APPLICATION: [u8; 3] = [0x01, 0x02, 0x03];
const KEY_0: [u8; 16] = [
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
];
const KEY_1: [u8; 16] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
];
const NEW_KEY: [u8; 16] = [0x5a; 16];
const RANDOM: [u8; 16] = [0x24; 16];
const DATA_FILE: u8 = 0x10;
const RECORD_FILE: u8 = 0x11;

/// The fixture's first application without the settings that restrict a session:
/// its secure-messaging restriction and its Transaction MAC file.
fn unrestricted() -> String {
    MAXIMAL
        .lines()
        .filter(|line| {
            !line.starts_with("Application 00 SM Disable:")
                && !line.starts_with("Application 00 File 05 ")
        })
        .map(|line| {
            line.replace(
                "Application 00 File Count: 6",
                "Application 00 File Count: 5",
            )
        })
        .fold(String::new(), |text, line| text + &line + "\n")
}

struct Card(VirtualPicc);

impl Transport for Card {
    type Error = Error;

    fn transceive(&mut self, command: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.exchange(command)
    }
}

fn reader_over(text: &str) -> Reader<Card> {
    let credential = Credential::parse_text(text).expect("fixture");
    let mut picc = VirtualPicc::from_credential(credential).expect("PICC");
    picc.activate().expect("activation");
    Reader::new(Card(picc), Framing::Iso7816).expect("reader")
}

fn send(
    reader: &mut Reader<Card>,
    command: &Command,
    mode: CommunicationMode,
) -> Result<Response, ReaderError<Error>> {
    reader.exchange(command, mode, None)
}

fn application_reader(text: &str) -> Reader<Card> {
    let mut reader = reader_over(text);
    send(
        &mut reader,
        &Command::select_application(APPLICATION),
        CommunicationMode::Plain,
    )
    .expect("select application");
    reader
}

fn authentication(reader: &Reader<Card>) -> AuthenticationMode {
    reader.state().expect("state").authentication()
}

#[test]
fn ev2_first_and_nonfirst_authentication() {
    let mut reader = application_reader(MAXIMAL);
    reader
        .authenticate_ev2(true, 0, &KEY_0, &RANDOM, &[])
        .expect("first");
    assert_eq!(authentication(&reader), AuthenticationMode::Ev2);
    let identifier = *reader
        .state()
        .expect("state")
        .ev2_transaction_identifier()
        .expect("identifier");
    reader
        .authenticate_ev2(false, 1, &KEY_1, &RANDOM, &[])
        .expect("non-first");
    let state = reader.state().expect("state");
    assert_eq!(state.key_number(), Some(1));
    assert_eq!(state.ev2_transaction_identifier(), Some(&identifier));
}

#[test]
fn iso7816_authentication() {
    let mut reader = application_reader(&unrestricted());
    reader
        .authenticate_iso7816(
            0x80,
            &KEY_0,
            raw::DFC_FFI_ISO_AUTH_AES as u8,
            &RANDOM,
            &[0x42; 16],
        )
        .expect("ISO 7816 authentication");
    assert_eq!(authentication(&reader), AuthenticationMode::Aes);
}

#[test]
fn nonfirst_counter_reset_needs_the_card_setting() {
    let text = MAXIMAL.replace(
        "Card Software Version: 04 01 01 03 00 1A 05\n",
        "Card Software Version: 04 01 01 03 00 1A 05\n\
         Card EV2 NonFirst Resets Command Counter: 1\n",
    );
    for told in [true, false] {
        let mut reader = application_reader(&text);
        reader
            .set_card(ReaderCard {
                nonfirst_resets_command_counter: told,
                ..ReaderCard::default()
            })
            .expect("card setting");
        reader.clear();
        send(
            &mut reader,
            &Command::select_application(APPLICATION),
            CommunicationMode::Plain,
        )
        .expect("select application");
        reader
            .authenticate_ev2(true, 0, &KEY_0, &RANDOM, &[])
            .expect("first");
        send(
            &mut reader,
            &Command::get_file_ids(),
            CommunicationMode::Mac,
        )
        .expect("first read");
        reader
            .authenticate_ev2(false, 0, &KEY_0, &RANDOM, &[])
            .expect("non-first");
        assert_eq!(
            reader.state().expect("state").ev2_command_counter(),
            Some(u32::from(!told))
        );
        let result = send(
            &mut reader,
            &Command::get_file_ids(),
            CommunicationMode::Mac,
        );
        assert_eq!(result.is_ok(), told, "{result:?}");
    }
}

#[test]
fn session_writes_reach_the_card() {
    let mut reader = application_reader(&unrestricted());
    for command in [
        Command {
            instruction: 0xcd,
            data: vec![DATA_FILE, 3, 0, 0, 8, 0, 0],
        },
        Command {
            instruction: 0xc1,
            data: vec![RECORD_FILE, 3, 0, 0, 4, 0, 0, 3, 0, 0],
        },
    ] {
        send(&mut reader, &command, CommunicationMode::Plain).expect("create file");
    }
    reader
        .authenticate_ev2(true, 0, &KEY_0, &RANDOM, &[])
        .expect("authentication");
    let mode = CommunicationMode::Enciphered;
    let commit = Command::commit_transaction(None);

    reader
        .write_data(DATA_FILE, 2, &[1, 2, 3, 4], mode)
        .expect("write data");
    let read = Command::read_data(DATA_FILE, 0, 8).expect("command");
    assert_eq!(
        send(&mut reader, &read, mode).expect("read data").data,
        [0, 0, 1, 2, 3, 4, 0, 0]
    );

    reader
        .write_record(RECORD_FILE, 0, &[5, 6, 7, 8], mode)
        .expect("write record");
    send(&mut reader, &commit, CommunicationMode::Plain).expect("commit record");
    reader
        .update_record(RECORD_FILE, 0, 1, &[9, 10], mode)
        .expect("update record");
    send(&mut reader, &commit, CommunicationMode::Plain).expect("commit update");
    let records = Command::read_records(RECORD_FILE, 0, 1).expect("command");
    assert_eq!(
        send(&mut reader, &records, mode).expect("read record").data,
        [5, 9, 10, 8]
    );
}

fn assert_key_1_is_the_new_key(reader: &mut Reader<Card>) {
    reader
        .authenticate_ev2(true, 1, &NEW_KEY, &RANDOM, &[])
        .expect("authentication with the new key");
}

fn change_key_command(instruction: u8, prefix: &[u8], cryptogram: Vec<u8>) -> Command {
    let mut data = prefix.to_vec();
    data.extend(cryptogram);
    Command { instruction, data }
}

#[test]
fn change_key_under_an_aes_session() {
    let mut reader = application_reader(&unrestricted());
    reader
        .authenticate(0xaa, 0, &KEY_0, &RANDOM)
        .expect("authentication");
    let cryptogram = reader
        .change_key_cryptogram(1, &NEW_KEY, Some(&KEY_1), true, 7)
        .expect("cryptogram");
    let command = change_key_command(0xc4, &[1], cryptogram);
    send(&mut reader, &command, CommunicationMode::Plain).expect("ChangeKey");
    assert_key_1_is_the_new_key(&mut reader);
}

#[test]
fn change_key_under_an_ev2_session() {
    let mut reader = application_reader(MAXIMAL);
    reader
        .authenticate_ev2(true, 0, &KEY_0, &RANDOM, &[])
        .expect("authentication");
    let data = reader
        .change_key_ev2_data(0, 1, &NEW_KEY, Some(&KEY_1), 7)
        .expect("data");
    let command = change_key_command(0xc6, &[], data);
    send(&mut reader, &command, CommunicationMode::Plain).expect("ChangeKeyEV2");
    assert_key_1_is_the_new_key(&mut reader);
}

#[test]
fn delegated_application_is_created_on_the_card() {
    let key = |first: u8| -> [u8; 16] { core::array::from_fn(|i| first + i as u8) };
    let mut reader = reader_over(MAXIMAL);
    let applications = || {
        Credential::parse_text(MAXIMAL)
            .expect("fixture")
            .application_count()
    };
    send(
        &mut reader,
        &Command::select_application([0; 3]),
        CommunicationMode::Plain,
    )
    .expect("select PICC");
    reader
        .authenticate_ev2(true, 0x10, &key(0x40), &RANDOM, &[])
        .expect("DAM authentication");
    // AID, slot 1, slot version 0, quota 64, key settings 1 and 2.
    let header = [0x0a, 0x0b, 0x0c, 1, 0, 0, 64, 0, 0x0f, 0x81];
    reader
        .create_delegated_application(&header, &key(0x60), &key(0x50), &[7; 7], &NEW_KEY, 3)
        .expect("delegated application");
    let card = reader.transport_mut().0.export().expect("export");
    assert_eq!(card.application_count(), applications() + 1);
    let created = card.application(applications()).expect("application");
    assert_eq!(created.delegated_slot_number, 1);
    assert_eq!(created.delegated_quota_limit, 64);

    reader
        .authenticate_ev2(true, 0x10, &key(0x40), &RANDOM, &[])
        .expect("DAM authentication");
    let data = reader
        .delete_delegated_application_data(&[0x0a, 0x0b, 0x0c], &key(0x50))
        .expect("data");
    let delete = Command {
        instruction: 0xda,
        data,
    };
    send(&mut reader, &delete, CommunicationMode::Plain).expect("DeleteApplication");
    let card = reader.transport_mut().0.export().expect("export");
    assert_eq!(card.application_count(), applications());
}

#[test]
fn iso_commands_run_under_the_session() {
    let mut reader = application_reader(&unrestricted());
    let select = |name: &[u8]| {
        let mut apdu = vec![0x00, 0xa4, 0x04, 0x0c, name.len() as u8];
        apdu.extend_from_slice(name);
        apdu
    };
    reader
        .iso_exchange(
            &select(&[0xd2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x00]),
            CommunicationMode::Plain,
        )
        .expect("select the card");
    assert_eq!(reader.status_word(), 0x9000);
    assert!(matches!(
        reader.iso_exchange(&select(&[0x12, 0x34]), CommunicationMode::Plain),
        Err(ReaderError::Card(0x82))
    ));
    assert_eq!(reader.status_word(), 0x6a82);
}

#[test]
fn card_refuses_an_unauthenticated_write_and_a_wrong_key() {
    let mut reader = application_reader(&unrestricted());
    let create = Command {
        instruction: 0xcd,
        data: vec![DATA_FILE, 3, 0, 0, 8, 0, 0],
    };
    send(&mut reader, &create, CommunicationMode::Plain).expect("create file");
    let read = Command::read_data(DATA_FILE, 0, 8).expect("command");
    assert!(matches!(
        send(&mut reader, &read, CommunicationMode::Plain),
        Err(ReaderError::Card(0xae))
    ));
    assert!(matches!(
        reader.authenticate_ev2(true, 0, &KEY_1, &RANDOM, &[]),
        Err(ReaderError::Card(0xae))
    ));
    assert_eq!(authentication(&reader), AuthenticationMode::None);
    reader
        .authenticate_ev2(true, 0, &KEY_0, &RANDOM, &[])
        .expect("authentication");
    assert_eq!(
        send(&mut reader, &read, CommunicationMode::Enciphered)
            .expect("read")
            .data,
        [0; 8]
    );
}
