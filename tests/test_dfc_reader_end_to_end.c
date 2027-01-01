// One card's life, driven by the client alone: every command goes through
// dfc_command and dfc_reader, and the card is the emulator.
//
// Copyright (c) 2026 CinderSocket
// SPDX-License-Identifier: GPL-2.0-or-later

#include "dfc_reader_test_link.h"

#include "dfc_response.h"
#include "dfc_sdm.h"

#include <string.h>

#define COMMAND(call) munit_assert_int(call, ==, DfcCommandOk)
#define OK(expr)      munit_assert_int(expr, ==, DfcReaderOk)
#define REFUSED(expr) munit_assert_int(expr, ==, DfcReaderCardError)

enum {
    FileStandard = 1,
    FileBackup,
    FileValue,
    FileLinear,
    FileCyclic,
    FileTransactionMac,
    FileSpare,
};

static const uint8_t ZERO_KEY[24] = {0};
static const uint8_t NEW_KEY[16] = {0x4E, 0x65, 0x77, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13};
static const uint8_t AID_NEW[3] = {0x00, 0x00, 0x10};
static const uint8_t AID_SETS[3] = {0x00, 0x00, 0x20};
// CreateApplication and DeleteApplication take the octets as the wire has them.
static const uint8_t WIRE_AID_NEW[3] = {0x10, 0x00, 0x00};

static DfcReaderExchange ex;
static DfcCommand command;

static DfcReaderStatus run(Link* link, uint8_t comm) {
    return link_send(link, &command, comm, &ex);
}

static const uint8_t* result(size_t expected) {
    size_t length = 0;
    const uint8_t* data = dfc_reader_result_data(&ex, &length);
    munit_assert_size(length, ==, expected);
    return data;
}

static size_t result_length(void) {
    size_t length = 0;
    (void)dfc_reader_result_data(&ex, &length);
    return length;
}

static DfcReaderStatus login_aes(Link* link, uint8_t key_no, const uint8_t* key) {
    return authenticate(link, DFC_CMD_AUTHENTICATE_AES, key_no, key, 16);
}

static void change_key(Link* link, uint8_t key_no, const uint8_t* new_key, const uint8_t* old) {
    uint8_t cryptogram[DFC_COMMAND_MAX_DATA];
    size_t length = 0;
    OK(dfc_reader_change_key_cryptogram(
        &link->session, key_no, new_key, 16, old, true, 1, cryptogram, sizeof(cryptogram), &length));
    COMMAND(dfc_command_change_key(&command, key_no, cryptogram, length));
    OK(run(link, DFC_COMM_ENCIPHERED));
}

// What the PICC lists, and only at its own level.
static void picc_questions(Link* link) {
    COMMAND(dfc_command_get_application_ids(&command));
    OK(run(link, DFC_COMM_PLAIN));
    COMMAND(dfc_command_get_df_names(&command));
    OK(run(link, DFC_COMM_PLAIN));
}

// What a card answers anywhere.
static void card_questions(Link* link) {
    COMMAND(dfc_command_get_version(&command));
    OK(run(link, DFC_COMM_PLAIN));
    DfcResponseVersion version;
    size_t length = 0;
    const uint8_t* data = dfc_reader_result_data(&ex, &length);
    munit_assert_int(dfc_response_decode_version(data, length, &version), ==, DfcResponseDecodeOk);
    COMMAND(dfc_command_get_free_memory(&command));
    OK(run(link, DFC_COMM_PLAIN));
    COMMAND(dfc_command_get_key_settings(&command));
    OK(run(link, DFC_COMM_PLAIN));
    COMMAND(dfc_command_get_key_version(&command, 0));
    OK(run(link, DFC_COMM_PLAIN));
    COMMAND(dfc_command_get_card_uid(&command));
    OK(run(link, DFC_COMM_ENCIPHERED));
    munit_assert_memory_equal(7, result(7), link->credential.uid);
    // The card here carries no signature, so it has none to give.
    COMMAND(dfc_command_read_signature(&command, 0));
    (void)run(link, DFC_COMM_ENCIPHERED);
}

static void create_application(Link* link) {
    static const uint8_t name[] = {0xF0, 'w', 'a', 'l', 'k'};
    const DfcCommandCreateApplication app = {
        .aid = {0x10, 0x00, 0x00},
        .key_settings_1 = 0x0F,
        .key_settings_2 = DFC_KEY_TYPE_AES | 3,
        .has_iso_file_id = true,
        .iso_file_id = 0xDF10,
        .df_name = name,
        .df_name_len = sizeof(name),
    };
    COMMAND(dfc_command_create_application(&command, &app));
    OK(run(link, DFC_COMM_PLAIN));
    REFUSED(run(link, DFC_COMM_PLAIN));
}

static void create_files(Link* link) {
    DfcCommandDataFile data = {
        .file_no = FileStandard,
        .has_iso_file_id = true,
        .iso_file_id = 1,
        .comm_settings = DFC_COMM_ENCIPHERED,
        .access_rights = 0x0000,
        .size = 200,
    };
    COMMAND(dfc_command_create_standard_data_file(&command, &data));
    OK(run(link, DFC_COMM_PLAIN));
    data.file_no = FileSpare;
    data.iso_file_id = 7;
    // Only a file made for SDM can have it turned on, and only an EV3 makes one.
    data.comm_settings = link->credential.card.generation == DfcGenerationEv3 ?
                             DFC_COMM_PLAIN | DFC_SDM_ENABLED_MASK :
                             DFC_COMM_PLAIN;
    data.access_rights = 0xEEEE;
    COMMAND(dfc_command_create_standard_data_file(&command, &data));
    OK(run(link, DFC_COMM_PLAIN));
    data.file_no = FileBackup;
    data.iso_file_id = 2;
    data.comm_settings = DFC_COMM_MAC;
    data.access_rights = 0x0000;
    data.size = 32;
    COMMAND(dfc_command_create_backup_data_file(&command, &data));
    OK(run(link, DFC_COMM_PLAIN));
    const DfcCommandValueFile value = {
        .file_no = FileValue,
        .comm_settings = DFC_COMM_ENCIPHERED,
        .access_rights = 0x0000,
        .lower_limit = 0,
        .upper_limit = 1000,
        .value = 100,
        .limited_credit = 1,
    };
    COMMAND(dfc_command_create_value_file(&command, &value));
    OK(run(link, DFC_COMM_PLAIN));
    DfcCommandRecordFile record = {
        .file_no = FileLinear,
        .has_iso_file_id = true,
        .iso_file_id = 4,
        .comm_settings = DFC_COMM_MAC,
        .access_rights = 0x0000,
        .record_size = 8,
        .max_records = 4,
    };
    COMMAND(dfc_command_create_record_file(&command, &record));
    OK(run(link, DFC_COMM_PLAIN));
    record.file_no = FileCyclic;
    record.iso_file_id = 5;
    record.cyclic = true;
    record.comm_settings = DFC_COMM_ENCIPHERED;
    COMMAND(dfc_command_create_record_file(&command, &record));
    OK(run(link, DFC_COMM_PLAIN));
}

static void write_data(Link* link, uint8_t file, const uint8_t* data, size_t len, uint8_t comm) {
    OK(dfc_reader_write_data_begin(&ex, &link->session, link->framing, file, 0, data, len, comm));
    OK(link_run(link, &ex));
}

static void read_back(Link* link, uint8_t file, const uint8_t* data, size_t len, uint8_t comm) {
    COMMAND(dfc_command_read_data(&command, file, 0, (uint32_t)len));
    OK(run(link, comm));
    munit_assert_memory_equal(len, result(len), data);
}

// Data, value and record files under one login, whatever its messaging.
static void use_files(Link* link) {
    uint8_t payload[200];
    for(size_t i = 0; i < sizeof(payload); i++)
        payload[i] = (uint8_t)(i ^ 0x5A);
    write_data(link, FileStandard, payload, sizeof(payload), DFC_COMM_ENCIPHERED);
    read_back(link, FileStandard, payload, sizeof(payload), DFC_COMM_ENCIPHERED);
    write_data(link, FileBackup, payload, 32, DFC_COMM_MAC);

    COMMAND(dfc_command_credit(&command, FileValue, 20));
    OK(run(link, DFC_COMM_ENCIPHERED));
    COMMAND(dfc_command_debit(&command, FileValue, 30));
    OK(run(link, DFC_COMM_ENCIPHERED));

    OK(dfc_reader_write_record_begin(
        &ex, &link->session, link->framing, FileLinear, 0, payload, 8, DFC_COMM_MAC));
    OK(link_run(link, &ex));
    OK(dfc_reader_write_record_begin(
        &ex, &link->session, link->framing, FileCyclic, 0, payload + 8, 8, DFC_COMM_ENCIPHERED));
    OK(link_run(link, &ex));
    COMMAND(dfc_command_commit_transaction(&command));
    OK(run(link, DFC_COMM_MAC));

    read_back(link, FileBackup, payload, 32, DFC_COMM_MAC);
    COMMAND(dfc_command_get_value(&command, FileValue));
    OK(run(link, DFC_COMM_ENCIPHERED));
    (void)result(4);
    COMMAND(dfc_command_read_records(&command, FileLinear, 0, 1, false));
    OK(run(link, DFC_COMM_MAC));
    munit_assert_memory_equal(8, result(8), payload);
    COMMAND(dfc_command_read_records(&command, FileCyclic, 0, 0, false));
    OK(run(link, DFC_COMM_ENCIPHERED));
    munit_assert_size(result_length(), >=, 8);

    // What a transaction abandons does not happen.
    COMMAND(dfc_command_credit(&command, FileValue, 5));
    OK(run(link, DFC_COMM_ENCIPHERED));
    COMMAND(dfc_command_abort_transaction(&command));
    OK(run(link, DFC_COMM_MAC));
    COMMAND(dfc_command_clear_record_file(&command, FileCyclic));
    OK(run(link, DFC_COMM_MAC));
    COMMAND(dfc_command_commit_transaction(&command));
    OK(run(link, DFC_COMM_MAC));

    COMMAND(dfc_command_get_file_ids(&command));
    OK(run(link, DFC_COMM_MAC));
    COMMAND(dfc_command_get_iso_file_ids(&command));
    OK(run(link, DFC_COMM_MAC));
    for(uint8_t file = FileStandard; file <= FileCyclic; file++) {
        COMMAND(dfc_command_get_file_settings(&command, file));
        OK(run(link, DFC_COMM_MAC));
        size_t length = 0;
        const uint8_t* data = dfc_reader_result_data(&ex, &length);
        DfcResponseFullFileSettings settings;
        munit_assert_int(
            dfc_response_decode_full_file_settings(data, length, &settings),
            ==,
            DfcResponseDecodeOk);
    }
}

static void walk_application(Link* link) {
    select_app(link, AID_NEW);
    OK(login_aes(link, 0, ZERO_KEY));
    change_key(link, 1, NEW_KEY, ZERO_KEY);
    COMMAND(dfc_command_get_key_version(&command, 1));
    OK(run(link, DFC_COMM_MAC));
    munit_assert_uint8(result(1)[0], ==, 1);
    change_key(link, 0, NEW_KEY, NULL);
    REFUSED(login_aes(link, 0, ZERO_KEY));
    OK(login_aes(link, 0, NEW_KEY));
    create_files(link);
    use_files(link);
    const uint8_t settings[] = {0x0B};
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    OK(authenticate_ev2(link, true, 0, NEW_KEY));
    use_files(link);
    // Key 1 has no rights on these files; key 0 takes over again in the same transaction.
    OK(authenticate_ev2(link, false, 1, NEW_KEY));
    COMMAND(dfc_command_get_value(&command, FileValue));
    REFUSED(run(link, DFC_COMM_ENCIPHERED));
    OK(authenticate_ev2(link, true, 0, NEW_KEY));
    OK(authenticate_ev2(link, false, 0, NEW_KEY));
    use_files(link);

    OK(authenticate_ev2(link, true, 0, NEW_KEY));
    DfcCommandTransactionMacFile tmac = {
        .file_no = FileTransactionMac,
        .comm_settings = DFC_COMM_PLAIN,
        // A reader identifier is committed with key 0.
        .access_rights = 0xEF00,
        .key_type = DFC_TRANSACTION_MAC_KEY_TYPE_AES,
        .key_version = 1,
    };
    COMMAND(dfc_command_create_transaction_mac_file(&command, &tmac));
    OK(run(link, DFC_COMM_ENCIPHERED));
    OK(authenticate_ev2(link, true, 0, NEW_KEY));
    COMMAND(dfc_command_credit(&command, FileValue, 1));
    OK(run(link, DFC_COMM_ENCIPHERED));
    const uint8_t reader_id[16] = {1, 2, 3, 4};
    COMMAND(dfc_command_commit_reader_id(&command, reader_id));
    OK(run(link, DFC_COMM_MAC));
    COMMAND(dfc_command_commit_transaction_with_option(
        &command, DFC_TRANSACTION_COMMIT_RETURN_MAC_OPTION));
    OK(run(link, DFC_COMM_MAC));
    munit_assert_size(result_length(), ==, 12);
    COMMAND(dfc_command_delete_file(&command, FileTransactionMac));
    OK(run(link, DFC_COMM_MAC));
#endif
    OK(login_aes(link, 0, NEW_KEY));
    COMMAND(
        dfc_command_change_file_settings(&command, FileLinear, DFC_COMM_PLAIN, 0x0000, NULL, 0));
    OK(run(link, DFC_COMM_ENCIPHERED));
    COMMAND(dfc_command_delete_file(&command, FileCyclic));
    OK(run(link, DFC_COMM_MAC));
    COMMAND(dfc_command_change_key_settings(&command, settings, sizeof(settings)));
    OK(run(link, DFC_COMM_ENCIPHERED));
    // Creating now needs the application's master key.
    select_app(link, AID_NEW);
    COMMAND(dfc_command_delete_file(&command, FileBackup));
    REFUSED(run(link, DFC_COMM_PLAIN));
}

#if DFC_ENABLE_KEY_SETS && DFC_ENABLE_EV2_SECURE_MESSAGING
static void walk_key_sets(Link* link) {
    const DfcCommandCreateApplication app = {
        .aid = {0x20, 0x00, 0x00},
        .key_settings_1 = 0x0F,
        .key_settings_2 = DFC_KEY_TYPE_AES | 2,
        .has_extended_settings = true,
        .extended_settings = DFC_EXTENDED_SETTINGS_KEY_SETS,
        .has_key_sets = true,
        .key_set_version = 0,
        .key_set_count = 3,
        .key_set_max_key_size = DFC_AES_KEY_LENGTH,
        .key_set_roll_key_no = 0,
    };
    select_app(link, (const uint8_t[3]){0, 0, 0});
    OK(login_aes(link, 0, ZERO_KEY));
    COMMAND(dfc_command_create_application(&command, &app));
    OK(run(link, DFC_COMM_MAC));
    select_app(link, AID_SETS);
    OK(authenticate_ev2(link, true, 0, ZERO_KEY));
    COMMAND(dfc_command_initialize_key_set(&command, 1, DFC_KEY_SET_TYPE_AES));
    OK(run(link, DFC_COMM_MAC));
    for(uint8_t key_no = 0; key_no < 2; key_no++) {
        DfcCommand change;
        OK(dfc_reader_change_key_ev2_command(
            &link->session, 1, key_no, NEW_KEY, ZERO_KEY, 2, &change));
        OK(link_send(link, &change, DFC_COMM_ENCIPHERED, &ex));
    }
    COMMAND(dfc_command_finalize_key_set(&command, 1, 2));
    OK(run(link, DFC_COMM_MAC));
    COMMAND(dfc_command_get_key_set_versions(&command));
    OK(run(link, DFC_COMM_MAC));
    COMMAND(dfc_command_roll_key_set(&command, 1));
    OK(run(link, DFC_COMM_MAC));
    OK(authenticate_ev2(link, true, 0, NEW_KEY));
    COMMAND(dfc_command_roll_key_set(&command, 2));
    REFUSED(run(link, DFC_COMM_MAC));

    // Two applications at once.
    COMMAND(dfc_command_select_application(&command, AID_NEW, AID_SETS));
    (void)run(link, DFC_COMM_PLAIN);
}
#endif

#if DFC_ENABLE_PROXIMITY_CHECK
static void walk_proximity(Link* link) {
    select_app(link, (const uint8_t[3]){0, 0, 0});
    COMMAND(dfc_command_prepare_proximity_check(&command));
    OK(run(link, DFC_COMM_PLAIN));
    uint8_t published[16];
    const size_t published_len = result_length();
    munit_assert_size(published_len, <=, sizeof(published));
    memcpy(published, result(published_len), published_len);
    uint8_t round[9] = {8, 1, 2, 3, 4, 5, 6, 7, 8};
    COMMAND(dfc_command_proximity_check(&command, round, sizeof(round)));
    OK(run(link, DFC_COMM_PLAIN));
    uint8_t transcript[16];
    memcpy(transcript, result(8), 8);
    memcpy(transcript + 8, round + 1, 8);
    uint8_t mac[DFC_WIRE_MAC_LENGTH];
    const uint8_t* key = link->credential.picc_proximity_key;
    munit_assert_true(dfc_reader_proximity_check_mac(
        key, false, published, published_len, transcript, sizeof(transcript), mac));
    COMMAND(dfc_command_verify_proximity_check(&command, mac, sizeof(mac)));
    OK(run(link, DFC_COMM_PLAIN));
    uint8_t expected[DFC_WIRE_MAC_LENGTH];
    munit_assert_true(dfc_reader_proximity_check_mac(
        key, true, published, published_len, transcript, sizeof(transcript), expected));
    munit_assert_memory_equal(sizeof(expected), result(sizeof(expected)), expected);
}
#endif

// An APDU the reader has no exchange for goes straight to the card.
static uint16_t card_apdu(
    Link* link,
    const uint8_t* apdu,
    size_t apdu_len,
    uint8_t* response,
    size_t capacity,
    size_t* length) {
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(link->picc, apdu, apdu_len, response, capacity, length),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(*length, >=, 2);
    *length -= 2;
    return (uint16_t)(response[*length] << 8 | response[*length + 1]);
}

static DfcReaderStatus iso(Link* link, const uint8_t* apdu, size_t len) {
    const DfcReaderOptions options = {.comm_mode = DFC_COMM_PLAIN};
    OK(dfc_reader_iso_exchange_begin(&ex, &link->session, apdu, len, &options));
    return link_run(link, &ex);
}

// The application made above, reached the ISO 7816 way.
static void walk_iso(Link* link) {
    static const uint8_t name[] = {0xF0, 'w', 'a', 'l', 'k'};
    uint8_t apdu[32];
    size_t len = 0;
    COMMAND(dfc_command_iso_select_name(name, sizeof(name), false, apdu, sizeof(apdu), &len));
    OK(iso(link, apdu, len));
    COMMAND(dfc_command_iso_read_binary(2, 0, 0, apdu, sizeof(apdu), &len));
    // Key 0 guards the file, and nobody has logged in.
    REFUSED(iso(link, apdu, len));
#if DFC_ENABLE_ISO7816_AUTH
    const uint8_t first[16] = {1}, second[16] = {2};
    OK(dfc_reader_authenticate_iso7816_begin(
        &ex,
        &link->session,
        DFC_ISO7816_AUTH_APP_REFERENCE,
        NEW_KEY,
        sizeof(NEW_KEY),
        DFC_ISO7816_AUTH_ALGORITHM_CONTEXT,
        first,
        second,
        sizeof(first)));
    OK(link_run(link, &ex));
    OK(iso(link, apdu, len));
    COMMAND(dfc_command_iso_update_binary(7, 0, first, 4, apdu, sizeof(apdu), &len));
    OK(iso(link, apdu, len));
    COMMAND(dfc_command_iso_read_records(1, 4, false, 0, apdu, sizeof(apdu), &len));
    OK(iso(link, apdu, len));
    // The card takes no ISO write of a MACed file, and ends the login over it.
    COMMAND(dfc_command_iso_update_binary(2, 0, first, 4, apdu, sizeof(apdu), &len));
    REFUSED(iso(link, apdu, len));
    OK(dfc_reader_iso_append_record_apdu(4, first, 8, apdu, sizeof(apdu), &len));
    REFUSED(iso(link, apdu, len));
#endif
    COMMAND(dfc_command_iso_select_file(
        DFC_ISO7816_SELECT_BY_FILE_ID, 0x3F00, true, apdu, sizeof(apdu), &len));
    OK(iso(link, apdu, len));
}

#if DFC_ENABLE_SDM && DFC_ENABLE_EV2_SECURE_MESSAGING
// Mirror the UID and the read counter into a file, then check what a read shows.
static void walk_sdm(Link* link) {
    select_app(link, AID_NEW);
    OK(authenticate_ev2(link, true, 0, NEW_KEY));
    const DfcSdmLayout layout = {
        .options = DFC_SDM_UID_MIRROR_MASK | DFC_SDM_COUNTER_MIRROR_MASK |
                   DFC_SDM_ASCII_ENCODING_MASK,
        .access_rights = 0xE0F0,
        .uid_offset = 0,
        .read_counter_offset = 20,
        .mac_input_offset = 30,
        .mac_offset = 40,
    };
    uint8_t settings[32];
    size_t length = 0;
    COMMAND(dfc_command_sdm_settings(&layout, settings, sizeof(settings), &length));
    COMMAND(dfc_command_change_file_settings(
        &command, FileSpare, DFC_COMM_PLAIN | DFC_SDM_ENABLED_MASK, 0xEEE0, settings, length));
    // Anyone may change this file's settings, so the card takes them in plain.
    OK(run(link, DFC_COMM_PLAIN));

    select_app(link, AID_NEW);
    COMMAND(dfc_command_read_data(&command, FileSpare, 0, 56));
    OK(run(link, DFC_COMM_PLAIN));
    const uint8_t* message = result(56);
    const DfcSdmVerifyConfig config = {
        .plain_uid_length = 7,
        .plain_uid = {true, 0},
        .plain_read_counter = {true, 20},
        .mac_input_offset = 30,
        .mac_offset = 40,
    };
    DfcSdmVerifyResult verified;
    munit_assert_int(
        dfc_sdm_verify_ascii(message, 56, &config, NULL, NEW_KEY, NULL, 0, NULL, &verified),
        ==,
        DfcSdmVerifyOk);
    munit_assert_memory_equal(7, verified.uid, link->credential.uid);
    munit_assert_int(
        dfc_sdm_verify_ascii(message, 56, &config, NULL, ZERO_KEY, NULL, 0, NULL, &verified),
        ==,
        DfcSdmVerifyAuthenticationFailed);
    OK(authenticate_ev2(link, true, 0, NEW_KEY));
    COMMAND(dfc_command_get_file_counters(&command, FileSpare));
    OK(run(link, DFC_COMM_ENCIPHERED));
    size_t counters = 0;
    const uint8_t* data = dfc_reader_result_data(&ex, &counters);
    uint32_t reads = 0;
    munit_assert_int(
        dfc_response_decode_file_counters(data, counters, &reads), ==, DfcResponseDecodeOk);
    munit_assert_uint32(reads, ==, verified.read_counter + 1);
}
#endif

static void walk_virtual_card(Link* link) {
#if DFC_ENABLE_VIRTUAL_CARD
    static const uint8_t installation[] = {0xF0, 1, 2, 3, 4};
    DfcCredential* c = &link->credential;
    c->virtual_card_configured = true;
    c->virtual_card_authentication_mandatory = true;
    memcpy(c->virtual_card_select_encryption_key, NEW_KEY, sizeof(NEW_KEY));
    memcpy(c->virtual_card_select_mac_key, NEW_KEY, sizeof(NEW_KEY));
    memcpy(c->virtual_card_installation_id, installation, sizeof(installation));
    c->virtual_card_installation_id_len = sizeof(installation);
    c->virtual_card_uid_len = c->uid_len;
    memcpy(c->virtual_card_uid, c->uid, c->uid_len);
    uint8_t apdu[64], response[64], challenge[DFC_VIRTUAL_CARD_CHALLENGE_LENGTH];
    uint8_t clear[DFC_VIRTUAL_CARD_CLEAR_DATA_LENGTH];
    size_t apdu_len = 0, length = 0;
    OK(dfc_reader_virtual_card_select_apdu(
        installation, sizeof(installation), apdu, sizeof(apdu), &apdu_len));
    munit_assert_int(
        card_apdu(link, apdu, apdu_len, response, sizeof(response), &length), ==, 0x9000);
    OK(dfc_reader_virtual_card_open(NEW_KEY, response, length + 2, challenge, clear));
    OK(dfc_reader_virtual_card_authenticate_apdu(
        NEW_KEY, challenge, clear, apdu, sizeof(apdu), &apdu_len));
    munit_assert_int(
        card_apdu(link, apdu, apdu_len, response, sizeof(response), &length), ==, 0x9000);
    c->virtual_card_configured = false;
#else
    (void)link;
    (void)card_apdu;
#endif
}

#if DFC_ENABLE_EV2_SECURE_MESSAGING
// Delegated applications and the card configuration, from the PICC level.
static void walk_administration(Link* link) {
    select_app(link, (const uint8_t[3]){0, 0, 0});
    OK(authenticate_ev2(link, true, 0, ZERO_KEY));
    uint8_t default_key[DFC_DEFAULT_KEY_LENGTH] = {0};
    COMMAND(dfc_command_set_configuration(
        &command, DFC_CONFIGURATION_DEFAULT_KEY, default_key, sizeof(default_key)));
    OK(run(link, DFC_COMM_ENCIPHERED));
    static const uint8_t ats[] = {0x06, 0x75, 0x77, 0x81, 0x02, 0x80};
    COMMAND(dfc_command_set_configuration(&command, 0x02, ats, sizeof(ats)));
    OK(run(link, DFC_COMM_ENCIPHERED));

    DfcCredential* c = &link->credential;
    c->picc_has_dam_keys = true;
    memcpy(c->picc_dam_auth_key, NEW_KEY, sizeof(NEW_KEY));
    memcpy(c->picc_dam_mac_key, NEW_KEY, sizeof(NEW_KEY));
    memcpy(c->picc_dam_encryption_key, NEW_KEY, sizeof(NEW_KEY));
    OK(authenticate_ev2(link, true, DFC_DAM_AUTH_KEY_NUMBER, NEW_KEY));
    const DfcCommandCreateDelegatedApplication app = {
        {0x0C, 0x0B, 0x0A}, 0x0001, 0x00, 0x0040, 0x0F, DFC_KEY_TYPE_AES | 1};
    const uint8_t prefix[DFC_DELEGATED_RANDOM_PREFIX_LENGTH] = {1, 2, 3, 4, 5, 6, 7};
    OK(dfc_reader_create_delegated_application_begin(
        &ex, &link->session, link->framing, &app, NEW_KEY, NEW_KEY, prefix, ZERO_KEY, 16, 0));
    OK(link_run(link, &ex));
    COMMAND(dfc_command_get_delegated_application_info(&command, app.slot_number));
    OK(run(link, DFC_COMM_MAC));
    size_t length = 0;
    const uint8_t* data = dfc_reader_result_data(&ex, &length);
    DfcResponseDelegatedInfo info;
    munit_assert_int(
        dfc_response_decode_delegated_info(data, length, &info), ==, DfcResponseDecodeOk);
    munit_assert_uint16(info.quota_limit, ==, app.quota_limit);
    DfcCommand remove;
    OK(dfc_reader_delete_delegated_application_command(&link->session, app.aid, NEW_KEY, &remove));
    OK(link_send(link, &remove, DFC_COMM_PLAIN, &ex));
}
#endif

static void walk_legacy_families(Link* link) {
    static const struct {
        const uint8_t* aid;
        const uint8_t* key;
        size_t key_len;
        uint8_t login;
    } families[] = {
        {AID_D40, DES_KEY_0, 16, DFC_CMD_AUTHENTICATE_LEGACY},
        {AID_ISO, TDES_KEY_0, 16, DFC_CMD_AUTHENTICATE_ISO},
        {AID_3K, TDES3_KEY_0, 24, DFC_CMD_AUTHENTICATE_ISO},
    };
    for(size_t i = 0; i < sizeof(families) / sizeof(families[0]); i++) {
        select_app(link, families[i].aid);
        OK(authenticate(link, families[i].login, 0, families[i].key, families[i].key_len));
        uint8_t data[32];
        for(size_t b = 0; b < sizeof(data); b++)
            data[b] = (uint8_t)(i + b);
        static const uint8_t files[] = {FilePlain, FileMac, FileFull};
        static const uint8_t modes[] = {DFC_COMM_PLAIN, DFC_COMM_MAC, DFC_COMM_ENCIPHERED};
        for(size_t f = 0; f < sizeof(files); f++) {
            write_data(link, files[f], data, 16, modes[f]);
            read_back(link, files[f], data, 16, modes[f]);
        }
        COMMAND(dfc_command_get_value(&command, FileValueMac));
        OK(run(link, DFC_COMM_MAC));
        COMMAND(dfc_command_credit(&command, FileValueFull, 1));
        OK(run(link, DFC_COMM_ENCIPHERED));
        COMMAND(dfc_command_commit_transaction(&command));
        OK(run(link, DFC_COMM_PLAIN));
        card_questions(link);
    }
}

static MunitResult test_walk(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const DfcReaderFraming framings[] = {DfcReaderFramingNative, DfcReaderFramingIso7816};
    static const DfcGeneration generations[] = {DfcGenerationEv2, DfcGenerationEv3};
    for(size_t f = 0; f < 2; f++) {
        for(size_t g = 0; g < 2; g++) {
            static Link link;
            link_open(&link, generations[g], framings[f]);
            DfcCredential* c = &link.credential;
            c->card.storage = DfcStorage8KByteCount;
            c->picc_key_settings_1 = 0x0F;
            c->picc_key_settings_2 = DFC_KEY_TYPE_AES | 1;
            c->picc_auth_command = DFC_CMD_AUTHENTICATE_AES;
            c->picc_has_auth_commands = true;
            c->picc_auth_commands = DFC_AUTH_COMMAND_AES | DFC_AUTH_COMMAND_EV2_FIRST;
            munit_assert_true(dfc_credential_keys_resize(c, NULL, 1, DFC_AES_KEY_LENGTH));
            const uint8_t zero16[DFC_AES_KEY_LENGTH] = {0};
            munit_assert_true(dfc_credential_set_key(c, NULL, 0, zero16, sizeof(zero16)));
#if DFC_ENABLE_PROXIMITY_CHECK
            c->picc_has_proximity_key = true;
            memcpy(c->picc_proximity_key, NEW_KEY, sizeof(c->picc_proximity_key));
#endif
            OK(login_aes(&link, 0, ZERO_KEY));
            card_questions(&link);
            picc_questions(&link);
            create_application(&link);
            walk_application(&link);
#if DFC_ENABLE_EV2_SECURE_MESSAGING
#if DFC_ENABLE_SDM
            if(generations[g] == DfcGenerationEv3) walk_sdm(&link);
#endif
            walk_administration(&link);
#endif
            walk_iso(&link);
#if DFC_ENABLE_KEY_SETS && DFC_ENABLE_EV2_SECURE_MESSAGING
            walk_key_sets(&link);
#endif
#if DFC_ENABLE_PROXIMITY_CHECK
            walk_proximity(&link);
#endif
            walk_legacy_families(&link);

            select_app(&link, (const uint8_t[3]){0, 0, 0});
            OK(login_aes(&link, 0, ZERO_KEY));
            COMMAND(dfc_command_delete_application(&command, WIRE_AID_NEW));
            OK(run(&link, DFC_COMM_MAC));
            REFUSED(run(&link, DFC_COMM_PLAIN));
            OK(login_aes(&link, 0, ZERO_KEY));
            COMMAND(dfc_command_format_picc(&command));
            OK(run(&link, DFC_COMM_MAC));
            // Last: a card opened as a virtual card needs a new activation afterwards.
            walk_virtual_card(&link);
            link_close(&link);
        }
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/card-life", test_walk, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/dfc_reader_end_to_end", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
