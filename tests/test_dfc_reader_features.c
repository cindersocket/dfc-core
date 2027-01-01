// The client's half of the features the recordings show, against the emulated card.
//
// Copyright (c) 2026 CinderSocket
// SPDX-License-Identifier: GPL-2.0-or-later

#include "dfc_reader_test_link.h"

#include "dfc_emulator_commands_i.h"
#include "dfc_iso_dep_reader.h"
#include "dfc_response.h"

#include <string.h>

static const uint8_t ISO_NAME[] = {0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01};

enum {
    IsoPlain = 1,
    IsoMacked = 2,
    IsoRecords = 3,
    IsoLocked = 4,
};

// The AES application gets a DF name and four files with ISO identifiers 1 through 4.
static void iso_open(Link* link, DfcGeneration generation) {
    link_open(link, generation, DfcReaderFramingIso7816);
    DfcCredential* c = &link->credential;
    DfcApplication* app = &c->apps[0];
    memcpy(app->iso_aid, ISO_NAME, sizeof(ISO_NAME));
    app->iso_aid_len = sizeof(ISO_NAME);
    app->has_iso_file_id = true;
    app->iso_file_id = 0xDF01;
    for(size_t i = 0; i < c->num_files; i++) {
        DfcFile* file = &c->files[i];
        if(file->app_index != 0) continue;
        if(file->number == FilePlain) {
            file->iso_file_id = IsoPlain;
            file->access_rights = 0xEEEE;
        } else if(file->number == FileMac) {
            file->iso_file_id = IsoMacked;
        } else {
            continue;
        }
        file->has_iso_file_id = true;
    }
    DfcFile* records = dfc_credential_create_file(c, 0, FileRecordFull);
    munit_assert_not_null(records);
    records->type = DFC_FILE_TYPE_LINEAR_RECORD;
    records->comm_settings = DFC_COMM_PLAIN;
    records->access_rights = 0xEEEE;
    records->has_iso_file_id = true;
    records->iso_file_id = IsoRecords;
    records->state.record.size = 4;
    records->state.record.max_records = 3;
    munit_assert_true(dfc_file_resize(c, records, 12));
    add_data_file(c, 0, FileValueFull + 10, DFC_COMM_PLAIN, 8);
    DfcFile* locked = &c->files[c->num_files - 1];
    locked->access_rights = 0xFFFF;
    locked->has_iso_file_id = true;
    locked->iso_file_id = IsoLocked;
}

static DfcReaderStatus
    iso_send(Link* link, const uint8_t* apdu, size_t len, uint8_t comm, DfcReaderExchange* ex) {
    const DfcReaderOptions options = {.comm_mode = comm};
    munit_assert_int(
        dfc_reader_iso_exchange_begin(ex, &link->session, apdu, len, &options), ==, DfcReaderOk);
    return link_run(link, ex);
}

static DfcReaderStatus iso_select_app(Link* link, const uint8_t* name, size_t name_len) {
    uint8_t apdu[32];
    size_t len = 0;
    DfcReaderExchange ex;
    munit_assert_int(
        dfc_command_iso_select_name(name, name_len, false, apdu, sizeof(apdu), &len),
        ==,
        DfcCommandOk);
    return iso_send(link, apdu, len, DFC_COMM_PLAIN, &ex);
}

static DfcReaderStatus iso_read(
    Link* link,
    uint8_t short_id,
    uint16_t offset,
    uint8_t le,
    uint8_t comm,
    DfcReaderExchange* ex) {
    uint8_t apdu[16];
    size_t len = 0;
    munit_assert_int(
        dfc_command_iso_read_binary(short_id, offset, le, apdu, sizeof(apdu), &len),
        ==,
        DfcCommandOk);
    return iso_send(link, apdu, len, comm, ex);
}

static void assert_result(const DfcReaderExchange* ex, const uint8_t* expected, size_t len) {
    size_t got = 0;
    const uint8_t* data = dfc_reader_result_data(ex, &got);
    munit_assert_size(got, ==, len);
    munit_assert_memory_equal(len, data, expected);
}

static MunitResult test_iso_files(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Link link = {0};
    DfcReaderExchange ex;
    uint8_t apdu[32];
    size_t len = 0;
    iso_open(&link, DfcGenerationEv3);
    munit_assert_int(iso_select_app(&link, ISO_NAME, sizeof(ISO_NAME)), ==, DfcReaderOk);
    munit_assert_false(link.session.selected_application_is_picc);

    munit_assert_int(iso_read(&link, IsoPlain, 1, 3, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    assert_result(&ex, (const uint8_t[]){0x11, 0x12, 0x13}, 3);
    munit_assert_int(dfc_reader_result_status_word(&ex), ==, 0x9000);
    // The file named last stays current.
    munit_assert_int(iso_read(&link, 0, 0, 2, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    assert_result(&ex, (const uint8_t[]){0x10, 0x11}, 2);

    const uint8_t fresh[] = {0xCA, 0xFE};
    munit_assert_int(
        dfc_command_iso_update_binary(IsoPlain, 4, fresh, sizeof(fresh), apdu, sizeof(apdu), &len),
        ==,
        DfcCommandOk);
    munit_assert_int(iso_send(&link, apdu, len, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_int(iso_read(&link, IsoPlain, 4, 2, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    assert_result(&ex, fresh, sizeof(fresh));

    const uint8_t record[] = {1, 2, 3, 4};
    munit_assert_int(
        dfc_reader_iso_append_record_apdu(
            IsoRecords, record, sizeof(record), apdu, sizeof(apdu), &len),
        ==,
        DfcReaderOk);
    munit_assert_int(iso_send(&link, apdu, len, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_int(
        dfc_command_iso_read_records(1, IsoRecords, false, 0, apdu, sizeof(apdu), &len),
        ==,
        DfcCommandOk);
    munit_assert_int(iso_send(&link, apdu, len, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    assert_result(&ex, record, sizeof(record));

    // Refusals: no rights, no such file, no such application.
    munit_assert_int(
        iso_read(&link, IsoLocked, 0, 1, DFC_COMM_PLAIN, &ex), ==, DfcReaderCardError);
    munit_assert_int(dfc_reader_result_status_word(&ex), ==, 0x6982);
    munit_assert_int(iso_read(&link, 29, 0, 1, DFC_COMM_PLAIN, &ex), ==, DfcReaderCardError);
    munit_assert_int(dfc_reader_result_status_word(&ex), ==, 0x6A82);
    munit_assert_int(iso_select_app(&link, (const uint8_t*)"nobody", 6), ==, DfcReaderCardError);
    munit_assert_true(link.session.selected_application_is_picc);

    // Selection by identifier, of the application and then of a file in it.
    munit_assert_int(
        dfc_command_iso_select_file(
            DFC_ISO7816_SELECT_BY_FILE_ID, 0xDF01, true, apdu, sizeof(apdu), &len),
        ==,
        DfcCommandOk);
    munit_assert_int(iso_send(&link, apdu, len, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_false(link.session.selected_application_is_picc);
    munit_assert_int(
        dfc_command_iso_select_file(
            DFC_ISO7816_SELECT_CHILD_EF, IsoPlain, false, apdu, sizeof(apdu), &len),
        ==,
        DfcCommandOk);
    munit_assert_int(iso_send(&link, apdu, len, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_int(iso_read(&link, 0, 0, 1, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    assert_result(&ex, (const uint8_t[]){0x10}, 1);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_iso_under_login(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Link link = {0};
    DfcReaderExchange ex;
    uint8_t apdu[32];
    size_t len = 0;
    iso_open(&link, DfcGenerationEv3);
    munit_assert_int(iso_select_app(&link, ISO_NAME, sizeof(ISO_NAME)), ==, DfcReaderOk);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, 16), ==, DfcReaderOk);
    // Every answer to a read carries a CMAC, and a file of the card keeps the login.
    munit_assert_int(iso_read(&link, IsoMacked, 0, 0, DFC_COMM_MAC, &ex), ==, DfcReaderOk);
    uint8_t expected[32];
    for(size_t i = 0; i < sizeof(expected); i++)
        expected[i] = (uint8_t)(FileMac * 0x10 + i);
    assert_result(&ex, expected, sizeof(expected));
    munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
    munit_assert_int(
        dfc_command_iso_select_file(
            DFC_ISO7816_SELECT_CHILD_EF, IsoPlain, false, apdu, sizeof(apdu), &len),
        ==,
        DfcCommandOk);
    munit_assert_int(iso_send(&link, apdu, len, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
    munit_assert_int(iso_read(&link, 0, 0, 0, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);

    // A refusal costs the login on an EV3.
    munit_assert_int(
        iso_read(&link, IsoLocked, 0, 0, DFC_COMM_PLAIN, &ex), ==, DfcReaderCardError);
    munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
    munit_assert_int(iso_read(&link, IsoPlain, 0, 1, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);

#if DFC_ENABLE_EV2_SECURE_MESSAGING
    // An EV2 session does not outlive an ISO command.
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    munit_assert_int(iso_read(&link, IsoPlain, 0, 1, DFC_COMM_PLAIN, &ex), ==, DfcReaderCardError);
    munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
#endif
    link_close(&link);

    // A legacy login authenticates with four octets.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    for(size_t i = 0; i < link.credential.num_files; i++) {
        DfcFile* file = &link.credential.files[i];
        if(file->app_index == 3 && file->number == FileMac) {
            file->has_iso_file_id = true;
            file->iso_file_id = IsoMacked;
        }
    }
    select_app(&link, AID_D40);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, 16), ==, DfcReaderOk);
    munit_assert_int(iso_read(&link, IsoMacked, 0, 0, DFC_COMM_MAC, &ex), ==, DfcReaderOk);
    assert_result(&ex, expected, sizeof(expected));
    link_close(&link);
    return MUNIT_OK;
}

#if DFC_ENABLE_ISO7816_AUTH
static DfcReaderStatus
    iso_login(Link* link, const uint8_t* key, size_t key_len, size_t challenge) {
    uint8_t first[16], second[16];
    memset(first, 0x5A, sizeof(first));
    memset(second, 0xC3, sizeof(second));
    DfcReaderExchange ex;
    munit_assert_int(
        dfc_reader_authenticate_iso7816_begin(
            &ex,
            &link->session,
            DFC_ISO7816_AUTH_APP_REFERENCE,
            key,
            key_len,
            DFC_ISO7816_AUTH_ALGORITHM_CONTEXT,
            first,
            second,
            challenge),
        ==,
        DfcReaderOk);
    return link_run(link, &ex);
}

static MunitResult test_iso_login_by_context(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        const uint8_t* aid;
        const uint8_t* key;
        size_t key_len, challenge;
    } apps[] = {
        {AID_AES, AES_KEY_0, 16, 16},
        {AID_ISO, TDES_KEY_0, 16, 8},
        {AID_3K, TDES3_KEY_0, 24, 16},
    };
    Link link = {0};
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    for(size_t i = 0; i < sizeof(apps) / sizeof(apps[0]); i++) {
        select_app(&link, apps[i].aid);
        munit_assert_int(
            iso_login(&link, apps[i].key, apps[i].key_len, apps[i].challenge), ==, DfcReaderOk);
        munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
    }
    // A key the card does not hold.
    select_app(&link, AID_AES);
    munit_assert_int(iso_login(&link, AES_KEY_1, 16, 16), ==, DfcReaderCardError);
    munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
    link_close(&link);
    return MUNIT_OK;
}
#endif

// Settings that anyone may change go in plain, logged in or not.
static MunitResult test_change_free_settings_in_plain(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        const uint8_t* aid;
        const uint8_t* key;
        size_t key_len;
        uint8_t login;
    } logins[] = {
        {AID_D40, DES_KEY_0, 16, DFC_CMD_AUTHENTICATE_LEGACY},
        {AID_ISO, TDES_KEY_0, 16, DFC_CMD_AUTHENTICATE_ISO},
        {AID_AES, AES_KEY_0, 16, DFC_CMD_AUTHENTICATE_AES},
    };
    for(size_t i = 0; i < sizeof(logins) / sizeof(logins[0]); i++) {
        Link link = {0};
        DfcReaderExchange ex;
        DfcCommand command;
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        for(size_t f = 0; f < link.credential.num_files; f++)
            if(link.credential.files[f].number == FilePlain)
                link.credential.files[f].access_rights = 0x000E;
        select_app(&link, logins[i].aid);
        munit_assert_int(
            authenticate(&link, logins[i].login, 0, logins[i].key, logins[i].key_len),
            ==,
            DfcReaderOk);
        munit_assert_int(
            dfc_command_change_file_settings(&command, FilePlain, DFC_COMM_PLAIN, 0x0000, NULL, 0),
            ==,
            DfcCommandOk);
        munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
        // The session goes on: the card answers the next command under it.
        munit_assert_int(dfc_command_get_file_ids(&command), ==, DfcCommandOk);
        munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
        // The new rights want the change key, and so an enciphered block.
        munit_assert_int(
            dfc_command_change_file_settings(&command, FilePlain, DFC_COMM_PLAIN, 0x000E, NULL, 0),
            ==,
            DfcCommandOk);
        munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderCardError);
        // A D40 login outlives a refusal.
        munit_assert_int(
            dfc_reader_session_is_authenticated(&link.session),
            ==,
            logins[i].login == DFC_CMD_AUTHENTICATE_LEGACY);
        link_close(&link);
    }
    return MUNIT_OK;
}

#if DFC_ENABLE_EV2_SECURE_MESSAGING
static DfcReaderStatus change_key(
    Link* link,
    uint8_t key_no,
    const uint8_t new_key[16],
    const uint8_t* current_key,
    DfcReaderExchange* ex) {
    uint8_t data[64];
    size_t len = 0;
    DfcCommand command;
    munit_assert_int(
        dfc_reader_change_key_cryptogram(
            &link->session, key_no, new_key, 16, current_key, true, 0x17, data, sizeof(data), &len),
        ==,
        DfcReaderOk);
    munit_assert_int(dfc_command_change_key(&command, key_no, data, len), ==, DfcCommandOk);
    return link_send(link, &command, DFC_COMM_PLAIN, ex);
}

static MunitResult test_change_key_under_ev2(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    uint8_t fresh[16];
    memset(fresh, 0x6B, sizeof(fresh));
    Link link = {0};
    DfcReaderExchange ex;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    // Another key: the card wants the old one mixed in.
    munit_assert_int(change_key(&link, 1, fresh, AES_KEY_1, &ex), ==, DfcReaderOk);
    munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
    munit_assert_int(change_key(&link, 1, AES_KEY_1, AES_KEY_0, &ex), ==, DfcReaderCardError);
    // Its own key: the change ends the session.
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    munit_assert_int(change_key(&link, 0, fresh, NULL, &ex), ==, DfcReaderOk);
    munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
    munit_assert_int(authenticate_ev2(&link, true, 0, fresh), ==, DfcReaderOk);
    link_close(&link);

    // A key of the card itself, which only an EV2 login at card level reaches.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    link.credential.picc_key_settings_2 = DFC_KEY_TYPE_AES | 1;
    link.credential.picc_key_len = DFC_AES_KEY_LENGTH;
    munit_assert_true(
        dfc_credential_set_key(&link.credential, NULL, 0, AES_KEY_0, DFC_AES_KEY_LENGTH));
    link.credential.picc_auth_commands =
        dfc_credential_default_auth_commands(DFC_KEY_TYPE_AES, DfcGenerationEv3);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    const uint8_t factory[16] = {0};
    munit_assert_int(
        change_key(&link, DFC_VC_CONFIGURATION_KEY_NUMBER, fresh, factory, &ex), ==, DfcReaderOk);
    munit_assert_memory_equal(16, link.credential.virtual_card_configuration_key, fresh);
    // The card master key does not change the key behind the configuration key.
    munit_assert_int(
        change_key(&link, DFC_VC_PROXIMITY_KEY_NUMBER, fresh, factory, &ex),
        ==,
        DfcReaderCardError);
    link_close(&link);
    return MUNIT_OK;
}
#endif

#if DFC_ENABLE_DELEGATED_APPLICATIONS && DFC_ENABLE_EV2_SECURE_MESSAGING
static MunitResult test_delete_delegated_application(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    uint8_t auth[16], mac[16], encryption[16];
    memset(auth, 0x41, sizeof(auth));
    memset(mac, 0x42, sizeof(mac));
    memset(encryption, 0x43, sizeof(encryption));
    Link link = {0};
    DfcReaderExchange ex;
    DfcCommand command;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    DfcCredential* c = &link.credential;
    // The quota has to fit on the card.
    c->card.storage = DfcStorage8KByteCount;
    c->picc_key_settings_2 = DFC_KEY_TYPE_AES | 1;
    c->picc_auth_command = DFC_CMD_AUTHENTICATE_AES;
    c->picc_has_auth_commands = true;
    c->picc_auth_commands = DFC_AUTH_COMMAND_AES | DFC_AUTH_COMMAND_EV2_FIRST;
    munit_assert_true(dfc_credential_keys_resize(c, NULL, 1, DFC_AES_KEY_LENGTH));
    c->picc_has_dam_keys = true;
    memcpy(c->picc_dam_auth_key, auth, sizeof(auth));
    memcpy(c->picc_dam_mac_key, mac, sizeof(mac));
    memcpy(c->picc_dam_encryption_key, encryption, sizeof(encryption));
    munit_assert_int(
        authenticate_ev2(&link, true, DFC_DAM_AUTH_KEY_NUMBER, auth), ==, DfcReaderOk);

    const DfcCommandCreateDelegatedApplication app = {
        {0x0A, 0x0B, 0x0C}, 0x0001, 0x00, 0x0040, 0x0F, DFC_KEY_TYPE_AES | 1};
    const uint8_t prefix[DFC_DELEGATED_RANDOM_PREFIX_LENGTH] = {1, 2, 3, 4, 5, 6, 7};
    const uint8_t initial[16] = {0xAB};
    const size_t before = c->num_apps;
    munit_assert_int(
        dfc_reader_create_delegated_application_begin(
            &ex,
            &link.session,
            link.framing,
            &app,
            encryption,
            mac,
            prefix,
            initial,
            sizeof(initial),
            0),
        ==,
        DfcReaderOk);
    munit_assert_int(link_run(&link, &ex), ==, DfcReaderOk);
    munit_assert_size(c->num_apps, ==, before + 1);

    // A MAC under the wrong key is refused.
    munit_assert_int(
        dfc_reader_delete_delegated_application_command(
            &link.session, app.aid, encryption, &command),
        ==,
        DfcReaderOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderCardError);
    munit_assert_size(c->num_apps, ==, before + 1);

    munit_assert_int(
        authenticate_ev2(&link, true, DFC_DAM_AUTH_KEY_NUMBER, auth), ==, DfcReaderOk);
    munit_assert_int(
        dfc_reader_delete_delegated_application_command(&link.session, app.aid, mac, &command),
        ==,
        DfcReaderOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_size(c->num_apps, ==, before);

    dfc_reader_session_clear(&link.session);
    munit_assert_int(
        dfc_reader_delete_delegated_application_command(&link.session, app.aid, mac, &command),
        ==,
        DfcReaderInvalid);
    link_close(&link);
    return MUNIT_OK;
}
#endif

// GetDFNames, one record an application, plain and under a login that MACs it.
static MunitResult test_df_names(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const uint8_t names[2][3] = {{'o', 'n', 'e'}, {'t', 'w', 'o'}};
    for(int logged_in = 0; logged_in < 2; logged_in++) {
        Link link = {0};
        DfcReaderExchange ex;
        DfcCommand command;
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        DfcCredential* c = &link.credential;
        for(size_t i = 0; i < 2; i++) {
            c->apps[i].has_iso_file_id = true;
            c->apps[i].iso_file_id = (uint16_t)(0xDF01 + i);
            memcpy(c->apps[i].iso_aid, names[i], sizeof(names[i]));
            c->apps[i].iso_aid_len = (uint8_t)sizeof(names[i]);
        }
        if(logged_in) {
            c->picc_key_settings_2 = DFC_KEY_TYPE_AES | 1;
            c->picc_auth_command = DFC_CMD_AUTHENTICATE_AES;
            c->picc_has_auth_commands = true;
            c->picc_auth_commands = DFC_AUTH_COMMAND_AES;
            munit_assert_true(dfc_credential_keys_resize(c, NULL, 1, DFC_AES_KEY_LENGTH));
            munit_assert_true(dfc_credential_set_key(c, NULL, 0, AES_KEY_0, DFC_AES_KEY_LENGTH));
            munit_assert_int(
                authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, 16), ==, DfcReaderOk);
        }
        munit_assert_int(dfc_command_get_df_names(&command), ==, DfcCommandOk);
        munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
        const uint8_t* record = NULL;
        size_t length = 0;
        for(size_t i = 0; i < 2; i++) {
            DfcResponseDfName name;
            munit_assert_int(dfc_reader_result_df_name(&ex, i, &record, &length), ==, DfcReaderOk);
            munit_assert_int(
                dfc_response_decode_df_name(record, length, &name), ==, DfcResponseDecodeOk);
            munit_assert_uint16(name.file_id, ==, (uint16_t)(0xDF01 + i));
            munit_assert_size(name.name_length, ==, sizeof(names[i]));
            munit_assert_memory_equal(sizeof(names[i]), name.name, names[i]);
            munit_assert_uint8(name.aid[2], ==, (uint8_t)(i + 1));
        }
        munit_assert_int(
            dfc_reader_result_df_name(&ex, 2, &record, &length), ==, DfcReaderInvalid);
        DfcResponseDfName name;
        munit_assert_int(
            dfc_response_decode_df_name(names[0], 3, &name), ==, DfcResponseDecodeMalformed);
        link_close(&link);
    }
    return MUNIT_OK;
}

#if DFC_ENABLE_SDM && DFC_ENABLE_EV2_SECURE_MESSAGING
// Turn SDM on with the client, read the settings and the counter back.
static MunitResult test_sdm_settings(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Link link = {0};
    DfcReaderExchange ex;
    DfcCommand command;
    iso_open(&link, DfcGenerationEv3);
    for(size_t i = 0; i < link.credential.num_files; i++) {
        DfcFile* file = &link.credential.files[i];
        if(file->app_index != 0 || file->number != FileLong) continue;
        file->comm_settings |= DFC_SDM_ENABLED_MASK;
        munit_assert_true(dfc_file_set_declared_size(file, LONG_FILE_SIZE));
        file->has_iso_file_id = true;
        file->iso_file_id = 9;
    }
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

    // UID and counter mirrored in the clear, and a MAC over what follows them.
    const DfcSdmLayout layout = {
        .options = DFC_SDM_UID_MIRROR_MASK | DFC_SDM_COUNTER_MIRROR_MASK |
                   DFC_SDM_ASCII_ENCODING_MASK,
        .access_rights = 0xE0F0,
        .uid_offset = 0,
        .read_counter_offset = 20,
        .mac_input_offset = 30,
        .mac_offset = 40,
    };
    uint8_t additional[32];
    size_t length = 0;
    munit_assert_int(
        dfc_command_sdm_settings(&layout, additional, 4, &length), ==, DfcCommandTooLong);
    munit_assert_int(
        dfc_command_sdm_settings(&layout, additional, sizeof(additional), &length),
        ==,
        DfcCommandOk);
    munit_assert_int(
        dfc_command_change_file_settings(
            &command, FileLong, DFC_COMM_PLAIN | DFC_SDM_ENABLED_MASK, 0xEEE0, additional, length),
        ==,
        DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_ENCIPHERED, &ex), ==, DfcReaderOk);

    munit_assert_int(dfc_command_get_file_settings(&command, FileLong), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_MAC, &ex), ==, DfcReaderOk);
    size_t reply_length = 0;
    const uint8_t* reply = dfc_reader_result_data(&ex, &reply_length);
    DfcResponseFullFileSettings settings;
    munit_assert_int(
        dfc_response_decode_full_file_settings(reply, reply_length, &settings),
        ==,
        DfcResponseDecodeOk);
    munit_assert_true(settings.has_sdm);
    munit_assert_uint32(settings.file.settings.data.size, ==, LONG_FILE_SIZE);
    munit_assert_uint8(settings.sdm.options, ==, layout.options);
    munit_assert_uint32(settings.sdm.read_counter_offset, ==, 20);
    munit_assert_uint32(settings.sdm.mac_offset, ==, 40);
    munit_assert_int(
        dfc_response_decode_full_file_settings(reply, reply_length - 1, &settings),
        ==,
        DfcResponseDecodeMalformed);

    munit_assert_int(dfc_command_get_file_counters(&command, FileLong), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_ENCIPHERED, &ex), ==, DfcReaderOk);
    reply = dfc_reader_result_data(&ex, &reply_length);
    uint32_t counter = 1;
    munit_assert_int(
        dfc_response_decode_file_counters(reply, reply_length, &counter), ==, DfcResponseDecodeOk);
    munit_assert_uint32(counter, ==, 0);

    // A MAC that would run past the file is refused.
    DfcSdmLayout wrong = layout;
    wrong.mac_offset = LONG_FILE_SIZE;
    munit_assert_int(
        dfc_command_sdm_settings(&wrong, additional, sizeof(additional), &length),
        ==,
        DfcCommandOk);
    munit_assert_int(
        dfc_command_change_file_settings(
            &command, FileLong, DFC_COMM_PLAIN | DFC_SDM_ENABLED_MASK, 0xEEE0, additional, length),
        ==,
        DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_ENCIPHERED, &ex), ==, DfcReaderCardError);
    link_close(&link);
    return MUNIT_OK;
}
#endif

static MunitResult test_full_file_settings(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcResponseFullFileSettings settings;
    // Additional access rights, and a Transaction MAC file.
    const uint8_t extra[] = {
        0x00, 0x80, 0x00, 0x00, 0x10, 0x00, 0x00, 0x02, 0x21, 0x43, 0xEE, 0xEE};
    munit_assert_int(
        dfc_response_decode_full_file_settings(extra, sizeof(extra), &settings),
        ==,
        DfcResponseDecodeOk);
    munit_assert_uint8(settings.additional_count, ==, 2);
    munit_assert_uint8(settings.additional[0].read.key_number, ==, 4);
    munit_assert_int(settings.additional[1].change.kind, ==, DfcResponseAccessFree);
    munit_assert_int(
        dfc_response_decode_full_file_settings(extra, sizeof(extra) - 1, &settings),
        ==,
        DfcResponseDecodeMalformed);
    const uint8_t tmac[] = {0x05, 0x00, 0x0F, 0x1F, 0x02, 0x07};
    munit_assert_int(
        dfc_response_decode_full_file_settings(tmac, sizeof(tmac), &settings),
        ==,
        DfcResponseDecodeOk);
    munit_assert_uint8(settings.transaction_mac_key_version, ==, 7);
    const uint8_t unknown[] = {0x09, 0x00, 0x00, 0x00};
    munit_assert_int(
        dfc_response_decode_full_file_settings(unknown, sizeof(unknown), &settings),
        ==,
        DfcResponseDecodeUnsupported);

    DfcResponseDelegatedInfo info;
    const uint8_t slot[] = {1, 64, 0, 62, 0, 0x0C, 0x0B, 0x0A};
    munit_assert_int(
        dfc_response_decode_delegated_info(slot, sizeof(slot), &info), ==, DfcResponseDecodeOk);
    munit_assert_uint16(info.quota_limit, ==, 64);
    munit_assert_uint8(info.aid[0], ==, 0x0A);
    munit_assert_int(
        dfc_response_decode_delegated_info(slot, 7, &info), ==, DfcResponseDecodeMalformed);
    return MUNIT_OK;
}

// Run one step of the block layer against the card until it is done.
static DfcReaderStatus block_run(Link* link, DfcIsoDepReader* blocks) {
    uint8_t out[DFC_ISO_DEP_READER_FRAME_MAX], in[DFC_ISO_DEP_READER_FRAME_MAX];
    size_t out_length = 0, in_length = 0;
    DfcReaderStatus status;
    while((status = dfc_iso_dep_reader_step(blocks, in, in_length, out, &out_length)) ==
          DfcReaderPending) {
        if(dfc_virtual_picc_iso_dep_frame_exchange(
               link->picc, out, out_length, in, sizeof(in), &in_length) != DfcVirtualPiccStatusOk)
            in_length = 0;
    }
    return status;
}

static MunitResult test_iso_dep_cid_and_pps(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const uint8_t cids[] = {0, 1, 14};
    for(size_t i = 0; i < sizeof(cids); i++) {
        Link link = {0};
        link_open(&link, DfcGenerationEv3, DfcReaderFramingNative);
        DfcIsoDepReader blocks;
        // 16 octets a frame, so that the answer comes chained.
        dfc_iso_dep_reader_begin(&blocks, 0);
        munit_assert_int(dfc_iso_dep_reader_set_cid(&blocks, cids[i]), ==, DfcReaderOk);
        munit_assert_int(block_run(&link, &blocks), ==, DfcReaderOk);
        munit_assert_int(dfc_iso_dep_reader_set_cid(&blocks, 1), ==, DfcReaderInvalid);
        munit_assert_int(dfc_iso_dep_reader_begin_pps(&blocks, 4, 0), ==, DfcReaderInvalid);
        munit_assert_int(dfc_iso_dep_reader_begin_pps(&blocks, 0, 0), ==, DfcReaderOk);
        munit_assert_int(block_run(&link, &blocks), ==, DfcReaderOk);

        const uint8_t get_version[] = {DFC_CMD_GET_VERSION};
        uint8_t answer[64];
        munit_assert_int(
            dfc_iso_dep_reader_begin_message(
                &blocks, get_version, sizeof(get_version), answer, sizeof(answer)),
            ==,
            DfcReaderOk);
        munit_assert_int(block_run(&link, &blocks), ==, DfcReaderOk);
        munit_assert_size(blocks.answer_length, ==, 8);
        munit_assert_uint8(answer[0], ==, DFC_CMD_ADDITIONAL_FRAME);
        munit_assert_int(dfc_iso_dep_reader_begin_pps(&blocks, 0, 0), ==, DfcReaderInvalid);
        munit_assert_int(dfc_iso_dep_reader_begin_deselect(&blocks), ==, DfcReaderOk);
        munit_assert_int(block_run(&link, &blocks), ==, DfcReaderOk);
        link_close(&link);
    }

    // The card here keeps to 106 kbit/s and answers no other request.
    Link link = {0};
    link_open(&link, DfcGenerationEv3, DfcReaderFramingNative);
    DfcIsoDepReader blocks;
    dfc_iso_dep_reader_begin(&blocks, 8);
    munit_assert_int(block_run(&link, &blocks), ==, DfcReaderOk);
    munit_assert_int(dfc_iso_dep_reader_begin_pps(&blocks, 2, 2), ==, DfcReaderOk);
    munit_assert_int(block_run(&link, &blocks), ==, DfcReaderCardError);
    link_close(&link);
    return MUNIT_OK;
}

// With two applications selected, bit 7 of a file number names the second one.
static MunitResult test_second_application_files(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Link link = {0};
    DfcReaderExchange ex;
    DfcCommand command;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    munit_assert_int(dfc_command_select_application(&command, AID_AES, AID_ISO), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    // The second application lets anyone create with these settings.
    link.credential.apps[1].key_settings_1 = 0x0F;
    const uint8_t second = DFC_FILE_SECOND_APPLICATION_MASK | 9;
    const DfcCommandDataFile file = {
        .file_no = second, .comm_settings = DFC_COMM_PLAIN, .access_rights = 0xEEEE, .size = 4};
    munit_assert_int(dfc_command_create_standard_data_file(&command, &file), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_not_null(dfc_credential_find_file_in_app(&link.credential, 1, 9));
    munit_assert_null(dfc_credential_find_file_in_app(&link.credential, 0, 9));
    munit_assert_int(dfc_command_delete_file(&command, second), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_null(dfc_credential_find_file_in_app(&link.credential, 1, 9));
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderCardError);
    munit_assert_int(
        dfc_command_delete_file(&command, DFC_FILE_SECOND_APPLICATION_MASK | 32),
        ==,
        DfcCommandInvalid);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_iso_arguments(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    uint8_t apdu[64];
    size_t len = 0;
    DfcReaderSession session;
    DfcReaderExchange ex;
    dfc_reader_session_init(&session);
    const uint8_t challenge[] = {0x00, DFC_ISO7816_INS_GET_CHALLENGE, 0, 0, 8};
    munit_assert_int(
        dfc_reader_iso_exchange_begin(&ex, &session, challenge, sizeof(challenge), NULL),
        ==,
        DfcReaderInvalid);
    munit_assert_int(
        dfc_reader_iso_exchange_begin(&ex, &session, challenge, 3, NULL), ==, DfcReaderInvalid);
    munit_assert_int(
        dfc_command_iso_read_binary(31, 0, 0, apdu, sizeof(apdu), &len), ==, DfcCommandInvalid);
    munit_assert_int(
        dfc_command_iso_read_binary(1, 256, 0, apdu, sizeof(apdu), &len), ==, DfcCommandInvalid);
    munit_assert_int(dfc_command_iso_read_binary(1, 0, 0, apdu, 4, &len), ==, DfcCommandTooLong);
    munit_assert_int(
        dfc_command_iso_select_file(4, 1, false, apdu, sizeof(apdu), &len), ==, DfcCommandInvalid);
    return MUNIT_OK;
}

static size_t send_frame(Link* link, const uint8_t* frame, size_t length, uint8_t* answer) {
    size_t answer_length = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_frame_exchange(
            link->picc, frame, length, answer, 64, &answer_length),
        ==,
        DfcVirtualPiccStatusOk);
    return answer_length;
}
#define FRAME(...) \
    send_frame(    \
        &link, (const uint8_t[]){__VA_ARGS__}, sizeof((const uint8_t[]){__VA_ARGS__}), answer)

// A reader that missed the card's latest block asks with R(NAK) under its own number. The
// card only confirms where it is, and the chain goes on without a gap.
static MunitResult test_nak_inside_a_chain(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    iso_open(&link, DfcGenerationEv3);
    uint8_t answer[64], read[34];
    FRAME(0xE0, 0x00);
    munit_assert_size(
        FRAME(0x02, 0x00, 0xA4, 0x04, 0x0C, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01),
        ==,
        3);
    munit_assert_size(FRAME(0x03, 0x00, 0xA4, 0x00, 0x0C, 0x02, 0x00, IsoPlain), ==, 3);
    size_t length = FRAME(0x02, 0x00, 0xB0, 0x00, 0x00, 0x20), total = 0;
    munit_assert_uint8(answer[0], ==, 0x12);
    for(uint8_t number = 1; answer[0] & 0x10; number ^= 1) {
        munit_assert_size(total + length - 1, <=, sizeof(read));
        memcpy(read + total, answer + 1, length - 1);
        total += length - 1;
        const size_t left = link.picc->pending_response_len;
        munit_assert_size(FRAME((uint8_t)(0xB2 | number)), ==, 1);
        munit_assert_uint8(answer[0], ==, 0xA2 | (number ^ 1));
        munit_assert_size(link.picc->pending_response_len, ==, left);
        length = FRAME((uint8_t)(0xA2 | number));
    }
    munit_assert_size(total + length - 1, ==, sizeof(read));
    memcpy(read + total, answer + 1, length - 1);
    for(size_t i = 0; i < 32; i++)
        munit_assert_uint8(read[i], ==, FilePlain * 0x10 + i);
    munit_assert_memory_equal(2, read + 32, ((const uint8_t[]){0x90, 0x00}));
    link_close(&link);
    return MUNIT_OK;
}

// The MAC that a write carries under an ISO or AES login covers all of it. Every octet of
// the MAC counts, and a wrong one ends the session and changes nothing.
static MunitResult test_wrong_command_mac(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    for(size_t wrong = 0; wrong <= DFC_WIRE_MAC_LENGTH; wrong++) {
        Link link;
        link_open(&link, DfcGenerationEv3, DfcReaderFramingNative);
        select_app(&link, AID_AES);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, 16), ==, DfcReaderOk);
        static const uint8_t data[] = {0xDE, 0xAD, 0xBE, 0xEF};
        DfcCommand command;
        munit_assert_int(
            dfc_command_write_data(&command, FileMac, 0, data, sizeof(data)), ==, DfcCommandOk);
        const DfcReaderOptions options = {.comm_mode = DFC_COMM_MAC};
        DfcReaderExchange ex;
        munit_assert_int(
            dfc_reader_exchange_begin(&ex, &link.session, link.framing, &command, &options),
            ==,
            DfcReaderOk);
        uint8_t frame[64], answer[64];
        size_t length = 0, answer_length = 0;
        munit_assert_int(
            dfc_reader_step(&ex, NULL, 0, frame, sizeof(frame), &length), ==, DfcReaderPending);
        // The last round changes nothing, to show that the rest is right.
        if(wrong < DFC_WIRE_MAC_LENGTH) frame[length - 1 - wrong] ^= 0x01;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc, frame, length, answer, sizeof(answer), &answer_length),
            ==,
            DfcVirtualPiccStatusOk);
        const bool accepted = wrong == DFC_WIRE_MAC_LENGTH;
        munit_assert_uint8(answer[0], ==, accepted ? DFC_STATUS_OK : DFC_STATUS_INTEGRITY_ERROR);
        munit_assert_int(
            dfc_emulator_native_authentication_active(link.picc->emulator), ==, accepted);
        DfcFile* file = NULL;
        for(size_t i = 0; i < link.credential.num_files && !file; i++)
            if(link.credential.files[i].app_index == 0 &&
               link.credential.files[i].number == FileMac)
                file = &link.credential.files[i];
        munit_assert_not_null(file);
        munit_assert_int(
            memcmp(dfc_file_data(&link.credential, file), data, sizeof(data)) == 0, ==, accepted);
        link_close(&link);
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/nak-inside-a-chain", test_nak_inside_a_chain, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/wrong-command-mac", test_wrong_command_mac, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/iso-files", test_iso_files, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/iso-under-login", test_iso_under_login, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if DFC_ENABLE_ISO7816_AUTH
    {"/iso-login-by-context", test_iso_login_by_context, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {"/change-free-settings-in-plain",
     test_change_free_settings_in_plain,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    {"/change-key-under-ev2", test_change_key_under_ev2, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if DFC_ENABLE_DELEGATED_APPLICATIONS && DFC_ENABLE_EV2_SECURE_MESSAGING
    {"/delete-delegated-application",
     test_delete_delegated_application,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
    {"/df-names", test_df_names, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if DFC_ENABLE_SDM && DFC_ENABLE_EV2_SECURE_MESSAGING
    {"/sdm-settings", test_sdm_settings, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {"/full-file-settings", test_full_file_settings, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/iso-dep-cid-and-pps", test_iso_dep_cid_and_pps, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/second-application-files",
     test_second_application_files,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/iso-arguments", test_iso_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/dfc_reader_features", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char** argv) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
