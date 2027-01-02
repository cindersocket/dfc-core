#include "munit/munit.h"

#include "dfc_der.h"
#include "dfc_reader_test_link.h"
#include "dfc_text.h"

static void expect_credential_unchanged(const DfcCredential* before, const DfcCredential* after) {
    munit_assert_memory_equal(sizeof(*before), before, after);
}

static MunitResult test_disabled_round_trips(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    DfcCredential credential;
    dfc_credential_clear(&credential);
    credential.uid_len = DFC_DESFIRE_UID_LEN;
    memcpy(credential.uid, "\x04\x22\x33\x44\x55\x66\x77", credential.uid_len);
    credential.card.generation = DfcGenerationEv3;
    credential.card.storage = 4096;
    credential.card.uid_provenance = DfcUidProvenanceReal;
    credential.picc_key_settings_1 = 0x0F;
    credential.picc_key_settings_2 = DFC_KEY_TYPE_AES | 1;
    munit_assert_true(dfc_credential_keys_resize(&credential, NULL, 1, DFC_AES_KEY_LENGTH));
    const uint8_t aid[] = {0x01, 0x00, 0x00};
    DfcApplication* app = dfc_credential_create_application_desfire_order(
        &credential, aid, 0x0F, DFC_KEY_TYPE_AES | 1);
    munit_assert_not_null(app);
    app->auth_command = DFC_CMD_AUTHENTICATE_AES;
    app->delegated = true;
    app->delegated_quota_limit = 64;
    app->delegated_free_blocks = 60;
    app->delegated_format_disabled = true;

    static uint8_t der[DFC_DER_MAX_SIZE];
    size_t der_len = 0;
    munit_assert_int(dfc_der_encode(&credential, der, sizeof(der), &der_len), ==, DfcDerOk);
    static DfcCredential decoded;
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerOk);
    munit_assert_true(decoded.apps[0].delegated_format_disabled);

    static char text[DFC_TEXT_MAX_SIZE];
    size_t text_len = 0;
    munit_assert_int(dfc_text_write(&credential, text, sizeof(text), &text_len), ==, DfcTextOk);
    munit_assert_not_null(strstr(text, "Application 00 Delegated Format Disabled: 1\n"));
    DfcTextError detail = {0};
    munit_assert_int(dfc_text_parse(&decoded, text, text_len, &detail), ==, DfcTextOk);
    munit_assert_true(decoded.apps[0].delegated_format_disabled);
    return MUNIT_OK;
}

static size_t find_bytes(const uint8_t* data, size_t length, const uint8_t* part, size_t size) {
    for(size_t i = 0; i + size <= length; i++)
        if(memcmp(data + i, part, size) == 0) return i;
    return SIZE_MAX;
}

static MunitResult test_default_key_round_trips(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    static DfcCredential credential, decoded;
    static uint8_t der[DFC_DER_MAX_SIZE];
    static char text[DFC_TEXT_MAX_SIZE];
    size_t der_len = 0, text_len = 0;
    dfc_credential_clear(&credential);
    credential.uid_len = DFC_DESFIRE_UID_LEN;
    memcpy(credential.uid, "\x04\x22\x33\x44\x55\x66\x77", credential.uid_len);
    credential.card.generation = DfcGenerationEv1;
    credential.card.storage = 2048;
    credential.card.uid_provenance = DfcUidProvenanceReal;
    credential.picc_key_settings_1 = 0x0F;
    credential.picc_key_settings_2 = 1;
    munit_assert_true(dfc_credential_keys_resize(&credential, NULL, 1, 16));

    // The factory default is not written at all.
    munit_assert_int(dfc_der_encode(&credential, der, sizeof(der), &der_len), ==, DfcDerOk);
    // An EV1 always takes the ISO login for its own key, also after it was saved.
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerOk);
    munit_assert_true(dfc_credential_picc_auth_commands(&decoded) & DFC_AUTH_COMMAND_ISO7816);
    const size_t plain_len = der_len;
    munit_assert_int(dfc_text_write(&credential, text, sizeof(text), &text_len), ==, DfcTextOk);
    munit_assert_null(strstr(text, "Default Key"));

    for(size_t i = 0; i < sizeof(credential.picc_default_key); i++)
        credential.picc_default_key[i] = (uint8_t)(i + 1);
    munit_assert_int(dfc_der_encode(&credential, der, sizeof(der), &der_len), ==, DfcDerOk);
    munit_assert_size(der_len, >=, plain_len + 2 + sizeof(credential.picc_default_key));
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerOk);
    munit_assert_memory_equal(
        sizeof(decoded.picc_default_key), decoded.picc_default_key, credential.picc_default_key);
    munit_assert_int(dfc_text_write(&credential, text, sizeof(text), &text_len), ==, DfcTextOk);
    char* line = strstr(text, "PICC Default Key: 01 02 03");
    munit_assert_not_null(line);
    DfcTextError detail = {0};
    munit_assert_int(dfc_text_parse(&decoded, text, text_len, &detail), ==, DfcTextOk);
    munit_assert_memory_equal(
        sizeof(decoded.picc_default_key), decoded.picc_default_key, credential.picc_default_key);

    // Spelling out the factory default is refused in both encodings.
    const size_t at =
        find_bytes(der, der_len, credential.picc_default_key, sizeof(credential.picc_default_key));
    munit_assert_size(at, !=, SIZE_MAX);
    munit_assert_uint8(der[at - 2], ==, 0x91);
    memset(der + at, 0, sizeof(credential.picc_default_key));
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerMalformed);
    line += strlen("PICC Default Key: ");
    for(size_t i = 0; i < sizeof(credential.picc_default_key); i++)
        memcpy(line + 3 * i, "00", 2);
    munit_assert_int(dfc_text_parse(&decoded, text, text_len, &detail), !=, DfcTextOk);

    // The field is new in version 8.
    munit_assert_int(dfc_der_encode(&credential, der, sizeof(der), &der_len), ==, DfcDerOk);
    const uint8_t version[] = {0x80, 0x01, DFC_FORMAT_VERSION};
    const size_t version_at = find_bytes(der, der_len, version, sizeof(version));
    munit_assert_size(version_at, <, 8);
    der[version_at + 2] = 7;
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerMalformed);
    return MUNIT_OK;
}

// Setting a card-level key switches on its feature, and which keys are set survives a save.
static MunitResult test_card_keys_round_trip(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    static DfcCredential credential, decoded;
    static uint8_t der[DFC_DER_MAX_SIZE];
    static char text[DFC_TEXT_MAX_SIZE];
    size_t der_len = 0, text_len = 0;
    dfc_credential_clear(&credential);
    credential.uid_len = DFC_DESFIRE_UID_LEN;
    memcpy(credential.uid, "\x04\x22\x33\x44\x55\x66\x77", credential.uid_len);
    credential.card.generation = DfcGenerationEv2;
    credential.card.storage = 4096;
    credential.card.uid_provenance = DfcUidProvenanceReal;
    credential.picc_key_settings_1 = 0x0F;
    credential.picc_key_settings_2 = DFC_KEY_TYPE_AES | 1;
    munit_assert_true(dfc_credential_keys_resize(&credential, NULL, 1, DFC_AES_KEY_LENGTH));
    munit_assert_int(dfc_text_write(&credential, text, sizeof(text), &text_len), ==, DfcTextOk);
    munit_assert_null(strstr(text, "Card Key State"));

    static const uint8_t numbers[] = {0x10, 0x20, 0x21, 0x23};
    uint8_t key[DFC_AES_KEY_LENGTH];
    for(size_t i = 0; i < sizeof(numbers); i++) {
        memset(key, 0xA0 + (int)i, sizeof(key));
        munit_assert_false(dfc_credential_card_key_is_set(&credential, numbers[i]));
        munit_assert_true(
            dfc_credential_set_card_key(&credential, numbers[i], key, (uint8_t)(i + 1)));
    }
    munit_assert_false(dfc_credential_set_card_key(&credential, 0x13, key, 0));
    munit_assert_true(credential.picc_has_proximity_key);
    munit_assert_uint16(credential.picc_proximity_published_response_time, ==, 0x06A0);
    munit_assert_true(credential.virtual_card_configured);

    munit_assert_int(dfc_der_encode(&credential, der, sizeof(der), &der_len), ==, DfcDerOk);
    munit_assert_int(dfc_text_write(&credential, text, sizeof(text), &text_len), ==, DfcTextOk);
    for(int as_text = 0; as_text < 2; as_text++) {
        DfcTextError detail = {0};
        if(as_text)
            munit_assert_int(dfc_text_parse(&decoded, text, text_len, &detail), ==, DfcTextOk);
        else
            munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerOk);
        for(uint8_t number = 0x10; number <= 0x23; number++) {
            const uint8_t* at = memchr(numbers, number, sizeof(numbers));
            munit_assert_int(dfc_credential_card_key_is_set(&decoded, number), ==, at != NULL);
            if(!at) continue;
            memset(key, 0xA0 + (int)(at - numbers), sizeof(key));
            munit_assert_memory_equal(sizeof(key), dfc_credential_card_key(&decoded, number), key);
            munit_assert_uint8(
                dfc_credential_card_key_version(&decoded, number), ==, at - numbers + 1);
        }
    }

    // It cannot name a key whose value the file does not hold.
    char* line = strstr(text, "PICC Card Key State: 59 ");
    munit_assert_not_null(line);
    memcpy(line + strlen("PICC Card Key State: "), "D9", 2);
    DfcTextError detail = {0};
    munit_assert_int(dfc_text_parse(&decoded, text, text_len, &detail), !=, DfcTextOk);

    // The field is new in version 8.
    const uint8_t version[] = {0x80, 0x01, DFC_FORMAT_VERSION};
    const size_t version_at = find_bytes(der, der_len, version, sizeof(version));
    munit_assert_size(version_at, <, 8);
    der[version_at + 2] = 7;
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerMalformed);
    return MUNIT_OK;
}

#if DFC_ENABLE_DELEGATED_APPLICATIONS
// The version and quota of a slot outlive its application, also in a saved card.
static MunitResult
    test_delegated_slots_round_trip(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    static DfcCredential credential, decoded;
    static uint8_t der[DFC_DER_MAX_SIZE];
    static char text[DFC_TEXT_MAX_SIZE];
    size_t der_len = 0, text_len = 0;
    dfc_credential_clear(&credential);
    credential.uid_len = DFC_DESFIRE_UID_LEN;
    memcpy(credential.uid, "\x04\x22\x33\x44\x55\x66\x77", credential.uid_len);
    credential.card.generation = DfcGenerationEv3;
    credential.card.storage = 8192;
    credential.card.uid_provenance = DfcUidProvenanceReal;
    credential.picc_key_settings_1 = 0x0F;
    credential.picc_key_settings_2 = DFC_KEY_TYPE_AES | 1;
    munit_assert_true(dfc_credential_keys_resize(&credential, NULL, 1, DFC_AES_KEY_LENGTH));

    DfcApplication app = {0};
    dfc_credential_keep_delegated_slot(&credential, &app);
    munit_assert_uint8(credential.picc_delegated_slot_count, ==, 0);
    app.delegated = true;
    // One more than there are places: the slot kept longest makes room.
    for(uint16_t i = 0; i <= DFC_DELEGATED_EMPTY_SLOTS; i++) {
        app.delegated_slot_number = (uint16_t)(0x1230 + i);
        app.delegated_slot_version = (uint8_t)(i + 1);
        app.delegated_quota_limit = (uint16_t)(0x0140 + i);
        dfc_credential_keep_delegated_slot(&credential, &app);
    }
    munit_assert_uint8(credential.picc_delegated_slot_count, ==, DFC_DELEGATED_EMPTY_SLOTS);
    munit_assert_null(dfc_credential_empty_delegated_slot(&credential, 0x1230));
    munit_assert_memory_equal(
        DFC_DELEGATED_SLOT_LENGTH,
        dfc_credential_empty_delegated_slot(&credential, 0x1232),
        "\x12\x32\x03\x01\x42");
    // Keeping a slot again replaces what was known about it.
    app.delegated_slot_number = 0x1232;
    dfc_credential_keep_delegated_slot(&credential, &app);
    munit_assert_uint8(credential.picc_delegated_slot_count, ==, DFC_DELEGATED_EMPTY_SLOTS);
    dfc_credential_forget_delegated_slot(&credential, 0x1231);
    dfc_credential_forget_delegated_slot(&credential, 0x9999);
    munit_assert_uint8(credential.picc_delegated_slot_count, ==, DFC_DELEGATED_EMPTY_SLOTS - 1);

    munit_assert_int(dfc_der_encode(&credential, der, sizeof(der), &der_len), ==, DfcDerOk);
    munit_assert_int(dfc_text_write(&credential, text, sizeof(text), &text_len), ==, DfcTextOk);
    const size_t length = (DFC_DELEGATED_EMPTY_SLOTS - 1) * DFC_DELEGATED_SLOT_LENGTH;
    for(int as_text = 0; as_text < 2; as_text++) {
        DfcTextError detail = {0};
        if(as_text)
            munit_assert_int(dfc_text_parse(&decoded, text, text_len, &detail), ==, DfcTextOk);
        else
            munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerOk);
        munit_assert_uint8(
            decoded.picc_delegated_slot_count, ==, credential.picc_delegated_slot_count);
        munit_assert_memory_equal(
            length, decoded.picc_delegated_slots, credential.picc_delegated_slots);
    }

    // Refused: no slot, half a slot, too many, no quota, and one slot twice.
    static const uint8_t twice[] = {0, 1, 0, 0, 9, 0, 1, 2, 0, 9};
    static const uint8_t no_quota[] = {0, 1, 0, 0, 0};
    uint8_t many[DFC_DELEGATED_EMPTY_SLOTS_LENGTH + DFC_DELEGATED_SLOT_LENGTH];
    for(size_t i = 0; i < sizeof(many); i++)
        many[i] = (uint8_t)(i / DFC_DELEGATED_SLOT_LENGTH + 1);
    munit_assert_false(dfc_credential_restore_delegated_slots(&decoded, twice, 0));
    munit_assert_false(dfc_credential_restore_delegated_slots(&decoded, twice, 4));
    munit_assert_false(dfc_credential_restore_delegated_slots(&decoded, twice, sizeof(twice)));
    munit_assert_false(
        dfc_credential_restore_delegated_slots(&decoded, no_quota, sizeof(no_quota)));
    munit_assert_false(dfc_credential_restore_delegated_slots(&decoded, many, sizeof(many)));
    munit_assert_true(
        dfc_credential_restore_delegated_slots(&decoded, many, DFC_DELEGATED_EMPTY_SLOTS_LENGTH));

    // The field is new in version 8, and formatting the card forgets every slot.
    const uint8_t version[] = {0x80, 0x01, DFC_FORMAT_VERSION};
    const size_t version_at = find_bytes(der, der_len, version, sizeof(version));
    munit_assert_size(version_at, <, 8);
    der[version_at + 2] = 7;
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerMalformed);
    dfc_credential_format_picc(&credential);
    munit_assert_uint8(credential.picc_delegated_slot_count, ==, 0);
    return MUNIT_OK;
}
#endif

#if DFC_ENABLE_VIRTUAL_CARD
// A card can require proximity without a virtual card, and a saved one still does.
static MunitResult
    test_proximity_mandatory_round_trip(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    static DfcCredential credential, decoded;
    static uint8_t der[DFC_DER_MAX_SIZE];
    static char text[DFC_TEXT_MAX_SIZE];
    size_t der_len = 0, text_len = 0;
    DfcTextError detail = {0};
    dfc_credential_clear(&credential);
    credential.uid_len = DFC_DESFIRE_UID_LEN;
    memcpy(credential.uid, "\x04\x22\x33\x44\x55\x66\x77", credential.uid_len);
    credential.card.generation = DfcGenerationEv3;
    credential.card.storage = 8192;
    credential.virtual_card_proximity_mandatory = true;
    munit_assert_int(dfc_der_encode(&credential, der, sizeof(der), &der_len), ==, DfcDerOk);
    munit_assert_int(dfc_text_write(&credential, text, sizeof(text), &text_len), ==, DfcTextOk);
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerOk);
    munit_assert_true(decoded.virtual_card_proximity_mandatory);
    munit_assert_false(decoded.virtual_card_configured);
    munit_assert_int(dfc_text_parse(&decoded, text, text_len, &detail), ==, DfcTextOk);
    munit_assert_true(decoded.virtual_card_proximity_mandatory);
    munit_assert_false(decoded.virtual_card_configured);

    // Never written as false, and new in version 8.
    static const uint8_t field[] = {0x94, 0x01, 0xFF};
    const size_t at = find_bytes(der, der_len, field, sizeof(field));
    munit_assert_size(at, <, der_len);
    der[at + 2] = 0;
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerMalformed);
    der[at + 2] = 0xFF;
    static const uint8_t version[] = {0x80, 0x01, DFC_FORMAT_VERSION};
    const size_t version_at = find_bytes(der, der_len, version, sizeof(version));
    der[version_at + 2] = 7;
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerMalformed);

    // An installed virtual card keeps the setting in its own body.
    credential.virtual_card_configured = true;
    credential.virtual_card_installation_id_len = 1;
    credential.virtual_card_uid_len = DFC_DESFIRE_UID_LEN;
    munit_assert_int(dfc_der_encode(&credential, der, sizeof(der), &der_len), ==, DfcDerOk);
    munit_assert_size(find_bytes(der, der_len, field, sizeof(field)), >=, der_len);
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerOk);
    munit_assert_true(decoded.virtual_card_proximity_mandatory);

    // Authentication can be required of a virtual card only, and an EV1 has neither.
    credential.virtual_card_configured = false;
    credential.virtual_card_authentication_mandatory = true;
    munit_assert_int(dfc_credential_validate_model(&credential), ==, DfcModelMalformed);
    credential.virtual_card_authentication_mandatory = false;
    munit_assert_int(dfc_credential_validate_model(&credential), ==, DfcModelOk);
    credential.card.generation = DfcGenerationEv1;
    munit_assert_int(dfc_credential_validate_model(&credential), ==, DfcModelMalformed);
    return MUNIT_OK;
}
#endif

static uint8_t send_configuration(Link* link, uint8_t value, uint8_t comm_mode) {
    DfcCommand command;
    DfcReaderExchange exchange;
    munit_assert_int(
        dfc_command_set_configuration(&command, DFC_CONFIGURATION_CARD_OR_APPLICATION, &value, 1),
        ==,
        DfcCommandOk);
    DfcReaderStatus status = link_send(link, &command, comm_mode, &exchange);
    if(status == DfcReaderOk) return DFC_STATUS_OK;
    munit_assert_int(status, ==, DfcReaderCardError);
    return dfc_reader_result_status(&exchange);
}

static void open_authenticated_picc(Link* link, DfcGeneration generation) {
    link_open(link, generation, DfcReaderFramingNative);
    link->credential.picc_key_settings_1 = 0x0F;
    link->credential.picc_key_settings_2 = DFC_KEY_TYPE_AES | 1;
    link->credential.picc_auth_command = DFC_CMD_AUTHENTICATE_AES;
    link->credential.picc_has_auth_commands = true;
    link->credential.picc_auth_commands =
        dfc_credential_default_auth_commands(link->credential.picc_key_settings_2, generation);
    munit_assert_true(dfc_credential_keys_resize(&link->credential, NULL, 1, sizeof(AES_KEY_0)));
    munit_assert_true(
        dfc_credential_set_key(&link->credential, NULL, 0, AES_KEY_0, sizeof(AES_KEY_0)));
    munit_assert_int(
        authenticate(link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);
}

static void enable_delegated_format_control(Link* link, size_t app_index);

static void check_picc_configuration(
    uint8_t configuration,
    bool random_id,
    bool legacy_random_id,
    bool proximity_mandatory,
    bool authentication_mandatory) {
    Link link;
    open_authenticated_picc(&link, DfcGenerationEv3);
    if((configuration & DFC_CONFIGURATION_PROXIMITY_MANDATORY) != 0) {
        link.credential.picc_has_proximity_key = true;
    }
    if((configuration & DFC_CONFIGURATION_AUTHENTICATION_MANDATORY) != 0) {
        link.credential.virtual_card_configured = true;
    }
    dfc_credential_clear_dirty(&link.credential);

    munit_assert_uint8(
        send_configuration(&link, configuration, DFC_COMM_ENCIPHERED), ==, DFC_STATUS_OK);
    munit_assert_true(link.credential.picc_format_disabled);
    munit_assert_int(link.credential.picc_random_id, ==, random_id);
    munit_assert_int(link.credential.picc_random_id_legacy, ==, legacy_random_id);
    munit_assert_int(link.credential.virtual_card_proximity_mandatory, ==, proximity_mandatory);
    munit_assert_int(
        link.credential.virtual_card_authentication_mandatory, ==, authentication_mandatory);
    munit_assert_true(link.credential.dirty);
    link_close(&link);
}

static MunitResult
    test_picc_configuration_bits_compose(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    check_picc_configuration(0x03, true, false, false, false);
    check_picc_configuration(0x05, false, false, true, false);
    check_picc_configuration(0x09, false, false, false, true);
    check_picc_configuration(0x23, true, true, false, false);
    return MUNIT_OK;
}

static MunitResult
    test_picc_configuration_validation_is_atomic(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    static const uint8_t invalid[] = {0x20, 0x10, 0x40, 0x80};
    for(size_t i = 0; i < sizeof(invalid); i++) {
        Link link;
        open_authenticated_picc(&link, DfcGenerationEv3);
        DfcCredential before = link.credential;
        munit_assert_uint8(
            send_configuration(&link, invalid[i], DFC_COMM_ENCIPHERED),
            ==,
            DFC_STATUS_PARAMETER_ERROR);
        expect_credential_unchanged(&before, &link.credential);
        link_close(&link);
    }
    return MUNIT_OK;
}

static MunitResult
    test_picc_configuration_requires_virtual_card(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    // Selection needs a virtual card to select. A proximity check needs no key of its own:
    // the card takes the setting before key 0x21 is set.
    Link link;
    open_authenticated_picc(&link, DfcGenerationEv3);
    DfcCredential before = link.credential;
    munit_assert_uint8(
        send_configuration(&link, DFC_CONFIGURATION_AUTHENTICATION_MANDATORY, DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_PERMISSION_DENIED);
    expect_credential_unchanged(&before, &link.credential);
    link_close(&link);

    open_authenticated_picc(&link, DfcGenerationEv3);
    munit_assert_uint8(
        send_configuration(&link, DFC_CONFIGURATION_PROXIMITY_MANDATORY, DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_OK);
    munit_assert_true(link.credential.virtual_card_proximity_mandatory);
    munit_assert_false(link.credential.picc_has_proximity_key);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult
    test_legacy_generation_configuration(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    open_authenticated_picc(&link, DfcGenerationEv1);
    munit_assert_uint8(send_configuration(&link, 0x03, DFC_COMM_ENCIPHERED), ==, DFC_STATUS_OK);
    munit_assert_true(link.credential.picc_format_disabled);
    munit_assert_true(link.credential.picc_random_id);
    munit_assert_false(link.credential.picc_random_id_legacy);
    link_close(&link);

    open_authenticated_picc(&link, DfcGenerationEv1);
    DfcCredential before = link.credential;
    munit_assert_uint8(
        send_configuration(&link, 0x05, DFC_COMM_ENCIPHERED), ==, DFC_STATUS_PARAMETER_ERROR);
    expect_credential_unchanged(&before, &link.credential);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_invalid_application_selection_cannot_configure_picc(
    const MunitParameter params[],
    void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    open_authenticated_picc(&link, DfcGenerationEv3);
    link.picc->emulator->selected_application = DfcEmulatorSelectedApplicationApp;
    link.picc->emulator->selected_app_index = link.credential.num_apps;
    DfcCredential before = link.credential;
    munit_assert_uint8(
        send_configuration(&link, DFC_CONFIGURATION_DISABLE_FORMAT, DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_PERMISSION_DENIED);
    expect_credential_unchanged(&before, &link.credential);
    link_close(&link);
    return MUNIT_OK;
}

static void format_delegated_and_prove_session(Link* link) {
    DfcCommand command;
    DfcReaderExchange exchange;
    munit_assert_int(dfc_command_format_picc(&command), ==, DfcCommandOk);
    munit_assert_int(link_send(link, &command, DFC_COMM_MAC, &exchange), ==, DfcReaderOk);
    munit_assert_true(dfc_reader_session_is_authenticated(&link->session));

    munit_assert_int(dfc_command_get_key_settings(&command), ==, DfcCommandOk);
    munit_assert_int(link_send(link, &command, DFC_COMM_MAC, &exchange), ==, DfcReaderOk);
    munit_assert_true(dfc_reader_session_is_authenticated(&link->session));
}

static MunitResult
    test_successful_format_preserves_session(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    open_authenticated_picc(&link, DfcGenerationEv3);
    DfcCommand command;
    DfcReaderExchange exchange;
    munit_assert_int(dfc_command_format_picc(&command), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_MAC, &exchange), ==, DfcReaderOk);
    munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
    munit_assert_int(link_send(&link, &command, DFC_COMM_MAC, &exchange), ==, DfcReaderCardError);
    munit_assert_uint8(dfc_reader_result_status(&exchange), ==, DFC_STATUS_AUTHENTICATION_ERR);
    link_close(&link);

    link_open(&link, DfcGenerationEv3, DfcReaderFramingNative);
    enable_delegated_format_control(&link, 0);
    select_app(&link, AID_AES);
    munit_assert_false(link.session.selected_application_is_picc);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);
    munit_assert_false(link.session.selected_application_is_picc);
    format_delegated_and_prove_session(&link);
    link_close(&link);
    return MUNIT_OK;
}

static void enable_delegated_format_control(Link* link, size_t app_index) {
    link->credential.apps[app_index].delegated = true;
    link->credential.apps[app_index].delegated_quota_limit = 64;
    link->credential.apps[app_index].delegated_free_blocks = 60;
}

static void check_legacy_family(
    const uint8_t aid[3],
    size_t app_index,
    uint8_t cipher,
    const uint8_t* key,
    size_t key_len) {
    Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingNative);
    enable_delegated_format_control(&link, app_index);
    select_app(&link, aid);
    munit_assert_int(authenticate(&link, cipher, 0, key, key_len), ==, DfcReaderOk);
    uint8_t status =
        send_configuration(&link, DFC_CONFIGURATION_DISABLE_FORMAT, DFC_COMM_ENCIPHERED);
    munit_assert_true(link.credential.apps[app_index].delegated_format_disabled);
    munit_assert_uint8(status, ==, DFC_STATUS_OK);
    munit_assert_true(link.credential.apps[app_index].delegated_format_disabled);
    munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
    link_close(&link);
}

static MunitResult
    test_supported_authentication_families(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    check_legacy_family(AID_AES, 0, DFC_CMD_AUTHENTICATE_AES, AES_KEY_0, sizeof(AES_KEY_0));
    check_legacy_family(AID_ISO, 1, DFC_CMD_AUTHENTICATE_ISO, TDES_KEY_0, sizeof(TDES_KEY_0));
    check_legacy_family(AID_D40, 3, DFC_CMD_AUTHENTICATE_LEGACY, DES_KEY_0, sizeof(DES_KEY_0));
    return MUNIT_OK;
}

static void
    check_picc_family(uint8_t cipher, const uint8_t* key, size_t key_len, uint8_t key_type) {
    Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingNative);
    link.credential.picc_key_settings_1 = 0x0F;
    link.credential.picc_key_settings_2 = key_type | 1;
    link.credential.picc_auth_command = cipher;
    link.credential.picc_has_auth_commands = true;
    link.credential.picc_auth_commands = dfc_credential_default_auth_commands(
        link.credential.picc_key_settings_2, link.credential.card.generation);
    munit_assert_true(dfc_credential_keys_resize(&link.credential, NULL, 1, key_len));
    munit_assert_true(dfc_credential_set_key(&link.credential, NULL, 0, key, key_len));

    munit_assert_int(authenticate(&link, cipher, 0, key, key_len), ==, DfcReaderOk);
    munit_assert_uint8(
        send_configuration(&link, DFC_CONFIGURATION_DISABLE_FORMAT, DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_OK);
    munit_assert_true(link.credential.picc_format_disabled);

    DfcCommand format;
    DfcReaderExchange exchange;
    munit_assert_int(dfc_command_format_picc(&format), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &format, DFC_COMM_MAC, &exchange), ==, DfcReaderCardError);
    munit_assert_uint8(dfc_reader_result_status(&exchange), ==, DFC_STATUS_ILLEGAL_COMMAND_CODE);
    link_close(&link);
}

static MunitResult
    test_picc_supported_authentication_families(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    check_picc_family(DFC_CMD_AUTHENTICATE_AES, AES_KEY_0, sizeof(AES_KEY_0), DFC_KEY_TYPE_AES);
    check_picc_family(
        DFC_CMD_AUTHENTICATE_ISO, TDES_KEY_0, sizeof(TDES_KEY_0), DFC_KEY_TYPE_DES_2K3DES);
    check_picc_family(
        DFC_CMD_AUTHENTICATE_LEGACY, DES_KEY_0, sizeof(DES_KEY_0), DFC_KEY_TYPE_DES_2K3DES);
    return MUNIT_OK;
}

static MunitResult
    test_picc_requires_master_atomically(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingNative);
    link.credential.picc_key_settings_1 = 0x0F;
    link.credential.picc_key_settings_2 = DFC_KEY_TYPE_AES | 2;
    link.credential.picc_auth_command = DFC_CMD_AUTHENTICATE_AES;
    link.credential.picc_has_auth_commands = true;
    link.credential.picc_auth_commands = dfc_credential_default_auth_commands(
        link.credential.picc_key_settings_2, link.credential.card.generation);
    munit_assert_true(dfc_credential_keys_resize(&link.credential, NULL, 2, sizeof(AES_KEY_0)));
    munit_assert_true(
        dfc_credential_set_key(&link.credential, NULL, 0, AES_KEY_0, sizeof(AES_KEY_0)));
    munit_assert_true(
        dfc_credential_set_key(&link.credential, NULL, 1, AES_KEY_1, sizeof(AES_KEY_1)));

    DfcCredential before = link.credential;
    munit_assert_uint8(
        send_configuration(&link, DFC_CONFIGURATION_DISABLE_FORMAT, DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_AUTHENTICATION_ERR);
    expect_credential_unchanged(&before, &link.credential);

    uint8_t wrong_key[sizeof(AES_KEY_0)];
    memcpy(wrong_key, AES_KEY_0, sizeof(wrong_key));
    wrong_key[0] ^= 1;
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, wrong_key, sizeof(wrong_key)),
        ==,
        DfcReaderCardError);
    expect_credential_unchanged(&before, &link.credential);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult
    test_corrupt_full_command_is_atomic(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingNative);
    enable_delegated_format_control(&link, 0);
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);
    DfcCredential before = link.credential;

    uint8_t value = DFC_CONFIGURATION_DISABLE_FORMAT;
    DfcCommand command;
    DfcReaderExchange exchange;
    DfcReaderOptions options = {.comm_mode = DFC_COMM_ENCIPHERED};
    munit_assert_int(
        dfc_command_set_configuration(&command, DFC_CONFIGURATION_CARD_OR_APPLICATION, &value, 1),
        ==,
        DfcCommandOk);
    munit_assert_int(
        dfc_reader_exchange_begin(
            &exchange, &link.session, DfcReaderFramingNative, &command, &options),
        ==,
        DfcReaderOk);
    uint8_t request[DFC_COMMAND_MAX_APDU];
    size_t request_len = 0;
    munit_assert_int(
        dfc_reader_step(&exchange, NULL, 0, request, sizeof(request), &request_len),
        ==,
        DfcReaderPending);
    munit_assert_size(request_len, >, 2);
    request[request_len - 1] ^= 0x80;
    uint8_t response[32];
    size_t response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, request, request_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(response_len, ==, 1);
    munit_assert_uint8(response[0], ==, DFC_STATUS_INTEGRITY_ERROR);
    expect_credential_unchanged(&before, &link.credential);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_authenticated_disable(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    link.credential.apps[0].delegated = true;
    link.credential.apps[0].delegated_quota_limit = 64;
    link.credential.apps[0].delegated_free_blocks = 60;
    select_app(&link, AID_AES);

    DfcCredential before = link.credential;
    munit_assert_uint8(
        send_configuration(&link, DFC_CONFIGURATION_DISABLE_FORMAT, DFC_COMM_PLAIN),
        ==,
        DFC_STATUS_AUTHENTICATION_ERR);
    expect_credential_unchanged(&before, &link.credential);

    munit_assert_int(authenticate_ev2(&link, true, 1, AES_KEY_1), ==, DfcReaderOk);
    before = link.credential;
    munit_assert_uint8(
        send_configuration(&link, DFC_CONFIGURATION_DISABLE_FORMAT, DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_AUTHENTICATION_ERR);
    expect_credential_unchanged(&before, &link.credential);

    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    dfc_credential_clear_dirty(&link.credential);
    munit_assert_uint8(
        send_configuration(&link, DFC_CONFIGURATION_DISABLE_FORMAT, DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_OK);
    munit_assert_true(link.credential.apps[0].delegated_format_disabled);
    munit_assert_true(link.credential.dirty);
    munit_assert_true(dfc_reader_session_is_authenticated(&link.session));

    DfcCommand format;
    DfcReaderExchange exchange;
    munit_assert_int(dfc_command_format_picc(&format), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &format, DFC_COMM_MAC, &exchange), ==, DfcReaderCardError);
    munit_assert_uint8(dfc_reader_result_status(&exchange), ==, DFC_STATUS_PERMISSION_DENIED);
    link_close(&link);
    return MUNIT_OK;
}

// --- SetConfiguration option 0x04: Secure Messaging Configuration -----------
// Reproduces the live multi-application enrollment step in the host closed loop: authenticate
// the PICC master over EV2, then issue SetConfiguration option 0x04 with the
// captured payload 00 03 (reserved byte, then disable D40 + EV1). This is the
// frame that aborted enrollment on hardware before the handler existed.

static void open_authenticated_picc_ev2(Link* link) {
    link_open(link, DfcGenerationEv3, DfcReaderFramingNative);
    link->credential.picc_key_settings_1 = 0x0F;
    link->credential.picc_key_settings_2 = DFC_KEY_TYPE_AES | 1;
    link->credential.picc_auth_command = DFC_CMD_AUTHENTICATE_AES;
    link->credential.picc_has_auth_commands = true;
    link->credential.picc_auth_commands =
        dfc_credential_default_auth_commands(
            link->credential.picc_key_settings_2, DfcGenerationEv3) |
        DFC_AUTH_COMMAND_EV2_FIRST | DFC_AUTH_COMMAND_EV2_NON_FIRST | DFC_AUTH_COMMAND_ISO7816;
    munit_assert_true(dfc_credential_keys_resize(&link->credential, NULL, 1, sizeof(AES_KEY_0)));
    munit_assert_true(
        dfc_credential_set_key(&link->credential, NULL, 0, AES_KEY_0, sizeof(AES_KEY_0)));
    munit_assert_int(authenticate_ev2(link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    munit_assert_true(link->session.selected_application_is_picc);
}

static uint8_t send_configuration_option(
    Link* link,
    uint8_t option,
    const uint8_t* data,
    size_t data_len,
    uint8_t comm_mode) {
    DfcCommand command;
    DfcReaderExchange exchange;
    munit_assert_int(
        dfc_command_set_configuration(&command, option, data, data_len), ==, DfcCommandOk);
    DfcReaderStatus status = link_send(link, &command, comm_mode, &exchange);
    if(status == DfcReaderOk) return DFC_STATUS_OK;
    munit_assert_int(status, ==, DfcReaderCardError);
    return dfc_reader_result_status(&exchange);
}

static MunitResult
    test_secure_messaging_configuration_ev2(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    open_authenticated_picc_ev2(&link);
    dfc_credential_clear_dirty(&link.credential);

    static const uint8_t data[] = {0x00, 0x03}; // reserved 00, disable D40 + EV1
    munit_assert_uint8(
        send_configuration_option(&link, 0x04, data, sizeof(data), DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_OK);
    munit_assert_true(link.credential.picc_has_sm_disable);
    munit_assert_uint8(
        link.credential.picc_sm_disable, ==, DFC_SM_DISABLE_D40 | DFC_SM_DISABLE_EV1);
    munit_assert_true(link.credential.dirty);
    // The EV2 session must survive so the enrollment can continue.
    munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_secure_messaging_configuration_rejects_single_byte(
    const MunitParameter params[],
    void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    open_authenticated_picc_ev2(&link);
    dfc_credential_clear_dirty(&link.credential);

    DfcCredential before = link.credential;
    static const uint8_t data[] = {DFC_SM_DISABLE_EV2_CHAINED_WRITE};
    munit_assert_uint8(
        send_configuration_option(&link, 0x04, data, sizeof(data), DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_LENGTH_ERROR);
    expect_credential_unchanged(&before, &link.credential);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult
    test_secure_messaging_configuration_is_one_way(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    open_authenticated_picc_ev2(&link);

    static const uint8_t disable_ev1[] = {0x00, DFC_SM_DISABLE_EV1};
    static const uint8_t clear_mask[] = {0x00, 0x00};
    munit_assert_uint8(
        send_configuration_option(
            &link, 0x04, disable_ev1, sizeof(disable_ev1), DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_OK);
    munit_assert_uint8(
        send_configuration_option(&link, 0x04, clear_mask, sizeof(clear_mask), DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_OK);
    munit_assert_true(link.credential.picc_has_sm_disable);
    munit_assert_uint8(link.credential.picc_sm_disable, ==, DFC_SM_DISABLE_EV1);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_secure_messaging_configuration_application_scope(
    const MunitParameter params[],
    void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    open_authenticated_picc_ev2(&link);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    size_t app_index = link.picc->emulator->selected_app_index;

    static const uint8_t disable_ev1[] = {0x00, DFC_SM_DISABLE_EV1};
    static const uint8_t clear_mask[] = {0x00, 0x00};
    munit_assert_uint8(
        send_configuration_option(
            &link, 0x04, disable_ev1, sizeof(disable_ev1), DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_OK);
    munit_assert_uint8(
        send_configuration_option(&link, 0x04, clear_mask, sizeof(clear_mask), DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_OK);
    munit_assert_true(link.credential.apps[app_index].has_sm_disable);
    munit_assert_uint8(link.credential.apps[app_index].sm_disable, ==, DFC_SM_DISABLE_EV1);
    munit_assert_false(link.credential.picc_has_sm_disable);

    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderCardError);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_secure_messaging_configuration_rejects_invalid(
    const MunitParameter params[],
    void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    open_authenticated_picc_ev2(&link);
    DfcCredential before = link.credential;
    // A bit outside the valid D40/EV1/EV2-chained-write mask must be rejected.
    static const uint8_t bad[] = {0x00, 0x40};
    munit_assert_uint8(
        send_configuration_option(&link, 0x04, bad, sizeof(bad), DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_PARAMETER_ERROR);
    expect_credential_unchanged(&before, &link.credential);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_ev3_user_ats_validation(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    static const uint8_t valid[] = {0x05, 0x75, 0x81, 0x02, 0x80};
    static const uint8_t one_byte[] = {0x06};
    static const uint8_t tl_mismatch[] = {0x05, 0x75, 0x81, 0x02, 0x80, 0xFF};
    static const uint8_t unsupported_fsci[] = {0x02, 0x79};
    static const uint8_t too_long[DFC_PICC_ATS_MAX + 1] = {0x15, 0x75};
    static const struct {
        const uint8_t* data;
        size_t len;
        uint8_t status;
    } cases[] = {
        {one_byte, sizeof(one_byte), DFC_STATUS_PARAMETER_ERROR},
        {tl_mismatch, sizeof(tl_mismatch), DFC_STATUS_PARAMETER_ERROR},
        {unsupported_fsci, sizeof(unsupported_fsci), DFC_STATUS_PARAMETER_ERROR},
        {too_long, sizeof(too_long), DFC_STATUS_LENGTH_ERROR},
    };

    Link link;
    open_authenticated_picc_ev2(&link);
    munit_assert_uint8(
        send_configuration_option(&link, 0x02, valid, sizeof(valid), DFC_COMM_ENCIPHERED),
        ==,
        DFC_STATUS_OK);
    munit_assert_uint8(link.credential.picc_ats_len, ==, sizeof(valid));
    munit_assert_memory_equal(sizeof(valid), link.credential.picc_ats, valid);
    link_close(&link);

    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        open_authenticated_picc_ev2(&link);
        DfcCredential before = link.credential;
        munit_assert_uint8(
            send_configuration_option(
                &link, 0x02, cases[i].data, cases[i].len, DFC_COMM_ENCIPHERED),
            ==,
            cases[i].status);
        expect_credential_unchanged(&before, &link.credential);
        link_close(&link);
    }
    return MUNIT_OK;
}

// What a genuine EV1 takes, and what a new application gets from it.
static MunitResult test_ev1_options(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;
    Link link;
    open_authenticated_picc(&link, DfcGenerationEv1);
    munit_assert_uint8(
        send_configuration(&link, 0x04, DFC_COMM_ENCIPHERED), ==, DFC_STATUS_PARAMETER_ERROR);
    munit_assert_false(link.credential.picc_format_disabled);
    link_close(&link);

    open_authenticated_picc(&link, DfcGenerationEv1);
    uint8_t key[DFC_DEFAULT_KEY_LENGTH];
    for(size_t i = 0; i < sizeof(key); i++)
        key[i] = (uint8_t)(0x40 + i);
    DfcCommand command;
    DfcReaderExchange exchange;
    munit_assert_int(
        dfc_command_set_configuration(&command, DFC_CONFIGURATION_DEFAULT_KEY, key, sizeof(key)),
        ==,
        DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_ENCIPHERED, &exchange), ==, DfcReaderOk);
    munit_assert_memory_equal(sizeof(key), link.credential.picc_default_key, key);

    const uint8_t aid[] = {0x07, 0x00, 0x00};
    DfcApplication* app = dfc_credential_create_application_desfire_order(
        &link.credential, aid, 0x0F, DFC_KEY_TYPE_AES | 2);
    munit_assert_not_null(app);
    dfc_credential_apply_default_key(&link.credential, app);
    munit_assert_memory_equal(
        DFC_AES_KEY_LENGTH, dfc_credential_key_const(&link.credential, app, 1), key);
    munit_assert_uint8(app->key_versions[1], ==, key[DFC_MAX_KEY_LEN]);

    munit_assert_uint8(send_configuration(&link, 0x03, DFC_COMM_ENCIPHERED), ==, DFC_STATUS_OK);
    munit_assert_true(link.credential.picc_format_disabled);
    munit_assert_true(link.credential.picc_random_id);
    link_close(&link);
    return MUNIT_OK;
}

#if DFC_ENABLE_PROXIMITY_CHECK
static MunitResult test_default_proximity_preserves_configured_fields(
    const MunitParameter params[],
    void* user_data) {
    (void)params;
    (void)user_data;

    // NULL guard must be safe.
    dfc_credential_default_proximity(NULL);

    // Unset fields receive EV2/EV3 defaults (option 0x01, time 0x0320, bitrate 0x00).
    DfcCredential cred;
    dfc_credential_clear(&cred);
    dfc_credential_default_proximity(&cred);
    munit_assert_uint8(cred.picc_proximity_option, ==, 0x01);
    munit_assert_uint16(cred.picc_proximity_published_response_time, ==, 0x0320);
    munit_assert_true(cred.picc_has_proximity_bitrate);
    munit_assert_uint8(cred.picc_proximity_bitrate, ==, 0x00);

    // Preconfigured published time and non-zero bitrate (e.g. 0x0A) are preserved.
    dfc_credential_clear(&cred);
    cred.picc_proximity_option = 0x01;
    cred.picc_proximity_published_response_time = 0x0123;
    cred.picc_has_proximity_bitrate = true;
    cred.picc_proximity_bitrate = 0x0A;
    dfc_credential_default_proximity(&cred);
    munit_assert_uint8(cred.picc_proximity_option, ==, 0x01);
    munit_assert_uint16(cred.picc_proximity_published_response_time, ==, 0x0123);
    munit_assert_true(cred.picc_has_proximity_bitrate);
    munit_assert_uint8(cred.picc_proximity_bitrate, ==, 0x0A);

    // When published time is explicitly set with option bit 0 clear, no bitrate is forced.
    dfc_credential_clear(&cred);
    cred.picc_proximity_option = 0x00;
    cred.picc_proximity_published_response_time = 0x0320;
    cred.picc_has_proximity_bitrate = false;
    dfc_credential_default_proximity(&cred);
    munit_assert_uint8(cred.picc_proximity_option, ==, 0x00);
    munit_assert_uint16(cred.picc_proximity_published_response_time, ==, 0x0320);
    munit_assert_false(cred.picc_has_proximity_bitrate);
    return MUNIT_OK;
}

static MunitResult
    test_keyless_proximity_parameters_round_trip(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;

    static DfcCredential credential, decoded, reparsed;
    static uint8_t der[DFC_DER_MAX_SIZE];
    static uint8_t der_from_text[DFC_DER_MAX_SIZE];
    static char text[DFC_TEXT_MAX_SIZE];
    size_t der_len = 0, der_from_text_len = 0, text_len = 0;
    DfcTextError detail = {0};

    dfc_credential_clear(&credential);
    credential.uid_len = DFC_DESFIRE_UID_LEN;
    memcpy(credential.uid, "\x04\x3A\x1F\x32\xA0\x22\x90", credential.uid_len);
    credential.card.generation = DfcGenerationEv3;
    credential.card.storage = 8192;
    credential.picc_has_proximity_key = false;
    credential.picc_proximity_option = 0x01;
    credential.picc_proximity_published_response_time = 0x0320;
    credential.picc_has_proximity_bitrate = true;
    credential.picc_proximity_bitrate = 0x0A;

    // DER and text round-trip without a static proximity key.
    munit_assert_int(dfc_der_encode(&credential, der, sizeof(der), &der_len), ==, DfcDerOk);
    munit_assert_int(dfc_text_write(&credential, text, sizeof(text), &text_len), ==, DfcTextOk);
    munit_assert_null(strstr(text, "PICC Proximity Key:"));
    munit_assert_not_null(strstr(text, "PICC Proximity Option: 01\n"));
    munit_assert_not_null(strstr(text, "PICC Proximity Published Response Time: 800\n"));
    munit_assert_not_null(strstr(text, "PICC Proximity Bitrate: 0A\n"));

    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerOk);
    munit_assert_false(decoded.picc_has_proximity_key);
    munit_assert_uint8(decoded.picc_proximity_option, ==, 0x01);
    munit_assert_uint16(decoded.picc_proximity_published_response_time, ==, 0x0320);
    munit_assert_true(decoded.picc_has_proximity_bitrate);
    munit_assert_uint8(decoded.picc_proximity_bitrate, ==, 0x0A);

    munit_assert_int(dfc_text_parse(&reparsed, text, text_len, &detail), ==, DfcTextOk);
    munit_assert_false(reparsed.picc_has_proximity_key);
    munit_assert_uint8(reparsed.picc_proximity_option, ==, 0x01);
    munit_assert_uint16(reparsed.picc_proximity_published_response_time, ==, 0x0320);
    munit_assert_true(reparsed.picc_has_proximity_bitrate);
    munit_assert_uint8(reparsed.picc_proximity_bitrate, ==, 0x0A);
    munit_assert_int(
        dfc_der_encode(&reparsed, der_from_text, sizeof(der_from_text), &der_from_text_len),
        ==,
        DfcDerOk);
    munit_assert_size(der_from_text_len, ==, der_len);
    munit_assert_memory_equal(der_len, der, der_from_text);

    // Version 7 rejects keyless proximity parameters in both DER and text.
    static const uint8_t version[] = {0x80, 0x01, DFC_FORMAT_VERSION};
    const size_t version_at = find_bytes(der, der_len, version, sizeof(version));
    munit_assert_size(version_at, <, der_len);
    der[version_at + 2] = 7;
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerMalformed);
    der[version_at + 2] = DFC_FORMAT_VERSION;

    char* ver_line = strstr(text, "Version: 8\n");
    munit_assert_not_null(ver_line);
    ver_line[9] = '7';
    munit_assert_int(dfc_text_parse(&reparsed, text, text_len, &detail), ==, DfcTextMalformed);
    ver_line[9] = '8';

    // All-zero keyless proximity container without bitrate is rejected in both DER and text.
    credential.picc_proximity_option = 0x01;
    credential.picc_proximity_published_response_time = 0x0000;
    credential.picc_has_proximity_bitrate = false;
    munit_assert_int(dfc_der_encode(&credential, der, sizeof(der), &der_len), ==, DfcDerOk);
    static const uint8_t opt_one[] = {0x81, 0x01, 0x01, 0x82, 0x01, 0x00};
    const size_t opt_at = find_bytes(der, der_len, opt_one, sizeof(opt_one));
    munit_assert_size(opt_at, <, der_len);
    der[opt_at + 2] = 0x00;
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerMalformed);

    munit_assert_int(dfc_text_write(&credential, text, sizeof(text), &text_len), ==, DfcTextOk);
    char* opt_line = strstr(text, "PICC Proximity Option: 01\n");
    munit_assert_not_null(opt_line);
    opt_line[24] = '0';
    munit_assert_int(dfc_text_parse(&reparsed, text, text_len, &detail), ==, DfcTextMalformed);

    // Keyed container with zero option/time and no bitrate remains valid.
    credential.picc_has_proximity_key = true;
    credential.picc_proximity_option = 0x00;
    credential.picc_proximity_published_response_time = 0x0000;
    credential.picc_has_proximity_bitrate = false;
    munit_assert_int(dfc_der_encode(&credential, der, sizeof(der), &der_len), ==, DfcDerOk);
    munit_assert_int(dfc_der_decode(&decoded, der, der_len), ==, DfcDerOk);
    munit_assert_true(decoded.picc_has_proximity_key);

    // EV1 rejects keyless proximity parameters while EV2 accepts them.
    credential.picc_has_proximity_key = false;
    credential.picc_proximity_option = 0x01;
    credential.card.generation = DfcGenerationEv2;
    munit_assert_int(dfc_credential_validate_model(&credential), ==, DfcModelOk);
    credential.card.generation = DfcGenerationEv1;
    munit_assert_int(dfc_credential_validate_model(&credential), ==, DfcModelMalformed);
    return MUNIT_OK;
}
#endif

static MunitTest tests[] = {
    {"/disabled-round-trips", test_disabled_round_trips, NULL, NULL, 0, NULL},
    {"/authenticated-disable", test_authenticated_disable, NULL, NULL, 0, NULL},
    {"/secure-messaging-configuration-ev2",
     test_secure_messaging_configuration_ev2,
     NULL,
     NULL,
     0,
     NULL},
    {"/secure-messaging-configuration-rejects-single-byte",
     test_secure_messaging_configuration_rejects_single_byte,
     NULL,
     NULL,
     0,
     NULL},
    {"/secure-messaging-configuration-is-one-way",
     test_secure_messaging_configuration_is_one_way,
     NULL,
     NULL,
     0,
     NULL},
    {"/secure-messaging-configuration-application-scope",
     test_secure_messaging_configuration_application_scope,
     NULL,
     NULL,
     0,
     NULL},
    {"/secure-messaging-configuration-rejects-invalid",
     test_secure_messaging_configuration_rejects_invalid,
     NULL,
     NULL,
     0,
     NULL},
    {"/ev3-user-ats-validation", test_ev3_user_ats_validation, NULL, NULL, 0, NULL},
    {"/supported-authentication-families",
     test_supported_authentication_families,
     NULL,
     NULL,
     0,
     NULL},
    {"/picc-supported-authentication-families",
     test_picc_supported_authentication_families,
     NULL,
     NULL,
     0,
     NULL},
    {"/picc-requires-master-atomically", test_picc_requires_master_atomically, NULL, NULL, 0, NULL},
    {"/picc-configuration-bits-compose", test_picc_configuration_bits_compose, NULL, NULL, 0, NULL},
    {"/picc-configuration-validation-is-atomic",
     test_picc_configuration_validation_is_atomic,
     NULL,
     NULL,
     0,
     NULL},
    {"/picc-configuration-requires-virtual-card",
     test_picc_configuration_requires_virtual_card,
     NULL,
     NULL,
     0,
     NULL},
    {"/legacy-generation-configuration", test_legacy_generation_configuration, NULL, NULL, 0, NULL},
    {"/invalid-application-selection-cannot-configure-picc",
     test_invalid_application_selection_cannot_configure_picc,
     NULL,
     NULL,
     0,
     NULL},
    {"/successful-format-preserves-session",
     test_successful_format_preserves_session,
     NULL,
     NULL,
     0,
     NULL},
    {"/default-key-round-trips", test_default_key_round_trips, NULL, NULL, 0, NULL},
    {"/card-keys-round-trip", test_card_keys_round_trip, NULL, NULL, 0, NULL},
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    {"/delegated-slots-round-trip", test_delegated_slots_round_trip, NULL, NULL, 0, NULL},
#endif
#if DFC_ENABLE_VIRTUAL_CARD
    {"/proximity-mandatory-round-trip", test_proximity_mandatory_round_trip, NULL, NULL, 0, NULL},
#endif
    {"/ev1-options", test_ev1_options, NULL, NULL, 0, NULL},
#if DFC_ENABLE_PROXIMITY_CHECK
    {"/default-proximity-preserves-configured-fields",
     test_default_proximity_preserves_configured_fields,
     NULL,
     NULL,
     0,
     NULL},
    {"/keyless-proximity-parameters-round-trip",
     test_keyless_proximity_parameters_round_trip,
     NULL,
     NULL,
     0,
     NULL},
#endif
    {"/corrupt-full-command-is-atomic", test_corrupt_full_command_is_atomic, NULL, NULL, 0, NULL},
    {NULL, NULL, NULL, NULL, 0, NULL},
};

static const MunitSuite suite = {"/dfc_format_configuration", tests, NULL, 1, 0};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
