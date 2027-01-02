// The reader against the emulator, in process: every exchange the reader
// builds is answered by the virtual card, so the two halves of the library are
// held to one wire.

#include "munit/munit.h"

#include "dfc_credential.h"
#include "dfc_der.h"
#include "dfc_emulator_i.h"
#include "dfc_ev2_crypto.h"
#include "dfc_port_host.h"
#include "dfc_reader.h"
#include "dfc_text.h"
#include "dfc_virtual_picc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dfc_reader_test_link.h"

static size_t decode_hex(const char* text, uint8_t* out, size_t capacity) {
    size_t length = strlen(text);
    if((length & 1u) != 0 || length / 2 > capacity) return SIZE_MAX;
    for(size_t i = 0; i < length / 2; i++) {
        unsigned value = 0;
        if(sscanf(text + i * 2, "%2x", &value) != 1) return SIZE_MAX;
        out[i] = (uint8_t)value;
    }
    return length / 2;
}

static bool split_iso_helper_vector(char* line, char* fields[4]) {
    fields[0] = line;
    for(size_t i = 1; i < 4; i++) {
        char* separator = strchr(fields[i - 1], '|');
        if(!separator) return false;
        *separator = '\0';
        fields[i] = separator + 1;
    }
    fields[3][strcspn(fields[3], "\r\n")] = '\0';
    return strchr(fields[3], '|') == NULL;
}

static FILE* open_iso_helper_vectors(void) {
    FILE* vectors = fopen("iso7816-helper-vectors.txt", "r");
    return vectors ? vectors : fopen("tests/iso7816-helper-vectors.txt", "r");
}

static void assert_iso_helper_vectors(void) {
    FILE* vectors = open_iso_helper_vectors();
    munit_assert_not_null(vectors);
    char line[1600];
    while(fgets(line, sizeof(line), vectors)) {
        if(line[0] == '#' || line[0] == '\n') continue;
        char* fields[4];
        munit_assert_true(split_iso_helper_vector(line, fields));
        uint8_t input[700], expected_data[700], output[700];
        size_t input_len = decode_hex(fields[1], input, sizeof(input));
        munit_assert_size(input_len, !=, SIZE_MAX);
        if(strcmp(fields[0], "append-record") == 0) {
            size_t expected_len = decode_hex(fields[3], expected_data, sizeof(expected_data));
            munit_assert_size(expected_len, !=, SIZE_MAX);
            size_t output_len = 0;
            munit_assert_int(
                dfc_reader_iso_append_record_apdu(
                    (uint8_t)strtoul(fields[2], NULL, 10),
                    input,
                    input_len,
                    output,
                    sizeof(output),
                    &output_len),
                ==,
                DfcReaderOk);
            munit_assert_size(output_len, ==, expected_len);
            munit_assert_memory_equal(expected_len, output, expected_data);
        } else {
            munit_assert_string_equal(fields[0], "parse-response");
            size_t expected_len = decode_hex(fields[2], expected_data, sizeof(expected_data));
            munit_assert_size(expected_len, !=, SIZE_MAX);
            const uint8_t* parsed_data = NULL;
            size_t parsed_len = 0;
            uint16_t status_word = 0;
            munit_assert_int(
                dfc_reader_iso7816_parse_response(
                    input, input_len, &parsed_data, &parsed_len, &status_word),
                ==,
                DfcReaderOk);
            munit_assert_size(parsed_len, ==, expected_len);
            munit_assert_memory_equal(expected_len, parsed_data, expected_data);
            munit_assert_uint(status_word, ==, strtoul(fields[3], NULL, 16));
        }
    }
    fclose(vectors);
}

static MunitResult test_iso_append_record_helpers(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    const uint8_t record[] = {0xA5, 0x5A};
    assert_iso_helper_vectors();
    uint8_t apdu[300];
    size_t apdu_len = 0;
    munit_assert_int(
        dfc_reader_iso_append_record_apdu(3, record, sizeof(record), apdu, sizeof(apdu), &apdu_len),
        ==,
        DfcReaderOk);
    const uint8_t expected[] = {0x00, 0xE2, 0x00, 0x18, 0x02, 0xA5, 0x5A};
    munit_assert_size(apdu_len, ==, sizeof(expected));
    munit_assert_memory_equal(sizeof(expected), apdu, expected);

    uint8_t long_record[256] = {0};
    munit_assert_int(
        dfc_reader_iso_append_record_apdu(
            0, long_record, sizeof(long_record), apdu, sizeof(apdu), &apdu_len),
        ==,
        DfcReaderOk);
    const uint8_t extended_header[] = {0x00, 0xE2, 0x00, 0x00, 0x00, 0x01, 0x00};
    munit_assert_memory_equal(sizeof(extended_header), apdu, extended_header);
    munit_assert_size(apdu_len, ==, sizeof(long_record) + sizeof(extended_header));

    const uint8_t response[] = {0x11, 0x22, 0x6A, 0x82};
    const uint8_t* response_data = NULL;
    size_t response_data_len = 0;
    uint16_t status_word = 0;
    munit_assert_int(
        dfc_reader_iso7816_parse_response(
            response, sizeof(response), &response_data, &response_data_len, &status_word),
        ==,
        DfcReaderOk);
    munit_assert_ptr_equal(response_data, response);
    munit_assert_size(response_data_len, ==, 2);
    munit_assert_uint(status_word, ==, 0x6A82);

    munit_assert_int(
        dfc_reader_iso_append_record_apdu(
            31, record, sizeof(record), apdu, sizeof(apdu), &apdu_len),
        ==,
        DfcReaderInvalid);
    munit_assert_int(
        dfc_reader_iso7816_parse_response(
            response, 1, &response_data, &response_data_len, &status_word),
        ==,
        DfcReaderInvalid);
    return MUNIT_OK;
}

static void assert_emulator_unchanged(const DfcEmulator* before, const Link* link) {
    munit_assert_memory_equal(sizeof(*before), before, link->picc->emulator);
}

static void assert_native_authentication_pending_cleared(const DfcEmulator* emulator) {
    const uint8_t zero[DFC_EV2_RANDOM_LENGTH] = {0};
    munit_assert_false(emulator->awaiting_step2);
    munit_assert_uint8(emulator->pending_auth_cipher, ==, 0);
    munit_assert_uint8(emulator->pending_auth_key_no, ==, 0);
    munit_assert_memory_equal(
        sizeof(emulator->pending_authentication.native.random_b),
        emulator->pending_authentication.native.random_b,
        zero);
    munit_assert_memory_equal(
        sizeof(emulator->pending_authentication.native.encrypted_random_b),
        emulator->pending_authentication.native.encrypted_random_b,
        zero);
}

#if DFC_ENABLE_EV2_SECURE_MESSAGING
static void assert_ev2_authentication_cleared(const DfcEmulator* emulator) {
    const uint8_t zero[DFC_AES_KEY_LENGTH] = {0};
    munit_assert_false(emulator->ev2_authentication_pending);
    munit_assert_false(emulator->ev2_authentication_non_first);
    munit_assert_false(emulator->ev2_session_active);
    munit_assert_uint8(emulator->ev2_authenticated_key_no, ==, 0);
    munit_assert_uint8(emulator->ev2_pending_authenticated_key_no, ==, 0);
    munit_assert_uint16(emulator->ev2_command_counter, ==, 0);
    munit_assert_memory_equal(
        sizeof(emulator->ev2_session_encryption_key), emulator->ev2_session_encryption_key, zero);
    munit_assert_memory_equal(
        sizeof(emulator->ev2_session_mac_key), emulator->ev2_session_mac_key, zero);
    munit_assert_memory_equal(
        sizeof(emulator->pending_authentication.ev2.static_key),
        emulator->pending_authentication.ev2.static_key,
        zero);
    munit_assert_memory_equal(
        sizeof(emulator->pending_authentication.ev2.random_b),
        emulator->pending_authentication.ev2.random_b,
        zero);
    munit_assert_memory_equal(
        sizeof(emulator->ev2_transaction_identifier), emulator->ev2_transaction_identifier, zero);
    munit_assert_memory_equal(
        sizeof(emulator->pending_authentication.ev2.transaction_identifier),
        emulator->pending_authentication.ev2.transaction_identifier,
        zero);
    munit_assert_memory_equal(
        sizeof(emulator->ev2_card_capabilities), emulator->ev2_card_capabilities, zero);
    munit_assert_memory_equal(
        sizeof(emulator->ev2_reader_capabilities), emulator->ev2_reader_capabilities, zero);
    munit_assert_memory_equal(
        sizeof(emulator->pending_authentication.ev2.card_capabilities),
        emulator->pending_authentication.ev2.card_capabilities,
        zero);
    munit_assert_memory_equal(
        sizeof(emulator->pending_authentication.ev2.reader_capabilities),
        emulator->pending_authentication.ev2.reader_capabilities,
        zero);
}
#endif

static MunitResult test_aborted_native_reauthentication_clears_authorization(
    const MunitParameter params[],
    void* data) {
    (void)params;
    (void)data;
    enum {
        AbortWithOtherCommand,
        AbortWithShortContinuation,
        AbortWithLongContinuation,
    };
    static Link link;

    for(size_t abort_kind = AbortWithOtherCommand; abort_kind <= AbortWithLongContinuation;
        abort_kind++) {
        link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
        select_app(&link, AID_AES);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 1, AES_KEY_1, sizeof(AES_KEY_1)),
            ==,
            DfcReaderOk);

        DfcEmulator* emulator = link.picc->emulator;
        munit_assert_not_null(emulator->secure_messaging);
        munit_assert_uint8(emulator->auth_key_no, ==, 1);

        uint8_t response[64];
        size_t response_len = 0;
        const uint8_t begin_high_privilege[] = {0x90, DFC_CMD_AUTHENTICATE_AES, 0, 0, 1, 0, 0};
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                begin_high_privilege,
                sizeof(begin_high_privilege),
                response,
                sizeof(response),
                &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        munit_assert_uint8(response[response_len - 1], ==, DFC_CMD_ADDITIONAL_FRAME);
        munit_assert_true(emulator->awaiting_step2);
        munit_assert_uint8(emulator->pending_auth_cipher, ==, DFC_CMD_AUTHENTICATE_AES);
        munit_assert_uint8(emulator->pending_auth_key_no, ==, 0);
        munit_assert_uint8(emulator->auth_key_no, ==, 0);

        uint8_t abort_apdu[5 + DFC_EV2_AUTHENTICATION_RESPONSE_LENGTH + 2] = {0};
        size_t abort_len;
        if(abort_kind == AbortWithOtherCommand) {
            const uint8_t other[] = {0x90, DFC_CMD_GET_KEY_SETTINGS, 0, 0, 0};
            memcpy(abort_apdu, other, sizeof(other));
            abort_len = sizeof(other);
        } else {
            abort_apdu[0] = 0x90;
            abort_apdu[1] = DFC_CMD_ADDITIONAL_FRAME;
            size_t payload_len = abort_kind == AbortWithShortContinuation ?
                                     DFC_EV2_AUTHENTICATION_RESPONSE_LENGTH - 1 :
                                     DFC_EV2_AUTHENTICATION_RESPONSE_LENGTH + 1;
            abort_apdu[4] = (uint8_t)payload_len;
            abort_len = 5 + payload_len + 1;
        }
        response_len = 0;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc, abort_apdu, abort_len, response, sizeof(response), &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        munit_assert_uint8(
            response[response_len - 1],
            ==,
            abort_kind == AbortWithOtherCommand ? DFC_STATUS_COMMAND_ABORTED :
                                                  DFC_STATUS_LENGTH_ERROR);

        assert_native_authentication_pending_cleared(emulator);
        munit_assert_not_null(emulator->secure_messaging);
        munit_assert_false(dfc_emulator_native_authentication_active(emulator));
        munit_assert_memory_equal(
            sizeof(*emulator->secure_messaging),
            emulator->secure_messaging,
            ((uint8_t[sizeof(*emulator->secure_messaging)]){0}));
        munit_assert_uint8(emulator->auth_cipher, ==, 0);
        munit_assert_uint8(emulator->auth_key_no, ==, 0);

        DfcCommand privileged;
        DfcReaderExchange exchange;
        munit_assert_int(dfc_command_read_data(&privileged, FilePlain, 0, 1), ==, DfcCommandOk);
        munit_assert_int(
            link_send(&link, &privileged, DFC_COMM_PLAIN, &exchange), ==, DfcReaderCardError);
        munit_assert_uint8(dfc_reader_result_status(&exchange), ==, DFC_STATUS_AUTHENTICATION_ERR);
        link_close(&link);
    }
    return MUNIT_OK;
}

static MunitResult test_rejected_authentication_start_clears_authorization(
    const MunitParameter params[],
    void* data) {
    (void)params;
    (void)data;
    static Link link;
    const struct {
        const uint8_t* command;
        size_t command_len;
        uint8_t expected_status;
    } native_cases[] = {
        {(const uint8_t[]){0x90, DFC_CMD_AUTHENTICATE_AES, 0, 0, 1, 9, 0},
         7,
         DFC_STATUS_NO_SUCH_KEY},
        {(const uint8_t[]){0x90, DFC_CMD_AUTHENTICATE_ISO, 0, 0, 1, 0, 0},
         7,
         DFC_STATUS_AUTHENTICATION_ERR},
    };

    for(size_t i = 0; i < sizeof(native_cases) / sizeof(native_cases[0]); i++) {
        link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
        select_app(&link, AID_AES);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
            ==,
            DfcReaderOk);

        uint8_t response[64];
        size_t response_len = 0;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                native_cases[i].command,
                native_cases[i].command_len,
                response,
                sizeof(response),
                &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        munit_assert_uint8(response[response_len - 1], ==, native_cases[i].expected_status);
        assert_native_authentication_pending_cleared(link.picc->emulator);
        munit_assert_false(dfc_emulator_native_authentication_active(link.picc->emulator));
        munit_assert_uint8(link.picc->emulator->auth_cipher, ==, 0);
        munit_assert_uint8(link.picc->emulator->auth_key_no, ==, 0);
        munit_assert_memory_equal(
            sizeof(*link.picc->emulator->secure_messaging),
            link.picc->emulator->secure_messaging,
            ((uint8_t[sizeof(*link.picc->emulator->secure_messaging)]){0}));
        link_close(&link);
    }

#if DFC_ENABLE_EV2_SECURE_MESSAGING
    const struct {
        const uint8_t* command;
        size_t command_len;
        uint8_t expected_status;
    } ev2_cases[] = {
        {(const uint8_t[]){0x90, DFC_CMD_AUTHENTICATE_EV2_FIRST, 0, 0, 2, 9, 0, 0},
         8,
         DFC_STATUS_NO_SUCH_KEY},
        {(const uint8_t[]){0x90, DFC_CMD_AUTHENTICATE_EV2_FIRST, 0, 0, 1, 0, 0},
         7,
         DFC_STATUS_LENGTH_ERROR},
    };

    for(size_t i = 0; i < sizeof(ev2_cases) / sizeof(ev2_cases[0]); i++) {
        link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
        select_app(&link, AID_AES);
        munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

        uint8_t response[64];
        size_t response_len = 0;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                ev2_cases[i].command,
                ev2_cases[i].command_len,
                response,
                sizeof(response),
                &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        munit_assert_uint8(response[response_len - 1], ==, ev2_cases[i].expected_status);
        assert_ev2_authentication_cleared(link.picc->emulator);
        link_close(&link);
    }
#endif

    return MUNIT_OK;
}

static void mark_host_random_failure_retryable(void) {
    const uint8_t one_byte = 0;
    uint8_t two_bytes[2];
    dfc_host_clear_random_buffer();
    dfc_host_set_random_buffer(&one_byte, sizeof(one_byte));
    munit_assert_false(dfc_random_fill(two_bytes, sizeof(two_bytes)));
    munit_assert_true(dfc_random_failure_is_retryable());
}

static MunitResult test_random_failures_are_atomic(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    const struct {
        const uint8_t* aid;
        uint8_t command;
        size_t short_random_len;
    } authentication_cases[] = {
        {AID_D40, DFC_CMD_AUTHENTICATE_LEGACY, 7},
        {AID_ISO, DFC_CMD_AUTHENTICATE_ISO, 7},
        {AID_AES, DFC_CMD_AUTHENTICATE_AES, 15},
    };
    uint8_t short_random[16] = {0};

    // Only an exhausted caller script is retryable, and replenishing or
    // successfully consuming it clears the failure cause.
    uint8_t random_probe[2];
    dfc_host_set_random_buffer(short_random, 1);
    munit_assert_false(dfc_random_fill(random_probe, sizeof(random_probe)));
    munit_assert_true(dfc_random_failure_is_retryable());
    dfc_host_set_random_buffer(short_random + 1, 1);
    munit_assert_false(dfc_random_failure_is_retryable());
    munit_assert_true(dfc_random_fill(random_probe, sizeof(random_probe)));
    munit_assert_false(dfc_random_failure_is_retryable());
    dfc_host_clear_random_buffer();

    // Every public PICC operation starts a new failure-classification scope,
    // including operations that do not draw randomness themselves.
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    DfcVirtualPiccActivation activation;
    mark_host_random_failure_retryable();
    munit_assert_true(dfc_virtual_picc_anticollision(&link.credential, &activation));
    munit_assert_false(dfc_random_failure_is_retryable());
    mark_host_random_failure_retryable();
    munit_assert_int(dfc_virtual_picc_reset_protocol(link.picc), ==, DfcVirtualPiccStatusOk);
    munit_assert_false(dfc_random_failure_is_retryable());
    mark_host_random_failure_retryable();
    munit_assert_int(dfc_virtual_picc_advance_time(link.picc, 0), ==, DfcVirtualPiccStatusOk);
    munit_assert_false(dfc_random_failure_is_retryable());
    mark_host_random_failure_retryable();
    munit_assert_int(dfc_virtual_picc_field_off(link.picc), ==, DfcVirtualPiccStatusOk);
    munit_assert_false(dfc_random_failure_is_retryable());
    dfc_host_clear_random_buffer();
    link_close(&link);

    for(size_t i = 0; i < sizeof(authentication_cases) / sizeof(authentication_cases[0]); i++) {
        link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
        select_app(&link, authentication_cases[i].aid);
        DfcEmulator before = *link.picc->emulator;
        dfc_host_set_random_buffer(short_random, authentication_cases[i].short_random_len);
        munit_assert_false(dfc_random_failure_is_retryable());
        uint8_t apdu[] = {0x90, authentication_cases[i].command, 0, 0, 1, 0, 0};
        uint8_t response[32];
        size_t response_len = 0;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc, apdu, sizeof(apdu), response, sizeof(response), &response_len),
            ==,
            DfcVirtualPiccStatusProtocolError);
        munit_assert_size(response_len, ==, 0);
        munit_assert_true(dfc_random_failure_is_retryable());
        assert_emulator_unchanged(&before, &link);
        dfc_host_clear_random_buffer();
        munit_assert_false(dfc_random_failure_is_retryable());
        link_close(&link);
    }

#if DFC_ENABLE_VIRTUAL_CARD
    // An EV2 makes up a virtual card for a name it does not have, or changes nothing.
    {
        static const uint8_t unknown_name[] = {
            0x00, 0xA4, 0x04, 0x00, 0x03, 0xB1, 0xB2, 0xB3, 0x00};
        static const uint8_t get_key_settings[] = {0x90, 0x45, 0x00, 0x00, 0x00};
        const uint8_t made_up_card[32] = {0x51, 0x52, 0x53};
        uint8_t response[64];
        size_t response_len = 0;
        link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
        select_app(&link, AID_AES);
        DfcEmulator before = *link.picc->emulator;
        dfc_host_set_random_buffer(made_up_card, sizeof(made_up_card) - 1);
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                unknown_name,
                sizeof(unknown_name),
                response,
                sizeof(response),
                &response_len),
            ==,
            DfcVirtualPiccStatusProtocolError);
        assert_emulator_unchanged(&before, &link);
        dfc_host_clear_random_buffer();
        dfc_host_set_random_buffer(made_up_card, sizeof(made_up_card));
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                unknown_name,
                sizeof(unknown_name),
                response,
                sizeof(response),
                &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        munit_assert_size(response_len, ==, 38);
        munit_assert_memory_equal(4, response, "\x6F\x22\x85\x20");
        munit_assert_memory_equal(sizeof(made_up_card), response + 4, made_up_card);
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                get_key_settings,
                sizeof(get_key_settings),
                response,
                sizeof(response),
                &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        munit_assert_size(response_len, ==, 2);
        munit_assert_memory_equal(2, response, "\x91\x0B");
        dfc_host_clear_random_buffer();
        link_close(&link);
    }
#endif

#if DFC_ENABLE_ISO7816_AUTH
    const uint8_t reader_random_first[DFC_ISO7816_AUTH_CHALLENGE_LONG] = {0xA1};
    const uint8_t reader_random_second[DFC_ISO7816_AUTH_CHALLENGE_LONG] = {0xB2};
    uint8_t tx[DFC_COMMAND_MAX_APDU];
    uint8_t rx[64];
    size_t tx_len = 0;
    size_t rx_len = 0;
    DfcReaderExchange iso_exchange;

    // The GET CHALLENGE draw fails before the ISO authentication state advances.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(
        dfc_reader_authenticate_iso7816_begin(
            &iso_exchange,
            &link.session,
            DFC_ISO7816_AUTH_APP_REFERENCE,
            AES_KEY_0,
            sizeof(AES_KEY_0),
            DFC_ISO7816_AUTH_ALGORITHM_AES,
            reader_random_first,
            reader_random_second,
            sizeof(reader_random_first)),
        ==,
        DfcReaderOk);
    munit_assert_int(
        dfc_reader_step(&iso_exchange, NULL, 0, tx, sizeof(tx), &tx_len), ==, DfcReaderPending);
    DfcEmulator before_iso_first = *link.picc->emulator;
    dfc_host_set_random_buffer(short_random, sizeof(reader_random_first) - 1);
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(link.picc, tx, tx_len, rx, sizeof(rx), &rx_len),
        ==,
        DfcVirtualPiccStatusProtocolError);
    munit_assert_size(rx_len, ==, 0);
    assert_emulator_unchanged(&before_iso_first, &link);
    dfc_host_clear_random_buffer();
    link_close(&link);

    // Advance through GET CHALLENGE and EXTERNAL AUTHENTICATE, then fail the
    // independent INTERNAL AUTHENTICATE draw without committing phase state.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(
        dfc_reader_authenticate_iso7816_begin(
            &iso_exchange,
            &link.session,
            DFC_ISO7816_AUTH_APP_REFERENCE,
            AES_KEY_0,
            sizeof(AES_KEY_0),
            DFC_ISO7816_AUTH_ALGORITHM_AES,
            reader_random_first,
            reader_random_second,
            sizeof(reader_random_first)),
        ==,
        DfcReaderOk);
    munit_assert_int(
        dfc_reader_step(&iso_exchange, NULL, 0, tx, sizeof(tx), &tx_len), ==, DfcReaderPending);
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(link.picc, tx, tx_len, rx, sizeof(rx), &rx_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_int(
        dfc_reader_step(&iso_exchange, rx, rx_len, tx, sizeof(tx), &tx_len), ==, DfcReaderPending);
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(link.picc, tx, tx_len, rx, sizeof(rx), &rx_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_int(
        dfc_reader_step(&iso_exchange, rx, rx_len, tx, sizeof(tx), &tx_len), ==, DfcReaderPending);
    DfcEmulator before_iso_second = *link.picc->emulator;
    dfc_host_set_random_buffer(short_random, sizeof(reader_random_first) - 1);
    rx_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(link.picc, tx, tx_len, rx, sizeof(rx), &rx_len),
        ==,
        DfcVirtualPiccStatusProtocolError);
    munit_assert_size(rx_len, ==, 0);
    assert_emulator_unchanged(&before_iso_second, &link);
    dfc_host_clear_random_buffer();
    link_close(&link);

#if DFC_ENABLE_EV2_SECURE_MESSAGING
    // An EV2 First attempt made from an EV1 session must not consume the
    // session CMAC state when either part of its random input is unavailable.
    const size_t ev2_first_short_lengths[] = {15, DFC_EV2_RANDOM_LENGTH};
    uint8_t ev2_from_ev1_response[64];
    size_t ev2_from_ev1_response_len = 0;
    for(size_t i = 0; i < sizeof(ev2_first_short_lengths) / sizeof(ev2_first_short_lengths[0]);
        i++) {
        link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
        select_app(&link, AID_AES);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
            ==,
            DfcReaderOk);
        munit_assert_not_null(link.picc->emulator->secure_messaging);
        DfcSecureMessaging before_secure_messaging = *link.picc->emulator->secure_messaging;
        DfcEmulator before_ev2_from_ev1 = *link.picc->emulator;
        dfc_host_set_random_buffer(short_random, ev2_first_short_lengths[i]);
        const uint8_t ev2_from_ev1[] = {0x90, DFC_CMD_AUTHENTICATE_EV2_FIRST, 0, 0, 2, 0, 0, 0};
        ev2_from_ev1_response_len = 0;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                ev2_from_ev1,
                sizeof(ev2_from_ev1),
                ev2_from_ev1_response,
                sizeof(ev2_from_ev1_response),
                &ev2_from_ev1_response_len),
            ==,
            DfcVirtualPiccStatusProtocolError);
        munit_assert_size(ev2_from_ev1_response_len, ==, 0);
        assert_emulator_unchanged(&before_ev2_from_ev1, &link);
        munit_assert_memory_equal(
            sizeof(before_secure_messaging),
            &before_secure_messaging,
            link.picc->emulator->secure_messaging);
        dfc_host_clear_random_buffer();

        DfcCommand command;
        DfcReaderExchange exchange;
        munit_assert_int(dfc_command_read_data(&command, FileMac, 0, 8), ==, DfcCommandOk);
        munit_assert_int(link_send(&link, &command, DFC_COMM_MAC, &exchange), ==, DfcReaderOk);
        link_close(&link);
    }
#endif
#endif

#if DFC_ENABLE_EV2_SECURE_MESSAGING
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    DfcEmulator before_first = *link.picc->emulator;
    dfc_host_set_random_buffer(short_random, 16);
    const uint8_t ev2_first[] = {0x90, DFC_CMD_AUTHENTICATE_EV2_FIRST, 0, 0, 2, 0, 0, 0};
    uint8_t ev2_response[64];
    size_t ev2_response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            ev2_first,
            sizeof(ev2_first),
            ev2_response,
            sizeof(ev2_response),
            &ev2_response_len),
        ==,
        DfcVirtualPiccStatusProtocolError);
    munit_assert_size(ev2_response_len, ==, 0);
    assert_emulator_unchanged(&before_first, &link);
    dfc_host_clear_random_buffer();
    link_close(&link);

    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    DfcEmulator before_non_first = *link.picc->emulator;
    dfc_host_set_random_buffer(short_random, 15);
    const uint8_t ev2_non_first[] = {0x90, DFC_CMD_AUTHENTICATE_EV2_NON_FIRST, 0, 0, 1, 1, 0};
    ev2_response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            ev2_non_first,
            sizeof(ev2_non_first),
            ev2_response,
            sizeof(ev2_response),
            &ev2_response_len),
        ==,
        DfcVirtualPiccStatusProtocolError);
    munit_assert_size(ev2_response_len, ==, 0);
    assert_emulator_unchanged(&before_non_first, &link);
    dfc_host_clear_random_buffer();
    link_close(&link);
#endif

#if DFC_ENABLE_PROXIMITY_CHECK
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    link.credential.picc_has_proximity_key = true;
    DfcEmulator before_proximity = *link.picc->emulator;
    dfc_host_set_random_buffer(short_random, DFC_PROXIMITY_RANDOM_LENGTH - 1);
    const uint8_t proximity[] = {0x90, DFC_CMD_PREPARE_PROXIMITY_CHECK, 0, 0, 0};
    uint8_t proximity_response[32];
    size_t proximity_response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            proximity,
            sizeof(proximity),
            proximity_response,
            sizeof(proximity_response),
            &proximity_response_len),
        ==,
        DfcVirtualPiccStatusProtocolError);
    munit_assert_size(proximity_response_len, ==, 0);
    assert_emulator_unchanged(&before_proximity, &link);
    dfc_host_clear_random_buffer();

    // A failed draw for the opaque bad-verification response must not consume
    // the prepared transcript or expose a partial response.
    uint8_t proximity_random[DFC_PROXIMITY_RANDOM_LENGTH] = {0};
    dfc_host_set_random_buffer(proximity_random, sizeof(proximity_random));
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            proximity,
            sizeof(proximity),
            proximity_response,
            sizeof(proximity_response),
            &proximity_response_len),
        ==,
        DfcVirtualPiccStatusOk);
    const uint8_t proximity_round[] = {
        0x90, DFC_CMD_PROXIMITY_CHECK, 0, 0, 9, 8, 0, 1, 2, 3, 4, 5, 6, 7, 0};
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            proximity_round,
            sizeof(proximity_round),
            proximity_response,
            sizeof(proximity_response),
            &proximity_response_len),
        ==,
        DfcVirtualPiccStatusOk);
    DfcEmulator before_bad_verify = *link.picc->emulator;
    dfc_host_set_random_buffer(short_random, DFC_WIRE_MAC_LENGTH - 1);
    const uint8_t bad_verify[] = {
        0x90, DFC_CMD_VERIFY_PROXIMITY_CHECK, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    proximity_response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            bad_verify,
            sizeof(bad_verify),
            proximity_response,
            sizeof(proximity_response),
            &proximity_response_len),
        ==,
        DfcVirtualPiccStatusProtocolError);
    munit_assert_size(proximity_response_len, ==, 0);
    munit_assert_true(dfc_random_failure_is_retryable());
    assert_emulator_unchanged(&before_bad_verify, &link);
    dfc_host_clear_random_buffer();
    link_close(&link);

    // Exercise the same failure through ISO-DEP while EV1 secure messaging is
    // active. The failed I-block must not consume either chaining state.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    link.credential.picc_has_proximity_key = true;
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);
    const uint8_t rats[] = {0xE0, 0x80};
    uint8_t frame_response[128];
    size_t frame_response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_frame_exchange(
            link.picc,
            rats,
            sizeof(rats),
            frame_response,
            sizeof(frame_response),
            &frame_response_len),
        ==,
        DfcVirtualPiccStatusOk);
    uint8_t expected_sequence = link.picc->expected_pcd_sequence;
    DfcVirtualPiccSession before_proximity_session = *link.picc;
    DfcSecureMessaging before_proximity_secure = *link.picc->emulator->secure_messaging;
    DfcEmulator before_secure_proximity = *link.picc->emulator;
    const uint8_t proximity_frame[] = {0x02, 0x90, DFC_CMD_PREPARE_PROXIMITY_CHECK, 0, 0, 0};
    dfc_host_set_random_buffer(short_random, DFC_PROXIMITY_RANDOM_LENGTH - 1);
    frame_response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_frame_exchange(
            link.picc,
            proximity_frame,
            sizeof(proximity_frame),
            frame_response,
            sizeof(frame_response),
            &frame_response_len),
        ==,
        DfcVirtualPiccStatusProtocolError);
    munit_assert_size(frame_response_len, ==, 0);
    munit_assert_uint8(link.picc->expected_pcd_sequence, ==, expected_sequence);
    munit_assert_memory_equal(
        sizeof(before_proximity_session), &before_proximity_session, link.picc);
    assert_emulator_unchanged(&before_secure_proximity, &link);
    munit_assert_memory_equal(
        sizeof(before_proximity_secure),
        &before_proximity_secure,
        link.picc->emulator->secure_messaging);
    dfc_host_clear_random_buffer();

    DfcCommand command;
    DfcReaderExchange exchange;
    DfcReaderOptions options = {.comm_mode = DFC_COMM_MAC};
    uint8_t secured_apdu[DFC_COMMAND_MAX_APDU];
    size_t secured_apdu_len = 0;
    munit_assert_int(dfc_command_read_data(&command, FileMac, 0, 8), ==, DfcCommandOk);
    munit_assert_int(
        dfc_reader_exchange_begin(&exchange, &link.session, link.framing, &command, &options),
        ==,
        DfcReaderOk);
    munit_assert_int(
        dfc_reader_step(&exchange, NULL, 0, secured_apdu, sizeof(secured_apdu), &secured_apdu_len),
        ==,
        DfcReaderPending);
    uint8_t secured_frame[1 + DFC_COMMAND_MAX_APDU];
    secured_frame[0] = (uint8_t)(0x02 | expected_sequence);
    memcpy(secured_frame + 1, secured_apdu, secured_apdu_len);
    frame_response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_frame_exchange(
            link.picc,
            secured_frame,
            secured_apdu_len + 1,
            frame_response,
            sizeof(frame_response),
            &frame_response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(frame_response_len, >, 1);
    munit_assert_int(
        dfc_reader_step(
            &exchange,
            frame_response + 1,
            frame_response_len - 1,
            secured_apdu,
            sizeof(secured_apdu),
            &secured_apdu_len),
        ==,
        DfcReaderOk);
    link_close(&link);
#endif

#if DFC_ENABLE_VIRTUAL_CARD
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    const uint8_t iid[] = {0xF0, 1, 2, 3, 4};
    link.credential.virtual_card_configured = true;
    link.credential.virtual_card_authentication_mandatory = true;
    memcpy(link.credential.virtual_card_installation_id, iid, sizeof(iid));
    link.credential.virtual_card_installation_id_len = sizeof(iid);
    link.credential.virtual_card_uid_len = link.credential.uid_len;
    memcpy(link.credential.virtual_card_uid, link.credential.uid, link.credential.uid_len);
    uint8_t apdu[32];
    size_t apdu_len = 0;
    munit_assert_int(
        dfc_reader_virtual_card_select_apdu(iid, sizeof(iid), apdu, sizeof(apdu), &apdu_len),
        ==,
        DfcReaderOk);
    DfcEmulator before_virtual = *link.picc->emulator;
    dfc_host_set_random_buffer(short_random, DFC_VIRTUAL_CARD_CHALLENGE_LENGTH - 1);
    uint8_t response[64];
    size_t response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, apdu, apdu_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusProtocolError);
    munit_assert_size(response_len, ==, 0);
    assert_emulator_unchanged(&before_virtual, &link);
    dfc_host_clear_random_buffer();
    link_close(&link);
#endif

#if DFC_ENABLE_SDM
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    DfcFile* sdm_file = dfc_credential_find_file_in_app(&link.credential, 0, FileLong);
    munit_assert_not_null(sdm_file);
    dfc_file_sdm_flag_set(sdm_file, DfcSdmFlagEnabled, true);
    dfc_file_sdm_flag_set(sdm_file, DfcSdmFlagPiccDataOffset, true);
    sdm_file->state.data.sdm.picc_data_offset = 0;
    sdm_file->state.data.sdm_read_counter = 41;
    DfcEmulator before_sdm = *link.picc->emulator;
    uint32_t before_counter = sdm_file->state.data.sdm_read_counter;
    dfc_host_set_random_buffer(short_random, 7);
    munit_assert_false(dfc_emulator_render_sdm_read(link.picc->emulator, sdm_file));
    assert_emulator_unchanged(&before_sdm, &link);
    munit_assert_uint32(sdm_file->state.data.sdm_read_counter, ==, before_counter);
    dfc_host_clear_random_buffer();
    link_close(&link);
#endif

    // ISO SELECT must not reset the active application/session until its status
    // word fits. Retrying with two bytes performs the selection once.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);
    DfcApplication* iso_app = &link.credential.apps[0];
    const uint8_t iso_aid[] = {0xF0, 0x12, 0x34};
    memcpy(iso_app->iso_aid, iso_aid, sizeof(iso_aid));
    iso_app->iso_aid_len = sizeof(iso_aid);
    const uint8_t select_iso_app[] = {
        DFC_ISO7816_CLA_STANDARD,
        DFC_ISO7816_INS_SELECT,
        DFC_ISO7816_SELECT_BY_DF_NAME,
        0,
        sizeof(iso_aid),
        0xF0,
        0x12,
        0x34,
    };
    DfcVirtualPiccSession select_session_before = *link.picc;
    DfcEmulator select_emulator_before = *link.picc->emulator;
    DfcSecureMessaging select_sm_before = *link.picc->emulator->secure_messaging;
    for(size_t capacity = 0; capacity < DFC_ISO7816_STATUS_WORD_LENGTH; capacity++) {
        response_len = SIZE_MAX;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                select_iso_app,
                sizeof(select_iso_app),
                response,
                capacity,
                &response_len),
            ==,
            DfcVirtualPiccStatusBufferTooSmall);
        munit_assert_size(response_len, ==, 0);
        munit_assert_memory_equal(
            sizeof(select_session_before), &select_session_before, link.picc);
        munit_assert_memory_equal(
            sizeof(select_emulator_before), &select_emulator_before, link.picc->emulator);
        munit_assert_memory_equal(
            sizeof(select_sm_before), &select_sm_before, link.picc->emulator->secure_messaging);
    }
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            select_iso_app,
            sizeof(select_iso_app),
            response,
            DFC_ISO7816_STATUS_WORD_LENGTH,
            &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_memory_equal(
        DFC_ISO7816_STATUS_WORD_LENGTH,
        response,
        ((uint8_t[]){DFC_ISO7816_SW_OK_HI, DFC_ISO7816_SW_OK_LO}));
    munit_assert_ptr_equal(
        link.picc->emulator->secure_messaging, select_emulator_before.secure_messaging);
    munit_assert_false(dfc_emulator_native_authentication_active(link.picc->emulator));
    munit_assert_memory_equal(
        sizeof(*link.picc->emulator->secure_messaging),
        link.picc->emulator->secure_messaging,
        ((uint8_t[sizeof(*link.picc->emulator->secure_messaging)]){0}));
    munit_assert_int(
        link.picc->emulator->selected_application, ==, DfcEmulatorSelectedApplicationApp);
    munit_assert_size(link.picc->emulator->selected_app_index, ==, 0);
    link_close(&link);
    return MUNIT_OK;
}

static DfcReaderStatus
    run_with_output_capacity_retries(Link* link, DfcReaderExchange* ex, size_t* retry_count) {
    uint8_t tx[DFC_COMMAND_MAX_APDU];
    size_t tx_len = 0;
    uint8_t rx[512];
    size_t rx_len = 0;
    const uint8_t* answer = NULL;
    DfcReaderStatus st;
    for(;;) {
        DfcReaderExchange exchange_before = *ex;
        DfcReaderSession session_before = *ex->session;
        DfcReaderExchange expected_exchange = exchange_before;
        DfcReaderSession expected_session = session_before;
        expected_exchange.session = &expected_session;
        uint8_t expected_tx[DFC_COMMAND_MAX_APDU];
        size_t expected_tx_len = 0;
        DfcReaderStatus expected_status = dfc_reader_step(
            &expected_exchange, answer, rx_len, expected_tx, sizeof(expected_tx), &expected_tx_len);
        st = dfc_reader_step(ex, answer, rx_len, tx, 0, &tx_len);
        if(st == DfcReaderBufferTooSmall) {
            munit_assert_size(tx_len, ==, 0);
            munit_assert_memory_equal(sizeof(exchange_before), &exchange_before, ex);
            munit_assert_memory_equal(sizeof(session_before), &session_before, ex->session);
            (*retry_count)++;
            st = dfc_reader_step(ex, answer, rx_len, tx, sizeof(tx), &tx_len);
            munit_assert_int(st, ==, expected_status);
            munit_assert_size(tx_len, ==, expected_tx_len);
            munit_assert_memory_equal(tx_len, tx, expected_tx);
            expected_exchange.session = ex->session;
            munit_assert_memory_equal(sizeof(expected_exchange), &expected_exchange, ex);
            munit_assert_memory_equal(sizeof(expected_session), &expected_session, ex->session);
        }
        if(st != DfcReaderPending) return st;
        munit_assert_size(tx_len, >, 0);
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(link->picc, tx, tx_len, rx, sizeof(rx), &rx_len),
            ==,
            DfcVirtualPiccStatusOk);
        answer = rx;
    }
}

static void assert_internal_response_overflow_is_terminal(
    Link* link,
    const DfcCommand* command,
    uint8_t comm) {
    DfcReaderExchange exchange;
    DfcReaderOptions options = {.comm_mode = comm};
    munit_assert_int(
        dfc_reader_exchange_begin(&exchange, &link->session, link->framing, command, &options),
        ==,
        DfcReaderOk);

    uint8_t emitted[DFC_COMMAND_MAX_APDU];
    size_t emitted_len = 0;
    munit_assert_int(
        dfc_reader_step(&exchange, NULL, 0, emitted, sizeof(emitted), &emitted_len),
        ==,
        DfcReaderPending);

    uint8_t oversized[DFC_READER_MAX_RESPONSE + DFC_ISO7816_STATUS_WORD_LENGTH + 1] = {0};
    oversized[sizeof(oversized) - 2] = 0x91;
    oversized[sizeof(oversized) - 1] = DFC_CMD_ADDITIONAL_FRAME;
    size_t ignored = 0;
    DfcReaderStatus status = dfc_reader_step(
        &exchange, oversized, sizeof(oversized), emitted, sizeof(emitted), &ignored);
    munit_assert_int(status, ==, DfcReaderProtocolError);
    munit_assert_int(status, !=, DfcReaderBufferTooSmall);
}

static void assert_reader_pending_retry_is_atomic(
    DfcReaderExchange* exchange,
    const uint8_t* response,
    size_t response_len,
    size_t required_capacity,
    uint8_t* command,
    size_t* command_len) {
    DfcReaderExchange exchange_before = *exchange;
    DfcReaderSession session_before = *exchange->session;
    *command_len = SIZE_MAX;
    munit_assert_int(
        dfc_reader_step(
            exchange, response, response_len, command, required_capacity - 1, command_len),
        ==,
        DfcReaderBufferTooSmall);
    munit_assert_size(*command_len, ==, 0);
    munit_assert_memory_equal(sizeof(exchange_before), &exchange_before, exchange);
    munit_assert_memory_equal(sizeof(session_before), &session_before, exchange->session);

    munit_assert_int(
        dfc_reader_step(exchange, response, response_len, command, required_capacity, command_len),
        ==,
        DfcReaderPending);
    munit_assert_size(*command_len, ==, required_capacity);
}

static MunitResult
    test_stream_state_has_deterministic_representation(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcReaderSession session;
    dfc_reader_session_init(&session);
    uint8_t payload[] = {0xA5};
    DfcReaderExchange exchange;
    munit_assert_int(
        dfc_reader_write_data_begin(
            &exchange,
            &session,
            DfcReaderFramingNative,
            7,
            3,
            payload,
            sizeof(payload),
            DFC_COMM_PLAIN),
        ==,
        DfcReaderOk);

    DfcReaderStream expected;
    memset(&expected, 0, sizeof(expected));
    expected.data = payload;
    expected.length = sizeof(payload);
    expected.offset = sizeof(payload);
    expected.base_offset = 3;
    expected.file_number = 7;
    expected.comm_mode = DFC_COMM_PLAIN;
    expected.kind = 1;
    munit_assert_memory_equal(sizeof(expected), &expected, &exchange.stream);
    return MUNIT_OK;
}

static DfcReaderStatus run_authentication_with_capacity_retries(
    Link* link,
    DfcReaderExchange* exchange,
    const size_t* command_capacities,
    size_t command_count) {
    uint8_t command[DFC_COMMAND_MAX_APDU];
    uint8_t response[64];
    const uint8_t* answer = NULL;
    size_t response_len = 0;
    for(size_t i = 0; i < command_count; i++) {
        size_t command_len = 0;
        assert_reader_pending_retry_is_atomic(
            exchange, answer, response_len, command_capacities[i], command, &command_len);
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link->picc, command, command_len, response, sizeof(response), &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        answer = response;
    }

    size_t command_len = 0;
    return dfc_reader_step(exchange, answer, response_len, command, sizeof(command), &command_len);
}

static size_t native_auth_command_capacity(DfcReaderFraming framing, size_t data_len) {
    return framing == DfcReaderFramingIso7816 ? data_len + DFC_COMMAND_APDU_OVERHEAD :
                                                data_len + 1;
}

static FILE* open_authentication_boundary_contract(void) {
    FILE* contract = fopen("authentication-boundaries.txt", "r");
    return contract ? contract : fopen("tests/authentication-boundaries.txt", "r");
}

static uint8_t authentication_command(const char* cipher) {
    if(strcmp(cipher, "legacy") == 0) return DFC_CMD_AUTHENTICATE_LEGACY;
    if(strcmp(cipher, "iso") == 0) return DFC_CMD_AUTHENTICATE_ISO;
    if(strcmp(cipher, "aes") == 0) return DFC_CMD_AUTHENTICATE_AES;
    munit_errorf("unknown authentication cipher in shared contract: %s", cipher);
    return 0;
}

static MunitResult test_authentication_boundaries_match_shared_contract(
    const MunitParameter params[],
    void* data) {
    (void)params;
    (void)data;
    FILE* contract = open_authentication_boundary_contract();
    munit_assert_not_null(contract);

    char line[96];
    size_t cases = 0;
    while(fgets(line, sizeof(line), contract)) {
        if(line[0] == '#') continue;
        char cipher_name[8];
        char accepted_name[4];
        size_t key_len = 0;
        size_t challenge_len = 0;
        munit_assert_int(
            sscanf(
                line, "%7[^|]|%zu|%zu|%3s", cipher_name, &key_len, &challenge_len, accepted_name),
            ==,
            4);

        uint8_t cipher = authentication_command(cipher_name);
        bool accepted = strcmp(accepted_name, "yes") == 0;
        uint8_t key[DFC_MAX_KEY_LEN] = {0};
        uint8_t random_a[DFC_EV2_RANDOM_LENGTH] = {0};
        DfcReaderSession session;
        DfcReaderExchange exchange;
        dfc_reader_session_init(&session);
        DfcReaderStatus status = dfc_reader_authenticate_begin(
            &exchange,
            &session,
            DfcReaderFramingNative,
            cipher,
            0,
            key,
            key_len,
            random_a,
            challenge_len);
        munit_assert_int(status, ==, accepted ? DfcReaderOk : DfcReaderInvalid);
        if(accepted)
            munit_assert_size(dfc_reader_challenge_length(cipher, key_len), ==, challenge_len);
        cases++;
    }
    fclose(contract);
    munit_assert_size(cases, ==, 12);
    return MUNIT_OK;
}

static MunitResult
    test_authentication_output_capacity_retries(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        const uint8_t* aid;
        uint8_t cipher;
        const uint8_t* key;
        size_t key_len;
    } native_cases[] = {
        {AID_D40, DFC_CMD_AUTHENTICATE_LEGACY, DES_KEY_0, sizeof(DES_KEY_0)},
        {AID_ISO, DFC_CMD_AUTHENTICATE_ISO, TDES_KEY_0, sizeof(TDES_KEY_0)},
        {AID_3K, DFC_CMD_AUTHENTICATE_ISO, TDES3_KEY_0, sizeof(TDES3_KEY_0)},
        {AID_AES, DFC_CMD_AUTHENTICATE_AES, AES_KEY_0, sizeof(AES_KEY_0)},
    };
    static const DfcReaderFraming framings[] = {
        DfcReaderFramingNative,
        DfcReaderFramingIso7816,
    };
    static Link link;

    for(size_t framing_index = 0; framing_index < sizeof(framings) / sizeof(framings[0]);
        framing_index++) {
        DfcReaderFraming framing = framings[framing_index];
        for(size_t i = 0; i < sizeof(native_cases) / sizeof(native_cases[0]); i++) {
            link_open(&link, DfcGenerationEv3, framing);
            select_app(&link, native_cases[i].aid);
            size_t challenge =
                dfc_reader_challenge_length(native_cases[i].cipher, native_cases[i].key_len);
            uint8_t random_a[DFC_EV2_RANDOM_LENGTH];
            for(size_t n = 0; n < challenge; n++)
                random_a[n] = (uint8_t)(0x40 + n);
            DfcReaderExchange exchange;
            munit_assert_int(
                dfc_reader_authenticate_begin(
                    &exchange,
                    &link.session,
                    framing,
                    native_cases[i].cipher,
                    0,
                    native_cases[i].key,
                    native_cases[i].key_len,
                    random_a,
                    challenge),
                ==,
                DfcReaderOk);
            const size_t capacities[] = {
                native_auth_command_capacity(framing, 1),
                native_auth_command_capacity(framing, challenge * 2),
            };
            munit_assert_int(
                run_authentication_with_capacity_retries(&link, &exchange, capacities, 2),
                ==,
                DfcReaderOk);
            link_close(&link);
        }
    }

#if DFC_ENABLE_ISO7816_AUTH
    static const struct {
        const uint8_t* aid;
        const uint8_t* key;
        size_t key_len;
        uint8_t algorithm;
        size_t challenge_len;
    } iso_cases[] = {
        {AID_ISO,
         TDES_KEY_0,
         sizeof(TDES_KEY_0),
         DFC_ISO7816_AUTH_ALGORITHM_2TDEA,
         DFC_ISO7816_AUTH_CHALLENGE_2TDEA},
        {AID_3K,
         TDES3_KEY_0,
         sizeof(TDES3_KEY_0),
         DFC_ISO7816_AUTH_ALGORITHM_3TDEA,
         DFC_ISO7816_AUTH_CHALLENGE_LONG},
        {AID_AES,
         AES_KEY_0,
         sizeof(AES_KEY_0),
         DFC_ISO7816_AUTH_ALGORITHM_AES,
         DFC_ISO7816_AUTH_CHALLENGE_LONG},
    };
    for(size_t i = 0; i < sizeof(iso_cases) / sizeof(iso_cases[0]); i++) {
        link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
        select_app(&link, iso_cases[i].aid);
        uint8_t first[DFC_ISO7816_AUTH_CHALLENGE_LONG];
        uint8_t second[DFC_ISO7816_AUTH_CHALLENGE_LONG];
        for(size_t n = 0; n < iso_cases[i].challenge_len; n++) {
            first[n] = (uint8_t)(0x60 + n);
            second[n] = (uint8_t)(0x80 + n);
        }
        DfcReaderExchange exchange;
        munit_assert_int(
            dfc_reader_authenticate_iso7816_begin(
                &exchange,
                &link.session,
                DFC_ISO7816_AUTH_APP_REFERENCE,
                iso_cases[i].key,
                iso_cases[i].key_len,
                iso_cases[i].algorithm,
                first,
                second,
                iso_cases[i].challenge_len),
            ==,
            DfcReaderOk);
        const size_t capacities[] = {
            5,
            5 + iso_cases[i].challenge_len * 2,
            6 + iso_cases[i].challenge_len,
        };
        munit_assert_int(
            run_authentication_with_capacity_retries(&link, &exchange, capacities, 3),
            ==,
            DfcReaderOk);
        link_close(&link);
    }
#endif

#if DFC_ENABLE_EV2_SECURE_MESSAGING
    for(size_t framing_index = 0; framing_index < sizeof(framings) / sizeof(framings[0]);
        framing_index++) {
        DfcReaderFraming framing = framings[framing_index];
        link_open(&link, DfcGenerationEv2, framing);
        select_app(&link, AID_AES);
        uint8_t random_a[DFC_EV2_RANDOM_LENGTH] = {0xA5};
        const uint8_t capabilities[DFC_EV2_CAPABILITY_LENGTH] = {0};
        DfcReaderExchange exchange;
        munit_assert_int(
            dfc_reader_authenticate_ev2_begin(
                &exchange,
                &link.session,
                framing,
                true,
                0,
                AES_KEY_0,
                random_a,
                capabilities,
                sizeof(capabilities)),
            ==,
            DfcReaderOk);
        const size_t first_capacities[] = {
            native_auth_command_capacity(framing, 2 + sizeof(capabilities)),
            native_auth_command_capacity(framing, 2 * DFC_EV2_RANDOM_LENGTH),
        };
        munit_assert_int(
            run_authentication_with_capacity_retries(&link, &exchange, first_capacities, 2),
            ==,
            DfcReaderOk);

        memset(random_a, 0x5A, sizeof(random_a));
        munit_assert_int(
            dfc_reader_authenticate_ev2_begin(
                &exchange, &link.session, framing, false, 1, AES_KEY_1, random_a, NULL, 0),
            ==,
            DfcReaderOk);
        const size_t non_first_capacities[] = {
            native_auth_command_capacity(framing, 1),
            native_auth_command_capacity(framing, 2 * DFC_EV2_RANDOM_LENGTH),
        };
        munit_assert_int(
            run_authentication_with_capacity_retries(&link, &exchange, non_first_capacities, 2),
            ==,
            DfcReaderOk);
        link_close(&link);
    }
#endif
    return MUNIT_OK;
}

static void assert_file_bytes(const uint8_t* data, size_t len, uint8_t number, size_t offset) {
    for(size_t i = 0; i < len; i++)
        munit_assert_uint8(data[i], ==, (uint8_t)(number * 0x10 + offset + i));
}

static MunitResult test_native_command_chaining(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);

    uint8_t bytes[LONG_FILE_SIZE];
    for(size_t i = 0; i < sizeof(bytes); i++)
        bytes[i] = (uint8_t)(0xA0 + i);
    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(
        dfc_command_write_data(&command, FileLong, 0, bytes, sizeof(bytes)), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_MAC, &ex), ==, DfcReaderOk);

    DfcFile* file = dfc_credential_find_file_in_app(&link.credential, 0, FileLong);
    munit_assert_not_null(file);
    munit_assert_memory_equal(sizeof(bytes), dfc_file_data(&link.credential, file), bytes);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_multiframe_terminal_response_retires_unsent_command(
    const MunitParameter params[],
    void* data) {
    (void)params;
    (void)data;
    DfcReaderSession session;
    dfc_reader_session_init(&session);

    uint8_t payload[DFC_EV1_MAX_FRAME_PAYLOAD + 16];
    memset(payload, 0xA5, sizeof(payload));
    DfcCommand command;
    munit_assert_int(
        dfc_command_write_data(&command, FileLong, 0, payload, sizeof(payload)), ==, DfcCommandOk);

    DfcReaderExchange exchange;
    munit_assert_int(
        dfc_reader_exchange_begin(&exchange, &session, DfcReaderFramingNative, &command, NULL),
        ==,
        DfcReaderOk);
    uint8_t frame[DFC_EV1_MAX_FRAME_PAYLOAD + 1];
    size_t frame_len = 0;
    munit_assert_int(
        dfc_reader_step(&exchange, NULL, 0, frame, sizeof(frame), &frame_len),
        ==,
        DfcReaderPending);
    munit_assert_size(exchange.frame_offset, <, exchange.frame_len);

    const uint8_t malformed_terminal[] = {DFC_STATUS_PERMISSION_DENIED, 0x5A};
    munit_assert_int(
        dfc_reader_step(
            &exchange,
            malformed_terminal,
            sizeof(malformed_terminal),
            frame,
            sizeof(frame),
            &frame_len),
        ==,
        DfcReaderProtocolError);

    size_t response_len = 0;
    const uint8_t* response = dfc_reader_result_data(&exchange, &response_len);
    munit_assert_size(response_len, ==, 1);
    munit_assert_uint8(response[0], ==, 0x5A);
    for(size_t i = response_len; i < sizeof(exchange.frame); i++)
        munit_assert_uint8(exchange.frame[i], ==, 0);
    return MUNIT_OK;
}

static MunitResult
    test_command_output_capacity_retries(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    DfcCommand command;
    DfcReaderExchange ex;
    size_t retries = 0;

    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    munit_assert_int(dfc_command_get_version(&command), ==, DfcCommandOk);
    munit_assert_int(
        dfc_reader_exchange_begin(&ex, &link.session, link.framing, &command, NULL),
        ==,
        DfcReaderOk);
    munit_assert_int(run_with_output_capacity_retries(&link, &ex, &retries), ==, DfcReaderOk);
    munit_assert_size(retries, >=, 3);

    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);
    retries = 0;
    munit_assert_int(
        dfc_reader_exchange_begin(&ex, &link.session, link.framing, &command, NULL),
        ==,
        DfcReaderOk);
    munit_assert_int(run_with_output_capacity_retries(&link, &ex, &retries), ==, DfcReaderOk);
    munit_assert_size(retries, >=, 3);

    DfcFile* file = dfc_credential_find_file_in_app(&link.credential, 0, FileLong);
    munit_assert_not_null(file);
    munit_assert_true(dfc_file_resize(&link.credential, file, 300));
    uint8_t written[300];
    for(size_t i = 0; i < sizeof(written); i++)
        written[i] = (uint8_t)(i ^ 0x6D);
    retries = 0;
    munit_assert_int(
        dfc_reader_write_data_begin(
            &ex, &link.session, link.framing, FileLong, 0, written, sizeof(written), DFC_COMM_MAC),
        ==,
        DfcReaderOk);
    munit_assert_int(run_with_output_capacity_retries(&link, &ex, &retries), ==, DfcReaderOk);
    munit_assert_size(retries, >=, 5);
    munit_assert_memory_equal(sizeof(written), dfc_file_data(&link.credential, file), written);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult
    test_authenticated_directory_framing(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);

    for(size_t i = link.credential.num_apps; i < DFC_MAX_APPS; i++) {
        uint8_t aid[3] = {(uint8_t)(0x40 + i), 0x55, 0x66};
        DfcApplication* app = dfc_credential_create_application_desfire_order(
            &link.credential, aid, 0x0F, DFC_KEY_TYPE_AES | 1);
        munit_assert_not_null(app);
    }
    for(size_t i = 0; i < link.credential.num_apps; i++) {
        DfcApplication* app = &link.credential.apps[i];
        app->has_iso_file_id = true;
        app->iso_file_id = (uint16_t)(0xE100 + i);
        app->iso_aid_len = 16;
        for(size_t n = 0; n < app->iso_aid_len; n++)
            app->iso_aid[n] = (uint8_t)(i + n);
    }

    munit_assert_true(dfc_credential_keys_resize(&link.credential, NULL, 1, 16));
    link.credential.picc_key_settings_2 = DFC_KEY_TYPE_AES | 1;
    link.credential.picc_auth_command = DFC_CMD_AUTHENTICATE_AES;
    munit_assert_true(
        dfc_credential_set_key(&link.credential, NULL, 0, AES_KEY_0, sizeof(AES_KEY_0)));
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);

    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(dfc_command_get_application_ids(&command), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    size_t length = 0;
    dfc_reader_result_data(&ex, &length);
    munit_assert_size(length, ==, DFC_MAX_APPS * 3);

    munit_assert_int(dfc_command_get_df_names(&command), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    const uint8_t* names = dfc_reader_result_data(&ex, &length);
    munit_assert_size(length, ==, DFC_MAX_APPS * 21);
    for(size_t i = 0; i < DFC_MAX_APPS; i++) {
        munit_assert_uint8(names[i * 21 + 5], ==, (uint8_t)i);
    }

    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_long_plain_read(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    add_data_file(&link.credential, 0, 7, DFC_COMM_PLAIN, 300);
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);

    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(dfc_command_read_data(&command, 7, 0, 300), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    size_t length = 0;
    const uint8_t* clear = dfc_reader_result_data(&ex, &length);
    munit_assert_size(length, ==, 300);
    assert_file_bytes(clear, length, 7, 0);
    link_close(&link);
    return MUNIT_OK;
}

#if DFC_ENABLE_EV2_SECURE_MESSAGING
// An enciphered file read whose response exceeds one native frame must carry the
// EV2-encrypted payload across every ADDITIONAL_FRAME continuation. The whole
// answer is enciphered + MAC'd once, then the ciphertext is chained; if the
// continuation frames fall back to plaintext the reader's MAC/decrypt fails with
// an integrity error (observed re-reading a live multi-application-enrolled badge).
static void assert_ev2_chained_read(
    Link* link,
    uint8_t number,
    uint8_t comm,
    uint32_t offset,
    uint32_t length) {
    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(dfc_command_read_data(&command, number, offset, length), ==, DfcCommandOk);
    DfcReaderStatus st = link_send(link, &command, comm, &ex);
    if(st != DfcReaderOk)
        munit_logf(
            MUNIT_LOG_WARNING,
            "chained EV2 read (file %02X comm %02X len %u): %s, status %02X",
            number,
            comm,
            (unsigned)length,
            dfc_reader_status_name(st),
            dfc_reader_result_status(&ex));
    munit_assert_int(st, ==, DfcReaderOk);
    // The session survives a successful read, so a second read can follow.
    munit_assert_true(dfc_reader_session_is_authenticated(&link->session));
    size_t got = 0;
    const uint8_t* clear = dfc_reader_result_data(&ex, &got);
    munit_assert_size(got, ==, length);
    assert_file_bytes(clear, got, number, offset);
}

static MunitResult test_ev2_enciphered_chained_read(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    // An enciphered file whose read spans many native frames, a MAC file whose
    // read also chains, and a couple of smaller/offset reads for good measure.
    add_data_file(&link.credential, 0, 7, DFC_COMM_ENCIPHERED, 300);
    add_data_file(&link.credential, 0, 8, DFC_COMM_MAC, 200);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

    // Full (enciphered): 300 bytes -> padded ciphertext + MAC across ~6 frames.
    assert_ev2_chained_read(&link, 7, DFC_COMM_ENCIPHERED, 0, 300);
    // Same file, an offset read that still chains.
    assert_ev2_chained_read(&link, 7, DFC_COMM_ENCIPHERED, 16, 200);
    // Exactly at and just over one native frame boundary.
    assert_ev2_chained_read(&link, 7, DFC_COMM_ENCIPHERED, 0, 58);
    assert_ev2_chained_read(&link, 7, DFC_COMM_ENCIPHERED, 0, 59);
    // MAC-only file, long enough to chain: the whole answer is MAC'd once.
    assert_ev2_chained_read(&link, 8, DFC_COMM_MAC, 0, 200);
    link_close(&link);
    return MUNIT_OK;
}

// The standard ChangeKey (0xC4), not the key-set ChangeKeyEV2 (0xC6), issued
// under an EV2 session to change a key other than the authenticated one. This is
// the app-key personalisation step a live multi-application terminal runs after creating an
// application. The 0xC4 handler guarded on native (legacy) authentication, which
// an EV2 session does not hold, so it answered AUTHENTICATION_ERROR before the
// enciphered cryptogram was ever processed. The existing /ev2-change-key test
// exercises only the 0xC6 handler, so it never covered this path.
static MunitResult test_ev2_standard_change_other_key(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

    // Build the cryptogram to change app key 1 (currently AES_KEY_1) while
    // authenticated with key 0: (newKey XOR oldKey) || version || CRC32(newKey).
    static const uint8_t new_key[DFC_AES_KEY_LENGTH] = {
        0x5A,
        0x11,
        0x22,
        0x33,
        0x44,
        0x55,
        0x66,
        0x77,
        0x88,
        0x99,
        0xAA,
        0xBB,
        0xCC,
        0xDD,
        0xEE,
        0x01};
    uint8_t cryptogram[DFC_AES_KEY_LENGTH + 1 + 4];
    size_t crypto_len = 0;
    for(size_t i = 0; i < DFC_AES_KEY_LENGTH; i++)
        cryptogram[crypto_len++] = (uint8_t)(new_key[i] ^ AES_KEY_1[i]);
    cryptogram[crypto_len++] = 0x34; // new key version
    dfc_write_uint32_le(cryptogram + crypto_len, dfc_crc32(new_key, DFC_AES_KEY_LENGTH));
    crypto_len += 4;

    // The repo reader only drives 0xC6 (key-set ChangeKeyEV2) under EV2, so build
    // the standard 0xC4 frame exactly as a live terminal does: encrypt the
    // cryptogram with the session ENC key, then MAC the (key number || ciphertext)
    // with the session MAC key over the current command counter and TI.
    uint8_t encrypted[48];
    size_t encrypted_len = 0;
    munit_assert_true(dfc_ev2_encrypt_data(
        link.session.ev2_encryption_key,
        DfcEv2DirectionCommand,
        link.session.ev2_command_counter,
        link.session.ev2_transaction_identifier,
        cryptogram,
        crypto_len,
        encrypted,
        sizeof(encrypted),
        &encrypted_len));

    uint8_t secured_data[1 + sizeof(encrypted)];
    secured_data[0] = 0x01; // key number
    memcpy(secured_data + 1, encrypted, encrypted_len);
    size_t secured_data_len = 1 + encrypted_len;

    uint8_t mac[DFC_WIRE_MAC_LENGTH];
    munit_assert_true(dfc_ev2_mac(
        link.session.ev2_mac_key,
        DFC_CMD_CHANGE_KEY,
        link.session.ev2_command_counter,
        link.session.ev2_transaction_identifier,
        secured_data,
        secured_data_len,
        NULL,
        0,
        mac));

    // ISO 7816 wrap: 90 C4 00 00 Lc [key number || ciphertext || MAC] 00.
    uint8_t apdu[DFC_COMMAND_MAX_APDU];
    size_t apdu_len = 0;
    apdu[apdu_len++] = 0x90;
    apdu[apdu_len++] = DFC_CMD_CHANGE_KEY;
    apdu[apdu_len++] = 0x00;
    apdu[apdu_len++] = 0x00;
    apdu[apdu_len++] = (uint8_t)(secured_data_len + sizeof(mac));
    memcpy(apdu + apdu_len, secured_data, secured_data_len);
    apdu_len += secured_data_len;
    memcpy(apdu + apdu_len, mac, sizeof(mac));
    apdu_len += sizeof(mac);
    apdu[apdu_len++] = 0x00;

    uint8_t response[64];
    size_t response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, apdu, apdu_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    // Before the guard fix this answered AUTHENTICATION_ERROR (0xAE) because the
    // 0xC4 handler required a legacy native session; now it runs the EV2 ChangeKey
    // and succeeds.
    munit_assert_size(response_len, >=, 2);
    munit_assert_uint8(response[response_len - 2], ==, 0x91);
    munit_assert_uint8(response[response_len - 1], ==, DFC_STATUS_OK);
    // Changing a key other than the authenticated one keeps the EV2 session alive.
    munit_assert_true(link.picc->emulator->ev2_session_active);
    // The new key really took: the stored app key 1 now equals new_key.
    const uint8_t* stored =
        dfc_credential_key_const(&link.credential, &link.credential.apps[0], 1);
    munit_assert_not_null(stored);
    munit_assert_memory_equal(DFC_AES_KEY_LENGTH, stored, new_key);
    link_close(&link);
    return MUNIT_OK;
}

// A large enciphered WriteData that a live multi-application terminal sends as a reader->card
// native ADDITIONAL_FRAME command chain: the first frame carries the plaintext
// command header plus the first slice of ciphertext, each AF frame carries more,
// and only the final frame carries the command MAC. The EV2 envelope must join
// every frame before it verifies the MAC and decrypts over the WHOLE secured
// command; otherwise the first (truncated) frame fails the command MAC with
// INTEGRITY_ERROR and the write is lost. That is exactly why re-reading a
// freshly enrolled badge returned wrong values: the terminal created the data
// files but every chained write that filled them was rejected 91 1E, leaving the
// files at their initial (zero) contents. Before the reassembly fix this test's
// first frame answered 91 1E instead of 91 AF.
static MunitResult test_ev2_chained_enciphered_write(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    const uint8_t file_chained = 9;
    add_data_file(&link.credential, 0, file_chained, DFC_COMM_ENCIPHERED, 250);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

    // A recognisable payload distinct from the file's initial contents so the
    // read-back proves the chained write actually landed.
    uint8_t payload[200];
    for(size_t i = 0; i < sizeof(payload); i++)
        payload[i] = (uint8_t)(0xC3 ^ (i * 7));

    // Encrypt under the session ENC key, then MAC over (file header || ciphertext),
    // exactly as a terminal builds a CommMode.FULL WriteData.
    uint8_t ciphertext[256];
    size_t ciphertext_len = 0;
    munit_assert_true(dfc_ev2_encrypt_data(
        link.session.ev2_encryption_key,
        DfcEv2DirectionCommand,
        link.session.ev2_command_counter,
        link.session.ev2_transaction_identifier,
        payload,
        sizeof(payload),
        ciphertext,
        sizeof(ciphertext),
        &ciphertext_len));

    uint8_t secured_data[7 + sizeof(ciphertext)];
    size_t secured_data_len = 0;
    secured_data[secured_data_len++] = file_chained; // file number
    secured_data[secured_data_len++] = 0x00; // offset LE (3)
    secured_data[secured_data_len++] = 0x00;
    secured_data[secured_data_len++] = 0x00;
    secured_data[secured_data_len++] = (uint8_t)(sizeof(payload) & 0xFF); // length LE (3)
    secured_data[secured_data_len++] = (uint8_t)((sizeof(payload) >> 8) & 0xFF);
    secured_data[secured_data_len++] = 0x00;
    memcpy(secured_data + secured_data_len, ciphertext, ciphertext_len);
    secured_data_len += ciphertext_len;

    uint8_t mac[DFC_WIRE_MAC_LENGTH];
    munit_assert_true(dfc_ev2_mac(
        link.session.ev2_mac_key,
        DFC_CMD_WRITE_DATA,
        link.session.ev2_command_counter,
        link.session.ev2_transaction_identifier,
        secured_data,
        secured_data_len,
        NULL,
        0,
        mac));

    // The native command is 3D || secured_data || MAC. Its body (everything after
    // the 3D) is what the chain carries; split it into 40-byte slices so several
    // ADDITIONAL_FRAME frames are required.
    uint8_t body[sizeof(secured_data) + sizeof(mac)];
    size_t body_len = 0;
    memcpy(body, secured_data, secured_data_len);
    body_len = secured_data_len;
    memcpy(body + body_len, mac, sizeof(mac));
    body_len += sizeof(mac);

    const size_t slice = 40;
    size_t sent = 0;
    bool first = true;
    size_t frames = 0;
    while(sent < body_len) {
        size_t chunk = body_len - sent < slice ? body_len - sent : slice;
        bool last = (sent + chunk) >= body_len;
        // ISO 7816 wrap: 90 <ins> 00 00 Lc <native payload> 00, ins = 3D then AF.
        uint8_t apdu[64];
        size_t apdu_len = 0;
        apdu[apdu_len++] = 0x90;
        apdu[apdu_len++] = first ? DFC_CMD_WRITE_DATA : DFC_CMD_ADDITIONAL_FRAME;
        apdu[apdu_len++] = 0x00;
        apdu[apdu_len++] = 0x00;
        apdu[apdu_len++] = (uint8_t)chunk;
        memcpy(apdu + apdu_len, body + sent, chunk);
        apdu_len += chunk;
        apdu[apdu_len++] = 0x00;

        uint8_t response[64];
        size_t response_len = 0;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc, apdu, apdu_len, response, sizeof(response), &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        munit_assert_size(response_len, >=, 2);
        munit_assert_uint8(response[response_len - 2], ==, 0x91);
        if(last)
            // Final frame: the whole secured command verifies, the write runs and
            // returns OK (plain or under the EV2 response MAC - either ends 91 00).
            munit_assert_uint8(response[response_len - 1], ==, DFC_STATUS_OK);
        else
            // Intermediate frames: the card asks for more.
            munit_assert_uint8(response[response_len - 1], ==, DFC_CMD_ADDITIONAL_FRAME);
        sent += chunk;
        first = false;
        frames++;
    }
    // The payload really did span several frames.
    munit_assert_size(frames, >, 1);

    // The session survives a data write, and the file now holds exactly what was
    // sent - proof every frame was joined and decrypted as one command.
    munit_assert_true(link.picc->emulator->ev2_session_active);
    DfcFile* file = dfc_credential_find_file_in_app(&link.credential, 0, file_chained);
    munit_assert_not_null(file);
    const uint8_t* stored = dfc_file_data(&link.credential, file);
    munit_assert_not_null(stored);
    munit_assert_memory_equal(sizeof(payload), stored, payload);

    // REGRESSION GUARD: a secured command sent AFTER the chained write must still
    // verify. On a live multi-application enrollment the ChangeKey right after the big chained
    // WriteData failed with 91 1E, which only happens if the chained-write path
    // leaves the EV2 session state (command counter / TI / keys) inconsistent with
    // the reader. The emulator advanced its counter to 1 for the chained write, so
    // the follow-up is built at counter 1 - exactly what a real reader uses next.
    munit_assert_uint16(link.picc->emulator->ev2_command_counter, ==, 1);
    link.session.ev2_command_counter = 1;

    // Mirror the live multi-application sequence that fails on hardware: the big chained
    // WriteData is immediately followed by a standard ChangeKey (0xC4) of the
    // authenticated key, built at counter 1. On hardware this C4 returns 91 1E
    // (command MAC mismatch) and tears down the session. If the emulator's
    // chained-write path leaves EV2 state consistent, the C4's MAC must verify
    // here (no integrity error) using the exact same MAC convention the reader
    // and emulator share.
    munit_assert_uint16(link.picc->emulator->ev2_command_counter, ==, 1);
    link.session.ev2_command_counter = 1;

    uint8_t newkey[16];
    for(size_t i = 0; i < sizeof(newkey); i++)
        newkey[i] = (uint8_t)(0x10 + i);
    uint8_t change_key_data[sizeof(newkey) + 1];
    memcpy(change_key_data, newkey, sizeof(newkey));
    change_key_data[sizeof(newkey)] = 0x42;
    uint8_t ck_ct[32];
    size_t ck_ct_len = 0;
    munit_assert_true(dfc_ev2_encrypt_data(
        link.session.ev2_encryption_key,
        DfcEv2DirectionCommand,
        link.session.ev2_command_counter,
        link.session.ev2_transaction_identifier,
        change_key_data,
        sizeof(change_key_data),
        ck_ct,
        sizeof(ck_ct),
        &ck_ct_len));
    uint8_t ck_sd[1 + sizeof(ck_ct)];
    size_t ck_sd_len = 0;
    ck_sd[ck_sd_len++] = 0x00; // key number 0 (the authenticated key)
    memcpy(ck_sd + ck_sd_len, ck_ct, ck_ct_len);
    ck_sd_len += ck_ct_len;
    uint8_t ck_mac[DFC_WIRE_MAC_LENGTH];
    munit_assert_true(dfc_ev2_mac(
        link.session.ev2_mac_key,
        DFC_CMD_CHANGE_KEY,
        link.session.ev2_command_counter,
        link.session.ev2_transaction_identifier,
        ck_sd,
        ck_sd_len,
        NULL,
        0,
        ck_mac));
    uint8_t ck_apdu[6 + sizeof(ck_sd) + sizeof(ck_mac)];
    size_t ck_apdu_len = 0;
    ck_apdu[ck_apdu_len++] = 0x90;
    ck_apdu[ck_apdu_len++] = DFC_CMD_CHANGE_KEY;
    ck_apdu[ck_apdu_len++] = 0x00;
    ck_apdu[ck_apdu_len++] = 0x00;
    ck_apdu[ck_apdu_len++] = (uint8_t)(ck_sd_len + sizeof(ck_mac));
    memcpy(ck_apdu + ck_apdu_len, ck_sd, ck_sd_len);
    ck_apdu_len += ck_sd_len;
    memcpy(ck_apdu + ck_apdu_len, ck_mac, sizeof(ck_mac));
    ck_apdu_len += sizeof(ck_mac);
    ck_apdu[ck_apdu_len++] = 0x00;

    uint8_t ck_resp[64];
    size_t ck_resp_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, ck_apdu, ck_apdu_len, ck_resp, sizeof(ck_resp), &ck_resp_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(ck_resp_len, >=, 2);
    munit_assert_uint8(ck_resp[ck_resp_len - 2], ==, 0x91);
    munit_assert_uint8(ck_resp[ck_resp_len - 1], ==, DFC_STATUS_OK);
    munit_assert_memory_equal(
        sizeof(newkey),
        dfc_credential_key_const(&link.credential, &link.credential.apps[0], 0),
        newkey);
    munit_assert_uint8(link.credential.apps[0].key_versions[0], ==, 0x42);

    link_close(&link);
    return MUNIT_OK;
}

static uint8_t
    send_ev2_chained_write_first_frame(Link* link, uint8_t file_number, uint32_t length) {
    uint8_t apdu[48] = {
        0x90,
        DFC_CMD_WRITE_DATA,
        0x00,
        0x00,
        32,
        file_number,
        0x00,
        0x00,
        0x00,
        (uint8_t)length,
        (uint8_t)(length >> 8),
        (uint8_t)(length >> 16),
    };
    size_t apdu_len = 5 + apdu[4];
    apdu[apdu_len++] = 0x00;
    uint8_t response[64];
    size_t response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link->picc, apdu, apdu_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(response_len, >=, 2);
    munit_assert_uint8(response[response_len - 2], ==, 0x91);
    return response[response_len - 1];
}

static MunitResult
    test_ev2_chained_standard_write_disable(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    add_data_file(&link.credential, 0, 9, DFC_COMM_ENCIPHERED, 250);
    add_data_file(&link.credential, 0, 10, DFC_COMM_ENCIPHERED, 250);
    add_data_file(&link.credential, 0, 11, DFC_COMM_PLAIN, 250);
    DfcFile* backup = dfc_credential_find_file_in_app(&link.credential, 0, 10);
    munit_assert_not_null(backup);
    backup->type = DFC_FILE_TYPE_BACKUP_DATA;
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

    DfcApplication* app = &link.credential.apps[link.picc->emulator->selected_app_index];
    const uint8_t disable_chained_write[] = {0x00, DFC_SM_DISABLE_EV2_CHAINED_WRITE};
    DfcCommand config;
    DfcReaderExchange config_exchange;
    munit_assert_int(
        dfc_command_set_configuration(
            &config, 0x04, disable_chained_write, sizeof(disable_chained_write)),
        ==,
        DfcCommandOk);
    munit_assert_int(
        link_send(&link, &config, DFC_COMM_ENCIPHERED, &config_exchange), ==, DfcReaderOk);
    munit_assert_true(app->has_sm_disable);
    munit_assert_uint8(app->sm_disable, ==, DFC_SM_DISABLE_EV2_CHAINED_WRITE);
    const uint8_t clear_disable_mask[] = {0x00, 0x00};
    munit_assert_int(
        dfc_command_set_configuration(
            &config, 0x04, clear_disable_mask, sizeof(clear_disable_mask)),
        ==,
        DfcCommandOk);
    munit_assert_int(
        link_send(&link, &config, DFC_COMM_ENCIPHERED, &config_exchange), ==, DfcReaderOk);
    munit_assert_uint8(app->sm_disable, ==, DFC_SM_DISABLE_EV2_CHAINED_WRITE);

    // Exercise the persisted setting in a new secure session, rather than
    // relying on the session that installed it.
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

    uint8_t short_payload[16];
    for(size_t i = 0; i < sizeof(short_payload); i++)
        short_payload[i] = (uint8_t)(0xA0 + i);
    DfcReaderExchange exchange;
    munit_assert_int(
        dfc_reader_write_data_begin(
            &exchange,
            &link.session,
            link.framing,
            9,
            0,
            short_payload,
            sizeof(short_payload),
            DFC_COMM_ENCIPHERED),
        ==,
        DfcReaderOk);
    munit_assert_int(link_run(&link, &exchange), ==, DfcReaderOk);
    DfcFile* standard = dfc_credential_find_file_in_app(&link.credential, 0, 9);
    munit_assert_not_null(standard);
    munit_assert_memory_equal(
        sizeof(short_payload), dfc_file_data(&link.credential, standard), short_payload);

    // The setting is deliberately narrow: BackupData and Plain StandardData
    // still start a chain, while a protected StandardData chain is refused.
    munit_assert_uint8(
        send_ev2_chained_write_first_frame(&link, 10, 200), ==, DFC_CMD_ADDITIONAL_FRAME);
    dfc_emulator_discard_command_chain(link.picc->emulator);
    munit_assert_uint8(
        send_ev2_chained_write_first_frame(&link, 11, 200), ==, DFC_CMD_ADDITIONAL_FRAME);
    dfc_emulator_discard_command_chain(link.picc->emulator);
    munit_assert_uint8(
        send_ev2_chained_write_first_frame(&link, 9, 200), ==, DFC_STATUS_PERMISSION_DENIED);
    munit_assert_false(link.picc->emulator->command_chain_active);
    munit_assert_false(link.picc->emulator->ev2_session_active);
    link_close(&link);

    // PICC-scoped policy still applies while an application is selected and
    // covers MAC mode as well as Full mode.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    add_data_file(&link.credential, 0, 9, DFC_COMM_MAC, 250);
    link.credential.picc_has_sm_disable = true;
    link.credential.picc_sm_disable = DFC_SM_DISABLE_EV2_CHAINED_WRITE;
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    munit_assert_uint8(
        send_ev2_chained_write_first_frame(&link, 9, 200), ==, DFC_STATUS_PERMISSION_DENIED);
    munit_assert_false(link.picc->emulator->command_chain_active);
    munit_assert_false(link.picc->emulator->ev2_session_active);
    link_close(&link);
    return MUNIT_OK;
}
#endif

static MunitResult test_streamed_secure_write(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    add_data_file(&link.credential, 0, 7, DFC_COMM_ENCIPHERED, 300);
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);

    uint8_t written[300];
    for(size_t i = 0; i < sizeof(written); i++)
        written[i] = (uint8_t)(i ^ 0xA5);
    DfcReaderExchange ex;
    munit_assert_int(
        dfc_reader_write_data_begin(
            &ex, &link.session, link.framing, 7, 0, written, sizeof(written), DFC_COMM_ENCIPHERED),
        ==,
        DfcReaderOk);
    munit_assert_int(link_run(&link, &ex), ==, DfcReaderOk);
    DfcFile* file = dfc_credential_find_file_in_app(&link.credential, 0, 7);
    munit_assert_not_null(file);
    munit_assert_memory_equal(sizeof(written), dfc_file_data(&link.credential, file), written);
    for(size_t i = 0; i < sizeof(link.picc->emulator->pending_chain); i++)
        munit_assert_uint8(link.picc->emulator->pending_chain[i], ==, 0);

    uint8_t mismatched_header[8] = {DFC_CMD_WRITE_DATA, 7, 0, 0, 0, 16, 0, 0};
    uint8_t mismatched_clear[17];
    memset(mismatched_clear, 0xC7, sizeof(mismatched_clear));
    uint8_t mismatched_wrapped[48];
    size_t mismatched_wrapped_len = dfc_secure_messaging_wrap(
        &link.session.sm,
        DFC_COMM_ENCIPHERED,
        mismatched_header,
        sizeof(mismatched_header),
        mismatched_clear,
        sizeof(mismatched_clear),
        mismatched_wrapped,
        sizeof(mismatched_wrapped));
    munit_assert_size(mismatched_wrapped_len, >, 0);
    uint8_t apdu[5 + 7 + sizeof(mismatched_wrapped) + 1] = {0x90, DFC_CMD_WRITE_DATA, 0, 0};
    apdu[4] = (uint8_t)(7 + mismatched_wrapped_len);
    memcpy(apdu + 5, mismatched_header + 1, 7);
    memcpy(apdu + 12, mismatched_wrapped, mismatched_wrapped_len);
    uint8_t response[64];
    size_t response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, apdu, 13 + mismatched_wrapped_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_uint8(response[response_len - 2], ==, 0x91);
    munit_assert_uint8(response[response_len - 1], ==, DFC_STATUS_BOUNDARY_ERROR);
    for(size_t i = 0; i < sizeof(link.picc->emulator->pending_chain); i++)
        munit_assert_uint8(link.picc->emulator->pending_chain[i], ==, 0);

    link_close(&link);
    return MUNIT_OK;
}

// Deletes an application from the card level. `damage` alters one bit of the card's answer.
static DfcReaderStatus delete_from_picc(Link* link, const uint8_t aid[3], bool damage) {
    const uint8_t wire_aid[3] = {aid[2], aid[1], aid[0]};
    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(dfc_command_delete_application(&command, wire_aid), ==, DfcCommandOk);
    if(!damage) return link_send(link, &command, DFC_COMM_PLAIN, &ex);
    const DfcReaderOptions options = {.comm_mode = DFC_COMM_PLAIN};
    munit_assert_int(
        dfc_reader_exchange_begin(&ex, &link->session, link->framing, &command, &options),
        ==,
        DfcReaderOk);
    uint8_t request[DFC_COMMAND_MAX_APDU];
    uint8_t response[64];
    size_t request_len = 0;
    size_t response_len = 0;
    munit_assert_int(
        dfc_reader_step(&ex, NULL, 0, request, sizeof(request), &request_len),
        ==,
        DfcReaderPending);
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link->picc, request, request_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(response_len, >, 2);
    response[0] ^= 1;
    return dfc_reader_step(&ex, response, response_len, request, sizeof(request), &request_len);
}

// The answer to DeleteApplication carries a MAC although the session ends with it, except on
// an EV1, which stays logged in (hardware_genuine_ev1_2k_*, hardware_physical_ev3_8k_*).
static MunitResult test_delete_application_answer(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        DfcGeneration generation;
        bool keeps_session;
    } cards[] = {{DfcGenerationEv1, true}, {DfcGenerationEv2, false}, {DfcGenerationEv3, false}};
    const uint8_t picc[3] = {0};
    const uint8_t zero_key[16] = {0};
    for(size_t i = 0; i < sizeof(cards) / sizeof(cards[0]); i++) {
        for(size_t damage = 0; damage < 2; damage++) {
            static Link link;
            link_open(&link, cards[i].generation, DfcReaderFramingIso7816);
            link.session.card.keeps_session_after_delete = cards[i].keeps_session;
            select_app(&link, picc);
            munit_assert_int(
                authenticate(&link, DFC_CMD_AUTHENTICATE_ISO, 0, zero_key, sizeof(zero_key)),
                ==,
                DfcReaderOk);
            const DfcReaderStatus status = delete_from_picc(&link, AID_AES, damage != 0);
            munit_assert_int(status, ==, damage ? DfcReaderIntegrityError : DfcReaderOk);
            munit_assert_int(
                dfc_reader_session_is_authenticated(&link.session),
                ==,
                !damage && cards[i].keeps_session);
            munit_assert_true(link.session.selected_application_is_picc);
            munit_assert_int(
                link.session.card.keeps_session_after_delete, ==, cards[i].keeps_session);
            // The kept session still works, in step with the card.
            if(!damage && cards[i].keeps_session) {
                DfcCommand command;
                DfcReaderExchange ex;
                munit_assert_int(dfc_command_get_application_ids(&command), ==, DfcCommandOk);
                munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
            }
            link_close(&link);
        }
    }
    return MUNIT_OK;
}

static MunitResult test_streamed_secure_record(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    DfcFile* file = dfc_credential_create_file(&link.credential, 0, 7);
    munit_assert_not_null(file);
    file->type = DFC_FILE_TYPE_LINEAR_RECORD;
    file->comm_settings = DFC_COMM_ENCIPHERED;
    file->access_rights = 0x0000;
    file->state.record.size = 300;
    file->state.record.max_records = 2;
    munit_assert_true(dfc_file_resize(&link.credential, file, 600));
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);

    uint8_t written[300];
    for(size_t i = 0; i < sizeof(written); i++)
        written[i] = (uint8_t)(i ^ 0x5A);
    DfcReaderExchange ex;
    munit_assert_int(
        dfc_reader_write_record_begin(
            &ex, &link.session, link.framing, 7, 0, written, sizeof(written), DFC_COMM_ENCIPHERED),
        ==,
        DfcReaderOk);
    munit_assert_int(link_run(&link, &ex), ==, DfcReaderOk);
    munit_assert_uint32(file->state.record.count, ==, 1);
    munit_assert_memory_equal(sizeof(written), dfc_file_data(&link.credential, file), written);

    DfcCommand command;
    munit_assert_int(dfc_command_commit_transaction(&command), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);

    uint8_t updated[300];
    for(size_t i = 0; i < sizeof(updated); i++)
        updated[i] = (uint8_t)(i ^ 0xC3);
    munit_assert_int(
        dfc_reader_update_record_begin(
            &ex,
            &link.session,
            link.framing,
            7,
            0,
            0,
            updated,
            sizeof(updated),
            DFC_COMM_ENCIPHERED),
        ==,
        DfcReaderOk);
    munit_assert_int(link_run(&link, &ex), ==, DfcReaderOk);
    munit_assert_int(dfc_command_commit_transaction(&command), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);

    munit_assert_int(dfc_command_read_records(&command, 7, 0, 1, false), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_ENCIPHERED, &ex), ==, DfcReaderOk);
    size_t read_len = 0;
    const uint8_t* read_data = dfc_reader_result_data(&ex, &read_len);
    munit_assert_size(read_len, ==, sizeof(updated));
    munit_assert_memory_equal(read_len, read_data, updated);
    link_close(&link);
    return MUNIT_OK;
}

static void read_file(Link* link, uint8_t number, uint8_t comm, uint32_t offset, uint32_t length) {
    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(dfc_command_read_data(&command, number, offset, length), ==, DfcCommandOk);
    DfcReaderStatus st = link_send(link, &command, comm, &ex);
    if(st != DfcReaderOk) {
        munit_logf(
            MUNIT_LOG_WARNING,
            "read %02X: %s, status %02X",
            number,
            dfc_reader_status_name(st),
            dfc_reader_result_status(&ex));
    }
    munit_assert_int(st, ==, DfcReaderOk);
    size_t len = 0;
    const uint8_t* data = dfc_reader_result_data(&ex, &len);
    munit_assert_size(len, ==, length);
    assert_file_bytes(data, len, number, offset);
}

#if DFC_ENABLE_EV2_SECURE_MESSAGING
static MunitResult
    test_nonfirst_login_follows_the_card(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    for(size_t resets = 0; resets < 2; resets++) {
        static Link link;
        link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
        link.credential.card.ev2_nonfirst_resets_command_counter = resets != 0;
        link.session.card.nonfirst_resets_command_counter = resets != 0;
        select_app(&link, AID_AES);
        munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
        read_file(&link, FileMac, DFC_COMM_MAC, 0, 8);
        munit_assert_uint16(link.session.ev2_command_counter, ==, 1);
        munit_assert_int(authenticate_ev2(&link, false, 0, AES_KEY_0), ==, DfcReaderOk);
        munit_assert_uint16(link.session.ev2_command_counter, ==, resets ? 0 : 1);
        munit_assert_int(link.session.card.nonfirst_resets_command_counter, ==, resets != 0);
        read_file(&link, FileMac, DFC_COMM_MAC, 0, 8);
        link_close(&link);
    }
    return MUNIT_OK;
}
#endif

static void write_then_read(Link* link, uint8_t number, uint8_t comm) {
    const uint8_t payload[] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02};
    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(
        dfc_command_write_data(&command, number, 4, payload, sizeof(payload)), ==, DfcCommandOk);
    DfcReaderStatus st = link_send(link, &command, comm, &ex);
    if(st != DfcReaderOk) {
        munit_logf(
            MUNIT_LOG_WARNING,
            "write %02X: %s, status %02X",
            number,
            dfc_reader_status_name(st),
            dfc_reader_result_status(&ex));
    }
    munit_assert_int(st, ==, DfcReaderOk);
    munit_assert_true(dfc_reader_session_is_authenticated(&link->session));

    munit_assert_int(
        dfc_command_read_data(&command, number, 4, sizeof(payload)), ==, DfcCommandOk);
    munit_assert_int(link_send(link, &command, comm, &ex), ==, DfcReaderOk);
    size_t len = 0;
    const uint8_t* data = dfc_reader_result_data(&ex, &len);
    munit_assert_size(len, ==, sizeof(payload));
    munit_assert_memory_equal(len, data, payload);
}

static int32_t get_value(Link* link, uint8_t number, uint8_t comm) {
    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(dfc_command_get_value(&command, number), ==, DfcCommandOk);
    DfcReaderStatus st = link_send(link, &command, comm, &ex);
    if(st != DfcReaderOk) {
        munit_logf(
            MUNIT_LOG_WARNING,
            "get value %02X: %s, status %02X",
            number,
            dfc_reader_status_name(st),
            dfc_reader_result_status(&ex));
    }
    munit_assert_int(st, ==, DfcReaderOk);
    size_t len = 0;
    const uint8_t* data = dfc_reader_result_data(&ex, &len);
    munit_assert_size(len, ==, 4);
    return (int32_t)((uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) |
                     ((uint32_t)data[3] << 24));
}

static void credit_and_commit(Link* link, uint8_t number, uint8_t comm) {
    int32_t before = get_value(link, number, comm);
    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(dfc_command_credit(&command, number, 25), ==, DfcCommandOk);
    DfcReaderStatus st = link_send(link, &command, comm, &ex);
    if(st != DfcReaderOk) {
        munit_logf(
            MUNIT_LOG_WARNING,
            "credit %02X: %s, status %02X",
            number,
            dfc_reader_status_name(st),
            dfc_reader_result_status(&ex));
    }
    munit_assert_int(st, ==, DfcReaderOk);
    munit_assert_int(dfc_command_commit_transaction(&command), ==, DfcCommandOk);
    munit_assert_int(link_send(link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_int(get_value(link, number, comm), ==, before + 25);
}

static void exercise_files(Link* link) {
    read_file(link, FilePlain, DFC_COMM_PLAIN, 0, 32);
    read_file(link, FileMac, DFC_COMM_MAC, 2, 20);
    read_file(link, FileFull, DFC_COMM_ENCIPHERED, 0, 32);
    write_then_read(link, FilePlain, DFC_COMM_PLAIN);
    write_then_read(link, FileMac, DFC_COMM_MAC);
    write_then_read(link, FileFull, DFC_COMM_ENCIPHERED);
    credit_and_commit(link, FileValueMac, DFC_COMM_MAC);
    credit_and_commit(link, FileValueFull, DFC_COMM_ENCIPHERED);
    munit_assert_true(dfc_reader_session_is_authenticated(&link->session));
}

static MunitResult
    test_internal_response_overflow_is_terminal(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;

    DfcCommand command;
    {
        static Link link;
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        munit_assert_int(dfc_command_get_version(&command), ==, DfcCommandOk);
        assert_internal_response_overflow_is_terminal(&link, &command, DFC_COMM_PLAIN);
        link_close(&link);
    }
    {
        static Link link;
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        select_app(&link, AID_AES);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
            ==,
            DfcReaderOk);
        munit_assert_int(dfc_command_get_version(&command), ==, DfcCommandOk);
        assert_internal_response_overflow_is_terminal(&link, &command, DFC_COMM_PLAIN);
        munit_assert_int(dfc_command_read_data(&command, FileFull, 0, 1), ==, DfcCommandOk);
        assert_internal_response_overflow_is_terminal(&link, &command, DFC_COMM_ENCIPHERED);
        link_close(&link);
    }
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    {
        static Link link;
        link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
        select_app(&link, AID_AES);
        munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
        munit_assert_int(dfc_command_get_version(&command), ==, DfcCommandOk);
        assert_internal_response_overflow_is_terminal(&link, &command, DFC_COMM_MAC);
        munit_assert_int(dfc_command_read_data(&command, FileFull, 0, 1), ==, DfcCommandOk);
        assert_internal_response_overflow_is_terminal(&link, &command, DFC_COMM_ENCIPHERED);
        link_close(&link);
    }
#endif
    return MUNIT_OK;
}

static MunitResult test_aes_session(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, 16), ==, DfcReaderOk);
    munit_assert_uint8(link.session.auth_mode, ==, DFC_CMD_AUTHENTICATE_AES);
    exercise_files(&link);
    // A chained answer carries one CMAC over the whole of it.
    read_file(&link, FileLong, DFC_COMM_MAC, 0, LONG_FILE_SIZE);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_iso_session(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    select_app(&link, AID_ISO);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_ISO, 0, TDES_KEY_0, 16), ==, DfcReaderOk);
    exercise_files(&link);
    read_file(&link, FileLong, DFC_COMM_MAC, 0, LONG_FILE_SIZE);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult
    test_ev1_user_ats_uses_length_marker(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    select_app(&link, AID_ISO);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_ISO, 0, TDES_KEY_0, sizeof(TDES_KEY_0)),
        ==,
        DfcReaderOk);

    // hardware_physical_ev1_8k_user_ats_boundaries.vec requires the post-CRC
    // length marker. Four clear bytes make the difference observable: CRC32
    // fills one block, so the marker requires a second encrypted block.
    const uint8_t ats[] = {0x04, 0x75, 0x77, 0x81};
    DfcCommand command;
    munit_assert_int(
        dfc_command_set_configuration(&command, 0x02, ats, sizeof(ats)), ==, DfcCommandOk);
    DfcReaderExchange exchange;
    DfcReaderOptions options = {.comm_mode = DFC_COMM_ENCIPHERED};
    munit_assert_int(
        dfc_reader_exchange_begin(
            &exchange, &link.session, DfcReaderFramingIso7816, &command, &options),
        ==,
        DfcReaderOk);
    uint8_t apdu[DFC_COMMAND_MAX_APDU];
    size_t apdu_len = 0;
    munit_assert_int(
        dfc_reader_step(&exchange, NULL, 0, apdu, sizeof(apdu), &apdu_len), ==, DfcReaderPending);
    munit_assert_size(apdu_len, ==, 23);
    munit_assert_uint8(apdu[4], ==, 17); // option byte plus two encrypted blocks

    link_close(&link);
    return MUNIT_OK;
}

#if DFC_ENABLE_ISO7816_AUTH
static MunitResult test_iso7816_mutual_authentication(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        const uint8_t* aid;
        const uint8_t* key;
        size_t key_len;
        uint8_t algorithm;
        size_t challenge_len;
    } cases[] = {
        {AID_ISO,
         TDES_KEY_0,
         sizeof(TDES_KEY_0),
         DFC_ISO7816_AUTH_ALGORITHM_2TDEA,
         DFC_ISO7816_AUTH_CHALLENGE_2TDEA},
        {AID_3K,
         TDES3_KEY_0,
         sizeof(TDES3_KEY_0),
         DFC_ISO7816_AUTH_ALGORITHM_3TDEA,
         DFC_ISO7816_AUTH_CHALLENGE_LONG},
        {AID_AES,
         AES_KEY_0,
         sizeof(AES_KEY_0),
         DFC_ISO7816_AUTH_ALGORITHM_AES,
         DFC_ISO7816_AUTH_CHALLENGE_LONG},
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        static Link link;
        link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
        select_app(&link, cases[i].aid);
        uint8_t first[DFC_ISO7816_AUTH_CHALLENGE_LONG];
        uint8_t second[DFC_ISO7816_AUTH_CHALLENGE_LONG];
        for(size_t j = 0; j < cases[i].challenge_len; j++) {
            first[j] = (uint8_t)(0xA0 + j);
            second[j] = (uint8_t)(0xB0 + j);
        }
        DfcReaderExchange ex;
        munit_assert_int(
            dfc_reader_authenticate_iso7816_begin(
                &ex,
                &link.session,
                DFC_ISO7816_AUTH_APP_REFERENCE,
                cases[i].key,
                cases[i].key_len,
                cases[i].algorithm,
                first,
                second,
                cases[i].challenge_len),
            ==,
            DfcReaderOk);
        munit_assert_int(link_run(&link, &ex), ==, DfcReaderOk);
        munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
        DfcCommand command;
        munit_assert_int(dfc_command_get_key_settings(&command), ==, DfcCommandOk);
        munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
        link_close(&link);
    }
    return MUNIT_OK;
}

typedef enum {
    IsoAuthExternalShort,
    IsoAuthExternalWrongReference,
    IsoAuthExternalWrongAlgorithm,
    IsoAuthExternalWrongCryptogram,
    IsoAuthExternalUnexpectedInternal,
    IsoAuthInternalShort,
    IsoAuthInternalWrongReference,
    IsoAuthInternalWrongAlgorithm,
    IsoAuthInternalUnexpectedExternal,
    IsoAuthInternalUnrelatedCommand,
} IsoAuthRejectedTransition;

static void iso7816_authenticate_begin(
    Link* link,
    DfcReaderExchange* exchange,
    uint8_t* command,
    size_t* command_len) {
    static const uint8_t random_a[DFC_ISO7816_AUTH_CHALLENGE_LONG] = {0xA1};
    static const uint8_t random_second[DFC_ISO7816_AUTH_CHALLENGE_LONG] = {0xB2};
    munit_assert_int(
        dfc_reader_authenticate_iso7816_begin(
            exchange,
            &link->session,
            DFC_ISO7816_AUTH_APP_REFERENCE,
            AES_KEY_0,
            sizeof(AES_KEY_0),
            DFC_ISO7816_AUTH_ALGORITHM_AES,
            random_a,
            random_second,
            sizeof(random_a)),
        ==,
        DfcReaderOk);
    munit_assert_int(
        dfc_reader_step(exchange, NULL, 0, command, DFC_COMMAND_MAX_APDU, command_len),
        ==,
        DfcReaderPending);
}

static void iso7816_advance_authentication(
    Link* link,
    DfcReaderExchange* exchange,
    uint8_t* command,
    size_t* command_len,
    uint8_t* response,
    size_t* response_len) {
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link->picc, command, *command_len, response, 64, response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_int(
        dfc_reader_step(
            exchange, response, *response_len, command, DFC_COMMAND_MAX_APDU, command_len),
        ==,
        DfcReaderPending);
}

static void assert_iso7816_authentication_restarts(Link* link) {
    static const uint8_t random_a[DFC_ISO7816_AUTH_CHALLENGE_LONG] = {0xA1};
    static const uint8_t random_second[DFC_ISO7816_AUTH_CHALLENGE_LONG] = {0xB2};
    DfcReaderExchange fresh;
    munit_assert_int(
        dfc_reader_authenticate_iso7816_begin(
            &fresh,
            &link->session,
            DFC_ISO7816_AUTH_APP_REFERENCE,
            AES_KEY_0,
            sizeof(AES_KEY_0),
            DFC_ISO7816_AUTH_ALGORITHM_AES,
            random_a,
            random_second,
            sizeof(random_a)),
        ==,
        DfcReaderOk);
    munit_assert_int(link_run(link, &fresh), ==, DfcReaderOk);
}

static MunitResult
    test_iso7816_rejected_authentication_transitions(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const IsoAuthRejectedTransition cases[] = {
        IsoAuthExternalShort,
        IsoAuthExternalWrongReference,
        IsoAuthExternalWrongAlgorithm,
        IsoAuthExternalWrongCryptogram,
        IsoAuthExternalUnexpectedInternal,
        IsoAuthInternalShort,
        IsoAuthInternalWrongReference,
        IsoAuthInternalWrongAlgorithm,
        IsoAuthInternalUnexpectedExternal,
        IsoAuthInternalUnrelatedCommand,
    };
    static Link link;

    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
        select_app(&link, AID_AES);

        DfcReaderExchange exchange;
        uint8_t command[DFC_COMMAND_MAX_APDU];
        uint8_t valid_command[DFC_COMMAND_MAX_APDU];
        uint8_t response[64];
        size_t command_len = 0;
        size_t response_len = 0;
        iso7816_authenticate_begin(&link, &exchange, command, &command_len);
        iso7816_advance_authentication(
            &link, &exchange, command, &command_len, response, &response_len);

        bool internal = cases[i] >= IsoAuthInternalShort;
        if(internal) {
            iso7816_advance_authentication(
                &link, &exchange, command, &command_len, response, &response_len);
        }
        memcpy(valid_command, command, command_len);
        size_t valid_command_len = command_len;

        switch(cases[i]) {
        case IsoAuthExternalShort:
        case IsoAuthInternalShort:
            command_len--;
            break;
        case IsoAuthExternalWrongReference:
        case IsoAuthInternalWrongReference:
            command[3] ^= 1;
            break;
        case IsoAuthExternalWrongAlgorithm:
        case IsoAuthInternalWrongAlgorithm:
            command[2] = DFC_ISO7816_AUTH_ALGORITHM_2TDEA;
            break;
        case IsoAuthExternalWrongCryptogram:
            command[5] ^= 1;
            break;
        case IsoAuthExternalUnexpectedInternal:
            command[1] = DFC_ISO7816_INS_INTERNAL_AUTHENTICATE;
            break;
        case IsoAuthInternalUnexpectedExternal:
            command[1] = DFC_ISO7816_INS_EXTERNAL_AUTHENTICATE;
            break;
        case IsoAuthInternalUnrelatedCommand: {
            static const uint8_t unrelated[] = {0x90, DFC_CMD_GET_KEY_SETTINGS, 0, 0, 0};
            memcpy(command, unrelated, sizeof(unrelated));
            command_len = sizeof(unrelated);
            break;
        }
        }

        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc, command, command_len, response, sizeof(response), &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        if(cases[i] == IsoAuthInternalUnrelatedCommand) {
            munit_assert_size(response_len, >=, DFC_ISO7816_STATUS_WORD_LENGTH);
            munit_assert_uint8(response[response_len - 2], ==, 0x91);
            munit_assert_uint8(response[response_len - 1], ==, DFC_STATUS_COMMAND_ABORTED);
        } else if(cases[i] == IsoAuthInternalWrongReference) {
            munit_assert_size(response_len, ==, DFC_ISO7816_STATUS_WORD_LENGTH);
            munit_assert_uint8(response[0], ==, DFC_ISO7816_SW_WRONG_PARAMETERS_HI);
            munit_assert_uint8(response[1], ==, DFC_ISO7816_SW_WRONG_PARAMETERS_LO);
        } else if(cases[i] == IsoAuthExternalShort) {
            munit_assert_size(response_len, ==, DFC_ISO7816_STATUS_WORD_LENGTH);
            munit_assert_uint8(response[0], ==, DFC_ISO7816_SW_WRONG_LENGTH_HI);
            munit_assert_uint8(response[1], ==, DFC_ISO7816_SW_WRONG_LENGTH_LO);
        } else if(cases[i] == IsoAuthInternalShort) {
            munit_assert_size(response_len, ==, DFC_ISO7816_STATUS_WORD_LENGTH);
            munit_assert_uint8(response[0], ==, DFC_ISO7816_SW_WRONG_LE_HI);
            munit_assert_uint8(response[1], ==, DFC_ISO7816_SW_WRONG_LE_LO);
        } else if(
            cases[i] == IsoAuthExternalUnexpectedInternal ||
            cases[i] == IsoAuthInternalUnexpectedExternal) {
            munit_assert_size(response_len, ==, DFC_ISO7816_STATUS_WORD_LENGTH);
            munit_assert_uint8(response[0], ==, DFC_ISO7816_SW_INSTRUCTION_HI);
            munit_assert_uint8(response[1], ==, DFC_ISO7816_SW_INSTRUCTION_LO);
        } else {
            munit_assert_size(response_len, ==, DFC_ISO7816_STATUS_WORD_LENGTH);
            munit_assert_uint8(response[0], ==, DFC_ISO7816_SW_SECURITY_HI);
            munit_assert_uint8(response[1], ==, DFC_ISO7816_SW_SECURITY_LO);
        }

        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                valid_command,
                valid_command_len,
                response,
                sizeof(response),
                &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        munit_assert_size(response_len, ==, DFC_ISO7816_STATUS_WORD_LENGTH);
        munit_assert_uint8(response[0], ==, DFC_ISO7816_SW_INSTRUCTION_HI);
        munit_assert_uint8(response[1], ==, DFC_ISO7816_SW_INSTRUCTION_LO);

        assert_iso7816_authentication_restarts(&link);
        link_close(&link);
    }

    // An unexpected command cannot abort a pending handshake until its status
    // word can be delivered.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    DfcReaderExchange capacity_exchange;
    uint8_t capacity_command[DFC_COMMAND_MAX_APDU];
    uint8_t capacity_response[64];
    size_t capacity_command_len = 0;
    size_t capacity_response_len = 0;
    iso7816_authenticate_begin(&link, &capacity_exchange, capacity_command, &capacity_command_len);
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            capacity_command,
            capacity_command_len,
            capacity_response,
            sizeof(capacity_response),
            &capacity_response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_uint8(link.picc->emulator->iso_auth_phase, ==, 1);
    const uint8_t select_parent[] = {
        DFC_ISO7816_CLA_STANDARD, DFC_ISO7816_INS_SELECT, DFC_ISO7816_SELECT_PARENT, 0, 0};
    DfcVirtualPiccSession capacity_session_before = *link.picc;
    DfcEmulator capacity_emulator_before = *link.picc->emulator;
    for(size_t capacity = 0; capacity < DFC_ISO7816_STATUS_WORD_LENGTH; capacity++) {
        capacity_response_len = SIZE_MAX;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                select_parent,
                sizeof(select_parent),
                capacity_response,
                capacity,
                &capacity_response_len),
            ==,
            DfcVirtualPiccStatusBufferTooSmall);
        munit_assert_size(capacity_response_len, ==, 0);
        munit_assert_memory_equal(
            sizeof(capacity_session_before), &capacity_session_before, link.picc);
        munit_assert_memory_equal(
            sizeof(capacity_emulator_before), &capacity_emulator_before, link.picc->emulator);
    }
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            select_parent,
            sizeof(select_parent),
            capacity_response,
            DFC_ISO7816_STATUS_WORD_LENGTH,
            &capacity_response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_uint8(link.picc->emulator->iso_auth_phase, ==, 0);
    link_close(&link);

    // A malformed final authentication step likewise remains retryable when
    // the caller supplies no room for its error status.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    iso7816_authenticate_begin(&link, &capacity_exchange, capacity_command, &capacity_command_len);
    iso7816_advance_authentication(
        &link,
        &capacity_exchange,
        capacity_command,
        &capacity_command_len,
        capacity_response,
        &capacity_response_len);
    iso7816_advance_authentication(
        &link,
        &capacity_exchange,
        capacity_command,
        &capacity_command_len,
        capacity_response,
        &capacity_response_len);
    munit_assert_uint8(link.picc->emulator->iso_auth_phase, ==, 2);
    capacity_session_before = *link.picc;
    capacity_emulator_before = *link.picc->emulator;
    for(size_t capacity = 0; capacity < DFC_ISO7816_STATUS_WORD_LENGTH; capacity++) {
        capacity_response_len = SIZE_MAX;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                capacity_command,
                capacity_command_len - 1,
                capacity_response,
                capacity,
                &capacity_response_len),
            ==,
            DfcVirtualPiccStatusBufferTooSmall);
        munit_assert_size(capacity_response_len, ==, 0);
        munit_assert_memory_equal(
            sizeof(capacity_session_before), &capacity_session_before, link.picc);
        munit_assert_memory_equal(
            sizeof(capacity_emulator_before), &capacity_emulator_before, link.picc->emulator);
    }
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            capacity_command,
            capacity_command_len - 1,
            capacity_response,
            DFC_ISO7816_STATUS_WORD_LENGTH,
            &capacity_response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_memory_equal(
        DFC_ISO7816_STATUS_WORD_LENGTH,
        capacity_response,
        ((uint8_t[]){DFC_ISO7816_SW_WRONG_LE_HI, DFC_ISO7816_SW_WRONG_LE_LO}));
    munit_assert_uint8(link.picc->emulator->iso_auth_phase, ==, 0);
    link_close(&link);

    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    DfcReaderExchange exchange;
    uint8_t command[DFC_COMMAND_MAX_APDU];
    uint8_t response[64];
    uint8_t short_random[DFC_ISO7816_AUTH_CHALLENGE_LONG - 1] = {0};
    size_t command_len = 0;
    size_t response_len = 0;
    iso7816_authenticate_begin(&link, &exchange, command, &command_len);
    iso7816_advance_authentication(
        &link, &exchange, command, &command_len, response, &response_len);
    iso7816_advance_authentication(
        &link, &exchange, command, &command_len, response, &response_len);
    DfcEmulator before_capacity = *link.picc->emulator;
    size_t required_capacity =
        DFC_ISO7816_AUTH_CHALLENGE_LONG * 2 + DFC_ISO7816_STATUS_WORD_LENGTH;
    response_len = SIZE_MAX;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, command, command_len, response, required_capacity - 1, &response_len),
        ==,
        DfcVirtualPiccStatusBufferTooSmall);
    munit_assert_size(response_len, ==, 0);
    assert_emulator_unchanged(&before_capacity, &link);
    DfcEmulator before = *link.picc->emulator;
    dfc_host_set_random_buffer(short_random, sizeof(short_random));
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, command, command_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusProtocolError);
    munit_assert_size(response_len, ==, 0);
    assert_emulator_unchanged(&before, &link);
    dfc_host_clear_random_buffer();
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, command, command_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_int(
        dfc_reader_step(&exchange, response, response_len, command, sizeof(command), &command_len),
        ==,
        DfcReaderOk);
    link_close(&link);
    return MUNIT_OK;
}
#endif

static MunitResult
    test_virtual_picc_output_capacity_retries(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    uint8_t response[64];
    size_t response_len = 0;
    const uint16_t ACCESS_FREE = 0xEEEE;

    // A native mutation whose response does not fit is executed once. Retrying
    // the same APDU retrieves that response instead of executing it again.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    link.credential.picc_key_settings_1 |= DFC_KS1_FREE_CREATE_DELETE;
    const uint8_t picc_aid[3] = {0};
    select_app(&link, picc_aid);
    const uint8_t create_application[] = {
        0x90, DFC_CMD_CREATE_APPLICATION, 0x00, 0x00, 0x05, 0x66, 0x55, 0x44, 0x0F, 0x81, 0x00};
    size_t app_count_before = link.credential.num_apps;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, create_application, sizeof(create_application), response, 1, &response_len),
        ==,
        DfcVirtualPiccStatusBufferTooSmall);
    munit_assert_size(response_len, ==, 0);
    munit_assert_size(link.credential.num_apps, ==, app_count_before + 1);
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, create_application, sizeof(create_application), response, 2, &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x91, DFC_STATUS_OK}));
    munit_assert_size(link.credential.num_apps, ==, app_count_before + 1);
    link_close(&link);

    // UPDATE BINARY does not write or dirty the credential until its status
    // word can be delivered.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    DfcFile* file = dfc_credential_find_file_in_app(&link.credential, 0, FilePlain);
    munit_assert_not_null(file);
    // This capacity-retry check exercises the mutation path without authentication.
    file->access_rights = ACCESS_FREE;
    link.picc->iso_file_selected = true;
    link.picc->iso_file_index = (size_t)(file - link.credential.files);
    uint8_t original[2];
    memcpy(original, dfc_file_data(&link.credential, file) + 1, sizeof(original));
    bool dirty_before = link.credential.dirty;
    const uint8_t update_binary[] = {
        DFC_ISO7816_CLA_STANDARD, DFC_ISO7816_INS_UPDATE_BINARY, 0x00, 0x01, 0x02, 0xA5, 0x5A};
    response_len = SIZE_MAX;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            update_binary,
            sizeof(update_binary),
            response,
            DFC_ISO7816_STATUS_WORD_LENGTH - 1,
            &response_len),
        ==,
        DfcVirtualPiccStatusBufferTooSmall);
    munit_assert_size(response_len, ==, 0);
    munit_assert_memory_equal(
        sizeof(original), dfc_file_data(&link.credential, file) + 1, original);
    munit_assert_int(link.credential.dirty, ==, dirty_before);
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            update_binary,
            sizeof(update_binary),
            response,
            DFC_ISO7816_STATUS_WORD_LENGTH,
            &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x90, 0x00}));
    munit_assert_memory_equal(
        2, dfc_file_data(&link.credential, file) + 1, ((uint8_t[]){0xA5, 0x5A}));
    link_close(&link);

#if DFC_ENABLE_SDM
    // READ BINARY must reject malformed requests and short output before SDM
    // renders, because rendering commits its counter and cache.
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    file = dfc_credential_find_file_in_app(&link.credential, 0, FileLong);
    munit_assert_not_null(file);
    file->access_rights = ACCESS_FREE;
    dfc_file_sdm_flag_set(file, DfcSdmFlagEnabled, true);
    dfc_file_sdm_flag_set(file, DfcSdmFlagPiccDataOffset, true);
    file->state.data.sdm.picc_data_offset = 0;
    file->state.data.sdm.options = DFC_SDM_UID_MIRROR_MASK | DFC_SDM_COUNTER_MIRROR_MASK;
    file->state.data.sdm_read_counter = 41;
    link.picc->iso_file_selected = true;
    link.picc->iso_file_index = (size_t)(file - link.credential.files);

    const uint8_t* cache_before = link.picc->emulator->sdm_read_cache;
    bool cache_valid_before = link.picc->emulator->sdm_read_cache_valid;
    uint32_t counter_before = file->state.data.sdm_read_counter;
    dirty_before = link.credential.dirty;
    const uint8_t read_binary[] = {
        DFC_ISO7816_CLA_STANDARD, DFC_ISO7816_INS_READ_BINARY, 0x00, 0x00, 0x10};
    const uint8_t read_binary_short[] = {
        DFC_ISO7816_CLA_STANDARD, DFC_ISO7816_INS_READ_BINARY, 0x00, 0x00};
    const uint8_t read_binary_long[] = {
        DFC_ISO7816_CLA_STANDARD, DFC_ISO7816_INS_READ_BINARY, 0x00, 0x00, 0x10, 0x00};
    const uint8_t read_binary_bad_range[] = {
        DFC_ISO7816_CLA_STANDARD, DFC_ISO7816_INS_READ_BINARY, 0x00, LONG_FILE_SIZE + 1, 0x01};
    const uint8_t read_binary_at_end[] = {
        DFC_ISO7816_CLA_STANDARD, DFC_ISO7816_INS_READ_BINARY, 0x00, LONG_FILE_SIZE, 0x01};

    const struct {
        const uint8_t* command;
        size_t command_len;
        size_t response_capacity;
        DfcVirtualPiccStatus expected;
    } rejected_reads[] = {
        {read_binary, sizeof(read_binary), 1, DfcVirtualPiccStatusBufferTooSmall},
        {read_binary_short, sizeof(read_binary_short), sizeof(response), DfcVirtualPiccStatusOk},
        {read_binary_long, sizeof(read_binary_long), sizeof(response), DfcVirtualPiccStatusOk},
        {read_binary_bad_range,
         sizeof(read_binary_bad_range),
         sizeof(response),
         DfcVirtualPiccStatusOk},
    };
    for(size_t i = 0; i < sizeof(rejected_reads) / sizeof(rejected_reads[0]); i++) {
        response_len = SIZE_MAX;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc,
                rejected_reads[i].command,
                rejected_reads[i].command_len,
                response,
                rejected_reads[i].response_capacity,
                &response_len),
            ==,
            rejected_reads[i].expected);
        munit_assert_uint32(file->state.data.sdm_read_counter, ==, counter_before);
        munit_assert_int(link.picc->emulator->sdm_read_cache_valid, ==, cache_valid_before);
        munit_assert_ptr_equal(link.picc->emulator->sdm_read_cache, cache_before);
        munit_assert_int(link.credential.dirty, ==, dirty_before);
        if(rejected_reads[i].command == read_binary_bad_range) {
            munit_assert_size(response_len, ==, DFC_ISO7816_STATUS_WORD_LENGTH);
            munit_assert_memory_equal(
                response_len,
                response,
                ((uint8_t[]){
                    DFC_ISO7816_SW_CONDITIONS_NOT_SATISFIED_HI,
                    DFC_ISO7816_SW_CONDITIONS_NOT_SATISFIED_LO}));
        }
    }

    // Measured on a genuine EV3: an offset equal to the file size is refused
    // with 6985, so it renders nothing and consumes no read count.
    response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc,
            read_binary_at_end,
            sizeof(read_binary_at_end),
            response,
            sizeof(response),
            &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(response_len, ==, DFC_ISO7816_STATUS_WORD_LENGTH);
    munit_assert_memory_equal(
        response_len,
        response,
        ((uint8_t[]){
            DFC_ISO7816_SW_CONDITIONS_NOT_SATISFIED_HI,
            DFC_ISO7816_SW_CONDITIONS_NOT_SATISFIED_LO}));
    munit_assert_uint32(file->state.data.sdm_read_counter, ==, counter_before);
    munit_assert_int(link.picc->emulator->sdm_read_cache_valid, ==, cache_valid_before);

    // Free read access keeps this ISO response plain, so its length is the
    // requested body plus the status word, without a secure-messaging MAC.
    response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, read_binary, sizeof(read_binary), response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(response_len, ==, 0x10 + DFC_ISO7816_STATUS_WORD_LENGTH);
    munit_assert_uint32(file->state.data.sdm_read_counter, ==, counter_before + 1);
    munit_assert_true(link.picc->emulator->sdm_read_cache_valid);
    link_close(&link);
#endif
    return MUNIT_OK;
}

static MunitResult test_3k3des_session(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    select_app(&link, AID_3K);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_ISO, 0, TDES3_KEY_0, 24), ==, DfcReaderOk);
    munit_assert_size(link.session.sm.session_key_len, ==, 24);
    exercise_files(&link);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_d40_session(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    select_app(&link, AID_D40);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, 16), ==, DfcReaderOk);
    munit_assert_uint8(link.session.auth_mode, ==, DFC_CMD_AUTHENTICATE_LEGACY);
    exercise_files(&link);
    DfcApplication* app = dfc_credential_find_application(&link.credential, AID_D40);
    munit_assert_not_null(app);
    size_t app_index = dfc_credential_application_index(&link.credential, app);
    DfcFile* long_file = dfc_credential_find_file_in_app(&link.credential, app_index, FileLong);
    munit_assert_not_null(long_file);
    munit_assert_true(dfc_file_resize(&link.credential, long_file, D40_LONG_READ_SIZE));
    uint8_t* long_bytes = dfc_file_data(&link.credential, long_file);
    for(size_t index = 0; index < D40_LONG_READ_SIZE; index++) {
        long_bytes[index] = (uint8_t)(FileLong * 0x10 + index);
    }
    read_file(&link, FileLong, DFC_COMM_MAC, 0, D40_LONG_READ_SIZE);
    link_close(&link);
    return MUNIT_OK;
}

static DfcReaderStatus finish_d40_mac_command_response(
    Link* link,
    const DfcCommand* command,
    const uint8_t* response_data,
    size_t response_data_len,
    size_t* clear_len) {
    DfcReaderExchange exchange;
    DfcReaderOptions options = {.comm_mode = DFC_COMM_MAC};
    munit_assert_int(
        dfc_reader_exchange_begin(&exchange, &link->session, link->framing, command, &options),
        ==,
        DfcReaderOk);
    uint8_t request[DFC_COMMAND_MAX_APDU];
    size_t request_len = 0;
    munit_assert_int(
        dfc_reader_step(&exchange, NULL, 0, request, sizeof(request), &request_len),
        ==,
        DfcReaderPending);

    uint8_t response[16] = {0};
    munit_assert_size(response_data_len, <=, sizeof(response) - 2);
    memcpy(response, response_data, response_data_len);
    response[response_data_len] = 0x91;
    response[response_data_len + 1] = DFC_STATUS_OK;
    size_t ignored = 0;
    DfcReaderStatus status = dfc_reader_step(
        &exchange, response, response_data_len + 2, request, sizeof(request), &ignored);
    (void)dfc_reader_result_data(&exchange, clear_len);
    return status;
}

static DfcReaderStatus finish_d40_mac_response(
    Link* link,
    uint32_t requested_length,
    const uint8_t* response_data,
    size_t response_data_len,
    size_t* clear_len) {
    DfcCommand command;
    munit_assert_int(
        dfc_command_read_data(&command, FileMac, 0, requested_length), ==, DfcCommandOk);
    return finish_d40_mac_command_response(
        link, &command, response_data, response_data_len, clear_len);
}

static size_t generate_d40_mac_response(
    const Link* link,
    const uint8_t* plain,
    size_t plain_len,
    uint8_t* response,
    size_t response_capacity) {
    DfcSecureMessaging card = link->session.sm;
    card.pcd = false;
    return dfc_secure_messaging_generate_d40_response_mac(
        &card, plain, plain_len, response, response_capacity);
}

static MunitResult
    test_d40_reader_rejects_empty_mac_response(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;

    const uint8_t valid_empty_mac[DFC_SM_LEGACY_MAC_LENGTH] = {0};
    {
        Link link;
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        select_app(&link, AID_D40);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, 16), ==, DfcReaderOk);
        size_t clear_len = SIZE_MAX;
        munit_assert_int(
            finish_d40_mac_response(&link, 0, valid_empty_mac, sizeof(valid_empty_mac), &clear_len),
            ==,
            DfcReaderOk);
        munit_assert_size(clear_len, ==, 0);
        munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
        link_close(&link);
    }

    {
        Link link;
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        select_app(&link, AID_D40);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, 16), ==, DfcReaderOk);
        size_t clear_len = SIZE_MAX;
        munit_assert_int(
            finish_d40_mac_response(&link, 1, valid_empty_mac, sizeof(valid_empty_mac), &clear_len),
            ==,
            DfcReaderProtocolError);
        munit_assert_size(clear_len, ==, 0);
        munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
        link_close(&link);
    }

    const uint8_t nonempty[] = {0x5A};
    {
        Link link;
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        select_app(&link, AID_D40);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, 16), ==, DfcReaderOk);
        uint8_t response[sizeof(nonempty) + DFC_SM_LEGACY_MAC_LENGTH];
        size_t response_len = generate_d40_mac_response(
            &link, nonempty, sizeof(nonempty), response, sizeof(response));
        size_t clear_len = SIZE_MAX;
        munit_assert_int(
            finish_d40_mac_response(&link, 1, response, response_len, &clear_len),
            ==,
            DfcReaderOk);
        munit_assert_size(clear_len, ==, sizeof(nonempty));
        munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
        link_close(&link);
    }

    for(size_t mac_index = 0; mac_index < DFC_SM_LEGACY_MAC_LENGTH; mac_index++) {
        Link link;
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        select_app(&link, AID_D40);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, 16), ==, DfcReaderOk);
        uint8_t response[sizeof(nonempty) + DFC_SM_LEGACY_MAC_LENGTH];
        size_t response_len = generate_d40_mac_response(
            &link, nonempty, sizeof(nonempty), response, sizeof(response));
        response[sizeof(nonempty) + mac_index] ^= 0x01;
        size_t clear_len = SIZE_MAX;
        munit_assert_int(
            finish_d40_mac_response(&link, 1, response, response_len, &clear_len),
            ==,
            DfcReaderIntegrityError);
        munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
        link_close(&link);
    }

    for(size_t mac_index = 0; mac_index < sizeof(valid_empty_mac); mac_index++) {
        Link link;
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        select_app(&link, AID_D40);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, 16), ==, DfcReaderOk);
        uint8_t invalid_mac[sizeof(valid_empty_mac)] = {0};
        invalid_mac[mac_index] = 1;
        size_t clear_len = SIZE_MAX;
        munit_assert_int(
            finish_d40_mac_response(&link, 1, invalid_mac, sizeof(invalid_mac), &clear_len),
            ==,
            DfcReaderProtocolError);
        munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
        link_close(&link);
    }

    for(size_t truncated_len = 0; truncated_len < sizeof(valid_empty_mac); truncated_len++) {
        Link link;
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        select_app(&link, AID_D40);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, 16), ==, DfcReaderOk);
        size_t clear_len = SIZE_MAX;
        munit_assert_int(
            finish_d40_mac_response(&link, 1, valid_empty_mac, truncated_len, &clear_len),
            ==,
            DfcReaderIntegrityError);
        munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
        link_close(&link);
    }
    return MUNIT_OK;
}

static MunitResult test_d40_reader_rejects_empty_read_all_records_response(
    const MunitParameter params[],
    void* data) {
    (void)params;
    (void)data;

    enum {
        RecordFile = 0x0E
    };
    const uint8_t empty_mac[DFC_SM_LEGACY_MAC_LENGTH] = {0};
    const bool iso_chaining_cases[] = {false, true};
    for(size_t i = 0; i < sizeof(iso_chaining_cases) / sizeof(iso_chaining_cases[0]); i++) {
        Link link;
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        select_app(&link, AID_D40);
        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, 16), ==, DfcReaderOk);

        DfcCommand command;
        munit_assert_int(
            dfc_command_read_records(&command, RecordFile, 0, 0, iso_chaining_cases[i]),
            ==,
            DfcCommandOk);
        size_t clear_len = SIZE_MAX;
        munit_assert_int(
            finish_d40_mac_command_response(
                &link, &command, empty_mac, sizeof(empty_mac), &clear_len),
            ==,
            DfcReaderProtocolError);
        munit_assert_size(clear_len, ==, 0);
        munit_assert_false(dfc_reader_session_is_authenticated(&link.session));

        munit_assert_int(
            authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, 16), ==, DfcReaderOk);
        const uint8_t record[] = {0x11, 0x22, 0x33, 0x44};
        uint8_t response[sizeof(record) + DFC_SM_LEGACY_MAC_LENGTH];
        size_t response_len =
            generate_d40_mac_response(&link, record, sizeof(record), response, sizeof(response));
        munit_assert_size(response_len, ==, sizeof(response));
        clear_len = SIZE_MAX;
        munit_assert_int(
            finish_d40_mac_command_response(&link, &command, response, response_len, &clear_len),
            ==,
            DfcReaderOk);
        munit_assert_size(clear_len, ==, sizeof(record));
        munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
        link_close(&link);
    }
    return MUNIT_OK;
}

static MunitResult test_native_framing(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingNative);
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, 16), ==, DfcReaderOk);
    read_file(&link, FileMac, DFC_COMM_MAC, 0, 32);
    write_then_read(&link, FileFull, DFC_COMM_ENCIPHERED);
    link_close(&link);
    return MUNIT_OK;
}

// Genuine cards answer a native proximity round with the round octets alone.
static MunitResult test_native_proximity_round(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        uint8_t requested;
        uint8_t reply[2];
        size_t reply_length;
        DfcReaderStatus expected;
    } cases[] = {
        {2, {0x75, 0x5E}, 2, DfcReaderOk},
        {2, {DFC_STATUS_SPECIAL_SUCCESS, 0x5E}, 2, DfcReaderOk},
        {1, {0x0C}, 1, DfcReaderOk},
        {2, {DFC_STATUS_LENGTH_ERROR}, 1, DfcReaderCardError},
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        DfcReaderSession session;
        dfc_reader_session_init(&session);
        DfcCommand command = {.ins = DFC_CMD_PROXIMITY_CHECK, .data_len = 1u + cases[i].requested};
        command.data[0] = cases[i].requested;
        DfcReaderExchange exchange;
        uint8_t out[DFC_COMMAND_MAX_APDU];
        size_t out_len = 0;
        munit_assert_int(
            dfc_reader_exchange_begin(&exchange, &session, DfcReaderFramingNative, &command, NULL),
            ==,
            DfcReaderOk);
        munit_assert_int(
            dfc_reader_step(&exchange, NULL, 0, out, sizeof(out), &out_len), ==, DfcReaderPending);
        munit_assert_int(
            dfc_reader_step(
                &exchange, cases[i].reply, cases[i].reply_length, out, sizeof(out), &out_len),
            ==,
            cases[i].expected);
        if(cases[i].expected != DfcReaderOk) continue;
        size_t length = 0;
        const uint8_t* result = dfc_reader_result_data(&exchange, &length);
        munit_assert_size(length, ==, cases[i].reply_length);
        munit_assert_memory_equal(length, result, cases[i].reply);
    }
    return MUNIT_OK;
}

static MunitResult test_get_version_under_session(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);

    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(dfc_command_get_version(&command), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    size_t plain_len = 0;
    const uint8_t* plain = dfc_reader_result_data(&ex, &plain_len);
    uint8_t expected[64];
    munit_assert_size(plain_len, <=, sizeof(expected));
    memcpy(expected, plain, plain_len);

    const struct {
        const uint8_t* aid;
        uint8_t auth_command;
        const uint8_t* key;
        size_t key_len;
    } cases[] = {
        {AID_D40, DFC_CMD_AUTHENTICATE_ISO, DES_KEY_0, 8},
        {AID_ISO, DFC_CMD_AUTHENTICATE_ISO, TDES_KEY_0, sizeof(TDES_KEY_0)},
        {AID_3K, DFC_CMD_AUTHENTICATE_ISO, TDES3_KEY_0, sizeof(TDES3_KEY_0)},
        {AID_AES, DFC_CMD_AUTHENTICATE_AES, AES_KEY_0, sizeof(AES_KEY_0)},
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        select_app(&link, cases[i].aid);
        munit_assert_int(
            authenticate(&link, cases[i].auth_command, 0, cases[i].key, cases[i].key_len),
            ==,
            DfcReaderOk);
        munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
        size_t secured_len = 0;
        const uint8_t* secured = dfc_reader_result_data(&ex, &secured_len);
        munit_assert_size(secured_len, ==, plain_len);
        munit_assert_memory_equal(plain_len, secured, expected);
        // A protected command after the chain proves both sides kept the same IV.
        read_file(&link, FileMac, DFC_COMM_MAC, 0, 8);
    }
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_wrong_key_clears_session(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, 16), ==, DfcReaderOk);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_1, 16), ==, DfcReaderCardError);
    munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
    munit_assert_not_null(link.picc->emulator->secure_messaging);
    munit_assert_false(dfc_emulator_native_authentication_active(link.picc->emulator));
    munit_assert_memory_equal(
        sizeof(*link.picc->emulator->secure_messaging),
        link.picc->emulator->secure_messaging,
        ((uint8_t[sizeof(*link.picc->emulator->secure_messaging)]){0}));
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_change_key(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, 16), ==, DfcReaderOk);

    // Another key: the session carries on, chained from the cryptogram.
    const uint8_t new_key_1[16] = {
        0x5A,
        0x5A,
        0x5A,
        0x5A,
        0x5A,
        0x5A,
        0x5A,
        0x5A,
        0xA5,
        0xA5,
        0xA5,
        0xA5,
        0xA5,
        0xA5,
        0xA5,
        0xA5};
    uint8_t cryptogram[48];
    size_t cryptogram_len = 0;
    munit_assert_int(
        dfc_reader_change_key_cryptogram(
            &link.session,
            1,
            new_key_1,
            16,
            AES_KEY_1,
            true,
            0x07,
            cryptogram,
            sizeof(cryptogram),
            &cryptogram_len),
        ==,
        DfcReaderOk);
    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(
        dfc_command_change_key(&command, 1, cryptogram, cryptogram_len), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
    read_file(&link, FileMac, DFC_COMM_MAC, 0, 8);

    // The authenticated key: the card ends the session.
    const uint8_t new_key_0[16] = {
        0x0F,
        0x0E,
        0x0D,
        0x0C,
        0x0B,
        0x0A,
        0x09,
        0x08,
        0x07,
        0x06,
        0x05,
        0x04,
        0x03,
        0x02,
        0x01,
        0x00};
    munit_assert_int(
        dfc_reader_change_key_cryptogram(
            &link.session,
            0,
            new_key_0,
            16,
            NULL,
            true,
            0x01,
            cryptogram,
            sizeof(cryptogram),
            &cryptogram_len),
        ==,
        DfcReaderOk);
    munit_assert_int(
        dfc_command_change_key(&command, 0, cryptogram, cryptogram_len), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_false(dfc_reader_session_is_authenticated(&link.session));

    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 1, new_key_1, 16), ==, DfcReaderOk);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, new_key_0, 16), ==, DfcReaderOk);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult
    test_change_key_type_bits_are_authenticated(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    select_app(&link, AID_ISO);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_ISO, 0, TDES_KEY_0, 16), ==, DfcReaderOk);

    const uint8_t aes_zero[16] = {0};
    uint8_t ordinary[48] = {0};
    uint8_t type_change[48] = {0};
    size_t ordinary_len = 0;
    size_t type_change_len = 0;
    munit_assert_int(
        dfc_reader_change_key_cryptogram(
            &link.session,
            0x00,
            aes_zero,
            sizeof(aes_zero),
            NULL,
            true,
            0,
            ordinary,
            sizeof(ordinary),
            &ordinary_len),
        ==,
        DfcReaderOk);
    munit_assert_int(
        dfc_reader_change_key_cryptogram(
            &link.session,
            DFC_KEY_TYPE_AES,
            aes_zero,
            sizeof(aes_zero),
            NULL,
            true,
            0,
            type_change,
            sizeof(type_change),
            &type_change_len),
        ==,
        DfcReaderOk);

    munit_assert_size(type_change_len, ==, ordinary_len);
    munit_assert_false(dfc_ct_equal(type_change, ordinary, ordinary_len));
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_d40_change_key(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
    select_app(&link, AID_D40);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, 16), ==, DfcReaderOk);
    const uint8_t new_key[16] = {
        0x11,
        0x22,
        0x33,
        0x44,
        0x55,
        0x66,
        0x77,
        0x88,
        0x99,
        0xAA,
        0xBB,
        0xCC,
        0xDD,
        0xEE,
        0xF0,
        0x0F};
    uint8_t cryptogram[48];
    size_t cryptogram_len = 0;
    munit_assert_int(
        dfc_reader_change_key_cryptogram(
            &link.session,
            1,
            new_key,
            16,
            (const uint8_t[16]){0},
            false,
            0x00,
            cryptogram,
            sizeof(cryptogram),
            &cryptogram_len),
        ==,
        DfcReaderOk);
    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(
        dfc_command_change_key(&command, 1, cryptogram, cryptogram_len), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 1, new_key, 16), ==, DfcReaderOk);
    link_close(&link);
    return MUNIT_OK;
}

#if DFC_ENABLE_EV2_SECURE_MESSAGING
static void assert_zero_bytes(const uint8_t* bytes, size_t len) {
    for(size_t i = 0; i < len; i++)
        munit_assert_uint8(bytes[i], ==, 0);
}

static void assert_ev2_session_secrets_wiped(const DfcEmulator* emulator) {
    munit_assert_false(emulator->ev2_authentication_pending);
    munit_assert_false(emulator->ev2_authentication_non_first);
    munit_assert_false(emulator->ev2_session_active);
    munit_assert_uint8(emulator->ev2_authenticated_key_no, ==, 0);
    munit_assert_uint8(emulator->ev2_pending_authenticated_key_no, ==, 0);
    munit_assert_uint16(emulator->ev2_command_counter, ==, 0);
    assert_zero_bytes(
        emulator->pending_authentication.ev2.static_key,
        sizeof(emulator->pending_authentication.ev2.static_key));
    assert_zero_bytes(
        emulator->pending_authentication.ev2.random_b,
        sizeof(emulator->pending_authentication.ev2.random_b));
    assert_zero_bytes(
        emulator->ev2_transaction_identifier, sizeof(emulator->ev2_transaction_identifier));
    assert_zero_bytes(
        emulator->pending_authentication.ev2.transaction_identifier,
        sizeof(emulator->pending_authentication.ev2.transaction_identifier));
    assert_zero_bytes(emulator->ev2_card_capabilities, sizeof(emulator->ev2_card_capabilities));
    assert_zero_bytes(
        emulator->ev2_reader_capabilities, sizeof(emulator->ev2_reader_capabilities));
    assert_zero_bytes(
        emulator->pending_authentication.ev2.card_capabilities,
        sizeof(emulator->pending_authentication.ev2.card_capabilities));
    assert_zero_bytes(
        emulator->pending_authentication.ev2.reader_capabilities,
        sizeof(emulator->pending_authentication.ev2.reader_capabilities));
    assert_zero_bytes(
        emulator->ev2_session_encryption_key, sizeof(emulator->ev2_session_encryption_key));
    assert_zero_bytes(emulator->ev2_session_mac_key, sizeof(emulator->ev2_session_mac_key));
}

static void assert_ev2_emulator_session_wiped(const DfcEmulator* emulator) {
    munit_assert_false(emulator->ev2_response_plain);
    assert_ev2_session_secrets_wiped(emulator);
}

static size_t prepare_ev2_apdu(
    Link* link,
    const DfcCommand* command,
    uint8_t comm,
    DfcReaderExchange* exchange,
    uint8_t apdu[DFC_COMMAND_MAX_APDU]) {
    DfcReaderOptions options = {.comm_mode = comm};
    munit_assert_int(
        dfc_reader_exchange_begin(exchange, &link->session, link->framing, command, &options),
        ==,
        DfcReaderOk);
    size_t apdu_len = 0;
    munit_assert_int(
        dfc_reader_step(exchange, NULL, 0, apdu, DFC_COMMAND_MAX_APDU, &apdu_len),
        ==,
        DfcReaderPending);
    return apdu_len;
}

static void begin_open_transaction(Link* link, uint8_t backup_before[32]) {
    size_t app_index = link->picc->emulator->selected_app_index;
    DfcFile* backup = dfc_credential_find_file_in_app(&link->credential, app_index, FileFull);
    DfcFile* value = dfc_credential_find_file_in_app(&link->credential, app_index, FileValueFull);
    munit_assert_not_null(backup);
    munit_assert_not_null(value);
    backup->type = DFC_FILE_TYPE_BACKUP_DATA;
    memcpy(backup_before, dfc_file_data(&link->credential, backup), 32);
    dfc_credential_clear_dirty(&link->credential);

    const uint8_t replacement[] = {0xDE, 0xAD, 0xBE, 0xEF};
    DfcCommand command;
    DfcReaderExchange exchange;
    munit_assert_int(
        dfc_command_write_data(&command, FileFull, 0, replacement, sizeof(replacement)),
        ==,
        DfcCommandOk);
    munit_assert_int(link_send(link, &command, DFC_COMM_ENCIPHERED, &exchange), ==, DfcReaderOk);
    munit_assert_int(dfc_command_credit(&command, FileValueFull, 25), ==, DfcCommandOk);
    munit_assert_int(link_send(link, &command, DFC_COMM_ENCIPHERED, &exchange), ==, DfcReaderOk);

    DfcEmulator* emulator = link->picc->emulator;
    memset(&emulator->transaction_mac, 0xD4, sizeof(emulator->transaction_mac));
    emulator->transaction_mac.initialized = true;
    emulator->transaction_mac.has_pending = true;
    munit_assert_true(emulator->transaction_snapshot_active);
    munit_assert_true(backup->transaction_pending);
    munit_assert_true(value->state.value.pending);
    munit_assert_int32(value->state.value.pending_delta, ==, 25);
}

static void assert_transaction_aborted(Link* link, const uint8_t backup_before[32]) {
    const DfcEmulator* emulator = link->picc->emulator;
    size_t app_index = emulator->selected_app_index;
    const DfcFile* backup =
        dfc_credential_find_file_in_app(&link->credential, app_index, FileFull);
    const DfcFile* value =
        dfc_credential_find_file_in_app(&link->credential, app_index, FileValueFull);
    munit_assert_false(emulator->transaction_snapshot_active);
    munit_assert_null(emulator->transaction_snapshot_pool);
    munit_assert_false(backup->transaction_pending);
    munit_assert_memory_equal(32, dfc_file_data_const(&link->credential, backup), backup_before);
    munit_assert_false(value->state.value.pending);
    munit_assert_int32(value->state.value.pending_delta, ==, 0);
    assert_zero_bytes(
        (const uint8_t*)&emulator->transaction_mac, sizeof(emulator->transaction_mac));
    munit_assert_false(link->credential.dirty);
}

static void assert_plain_native_status(
    DfcReaderFraming framing,
    const uint8_t* response,
    size_t response_len,
    uint8_t expected_status) {
    if(framing == DfcReaderFramingIso7816) {
        munit_assert_size(response_len, ==, 2);
        munit_assert_memory_equal(response_len, response, ((uint8_t[]){0x91, expected_status}));
    } else {
        munit_assert_size(response_len, ==, 1);
        munit_assert_uint8(response[0], ==, expected_status);
    }
}

static void assert_native_session_wiped(const DfcEmulator* emulator) {
    munit_assert_false(dfc_emulator_native_authentication_active(emulator));
    munit_assert_uint8(emulator->auth_cipher, ==, 0);
    munit_assert_uint8(emulator->auth_key_no, ==, 0);
    munit_assert_not_null(emulator->secure_messaging);
    munit_assert_memory_equal(
        sizeof(*emulator->secure_messaging),
        emulator->secure_messaging,
        ((uint8_t[sizeof(*emulator->secure_messaging)]){0}));
}

static MunitResult
    test_authenticated_errors_are_plain_terminal(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    enum {
        AuthEv1Aes,
        AuthEv1Iso,
#if DFC_ENABLE_EV2_SECURE_MESSAGING
        AuthEv2,
#endif
    };
    static const unsigned auth_cases[] = {
        AuthEv1Aes,
        AuthEv1Iso,
#if DFC_ENABLE_EV2_SECURE_MESSAGING
        AuthEv2,
#endif
    };
    static const DfcReaderFraming framings[] = {
        DfcReaderFramingNative,
        DfcReaderFramingIso7816,
    };

    for(size_t framing_index = 0; framing_index < sizeof(framings) / sizeof(framings[0]);
        framing_index++) {
        for(size_t auth_index = 0; auth_index < sizeof(auth_cases) / sizeof(auth_cases[0]);
            auth_index++) {
            static Link link;
            DfcReaderFraming framing = framings[framing_index];
            unsigned auth = auth_cases[auth_index];
            link_open(&link, DfcGenerationEv2, framing);

            uint8_t comm = DFC_COMM_MAC;
            select_app(&link, auth == AuthEv1Iso ? AID_ISO : AID_AES);
            if(auth == AuthEv1Iso) {
                munit_assert_int(
                    authenticate(
                        &link, DFC_CMD_AUTHENTICATE_ISO, 0, TDES_KEY_0, sizeof(TDES_KEY_0)),
                    ==,
                    DfcReaderOk);
            } else if(auth == AuthEv1Aes) {
                munit_assert_int(
                    authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
                    ==,
                    DfcReaderOk);
#if DFC_ENABLE_EV2_SECURE_MESSAGING
            } else {
                munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
#endif
            }

            uint8_t backup_before[32];
            begin_open_transaction(&link, backup_before);

            DfcCommand command;
            DfcReaderExchange exchange;
            munit_assert_int(dfc_command_read_data(&command, 0x1E, 0, 1), ==, DfcCommandOk);
            DfcReaderOptions options = {.comm_mode = comm};
            munit_assert_int(
                dfc_reader_exchange_begin(&exchange, &link.session, framing, &command, &options),
                ==,
                DfcReaderOk);
            uint8_t apdu[DFC_COMMAND_MAX_APDU];
            size_t apdu_len = 0;
            munit_assert_int(
                dfc_reader_step(&exchange, NULL, 0, apdu, sizeof(apdu), &apdu_len),
                ==,
                DfcReaderPending);

            uint8_t response[16];
            memset(response, 0xA5, sizeof(response));
            size_t response_len = SIZE_MAX;
            size_t exact_capacity = framing == DfcReaderFramingIso7816 ? 2 : 1;
            munit_assert_int(
                dfc_virtual_picc_iso_dep_exchange(
                    link.picc, apdu, apdu_len, response, exact_capacity - 1, &response_len),
                ==,
                DfcVirtualPiccStatusBufferTooSmall);
            munit_assert_size(response_len, ==, 0);
            munit_assert_uint8(response[0], ==, 0xA5);
            assert_transaction_aborted(&link, backup_before);
#if DFC_ENABLE_EV2_SECURE_MESSAGING
            if(auth == AuthEv2) {
                assert_ev2_emulator_session_wiped(link.picc->emulator);
            } else
#endif
            {
                assert_native_session_wiped(link.picc->emulator);
            }

            DfcEmulator emulator_after_error = *link.picc->emulator;
            response_len = SIZE_MAX;
            munit_assert_int(
                dfc_virtual_picc_iso_dep_exchange(
                    link.picc, apdu, apdu_len, response, exact_capacity, &response_len),
                ==,
                DfcVirtualPiccStatusOk);
            assert_plain_native_status(framing, response, response_len, DFC_STATUS_FILE_NOT_FOUND);
            munit_assert_memory_equal(
                sizeof(emulator_after_error), &emulator_after_error, link.picc->emulator);

            uint8_t ignored_output[DFC_COMMAND_MAX_APDU];
            size_t ignored = SIZE_MAX;
            munit_assert_int(
                dfc_reader_step(
                    &exchange,
                    response,
                    response_len,
                    ignored_output,
                    sizeof(ignored_output),
                    &ignored),
                ==,
                DfcReaderCardError);
            munit_assert_size(ignored, ==, 0);
            munit_assert_uint8(dfc_reader_result_status(&exchange), ==, DFC_STATUS_FILE_NOT_FOUND);
            munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
            link_close(&link);
        }
    }

    static Link legacy;
    link_open(&legacy, DfcGenerationEv2, DfcReaderFramingNative);
    select_app(&legacy, AID_D40);
    munit_assert_int(
        authenticate(&legacy, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, sizeof(DES_KEY_0)),
        ==,
        DfcReaderOk);
    DfcCommand command;
    DfcReaderExchange exchange;
    munit_assert_int(dfc_command_read_data(&command, 0x1E, 0, 1), ==, DfcCommandOk);
    munit_assert_int(
        link_send(&legacy, &command, DFC_COMM_PLAIN, &exchange), ==, DfcReaderCardError);
    munit_assert_true(dfc_reader_session_is_authenticated(&legacy.session));
    munit_assert_true(dfc_emulator_native_authentication_active(legacy.picc->emulator));
    munit_assert_uint8(
        legacy.picc->emulator->secure_messaging->cipher, ==, DFC_CMD_AUTHENTICATE_LEGACY);
    read_file(&legacy, FilePlain, DFC_COMM_PLAIN, 0, 1);
    link_close(&legacy);
    return MUNIT_OK;
}

static MunitResult test_interrupted_authenticated_chains_are_plain_terminal(
    const MunitParameter params[],
    void* data) {
    (void)params;
    (void)data;
    enum {
        AuthEv1Aes,
        AuthEv1Iso,
#if DFC_ENABLE_EV2_SECURE_MESSAGING
        AuthEv2,
#endif
    };
    static const unsigned auth_cases[] = {
        AuthEv1Aes,
        AuthEv1Iso,
#if DFC_ENABLE_EV2_SECURE_MESSAGING
        AuthEv2,
#endif
    };
    static const DfcReaderFraming framings[] = {
        DfcReaderFramingNative,
        DfcReaderFramingIso7816,
    };

    for(size_t framing_index = 0; framing_index < sizeof(framings) / sizeof(framings[0]);
        framing_index++) {
        for(size_t auth_index = 0; auth_index < sizeof(auth_cases) / sizeof(auth_cases[0]);
            auth_index++) {
            static Link link;
            DfcReaderFraming framing = framings[framing_index];
            unsigned auth = auth_cases[auth_index];
            bool is_ev2 = false;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
            is_ev2 = auth == AuthEv2;
#endif
            link_open(&link, DfcGenerationEv2, framing);
            select_app(&link, auth == AuthEv1Iso ? AID_ISO : AID_AES);
            if(auth == AuthEv1Iso) {
                munit_assert_int(
                    authenticate(
                        &link, DFC_CMD_AUTHENTICATE_ISO, 0, TDES_KEY_0, sizeof(TDES_KEY_0)),
                    ==,
                    DfcReaderOk);
            } else if(auth == AuthEv1Aes) {
                munit_assert_int(
                    authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
                    ==,
                    DfcReaderOk);
#if DFC_ENABLE_EV2_SECURE_MESSAGING
            } else {
                munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
#endif
            }

            uint8_t backup_before[32];
            begin_open_transaction(&link, backup_before);

            DfcCommand version;
            DfcReaderExchange version_exchange;
            DfcReaderOptions plain = {
                .comm_mode = is_ev2 ? DFC_COMM_MAC : DFC_COMM_PLAIN,
            };
            munit_assert_int(dfc_command_get_version(&version), ==, DfcCommandOk);
            munit_assert_int(
                dfc_reader_exchange_begin(
                    &version_exchange, &link.session, framing, &version, &plain),
                ==,
                DfcReaderOk);
            uint8_t version_apdu[DFC_COMMAND_MAX_APDU];
            size_t version_apdu_len = 0;
            munit_assert_int(
                dfc_reader_step(
                    &version_exchange,
                    NULL,
                    0,
                    version_apdu,
                    sizeof(version_apdu),
                    &version_apdu_len),
                ==,
                DfcReaderPending);
            uint8_t response[64];
            size_t response_len = 0;
            munit_assert_int(
                dfc_virtual_picc_iso_dep_exchange(
                    link.picc,
                    version_apdu,
                    version_apdu_len,
                    response,
                    sizeof(response),
                    &response_len),
                ==,
                DfcVirtualPiccStatusOk);
            munit_assert_size(response_len, >, framing == DfcReaderFramingIso7816 ? 2 : 1);
            munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
#if DFC_ENABLE_EV2_SECURE_MESSAGING
            if(is_ev2) {
                munit_assert_true(link.picc->emulator->ev2_session_active);
            } else
#endif
            {
                munit_assert_true(dfc_emulator_native_authentication_active(link.picc->emulator));
            }

#if DFC_ENABLE_EV2_SECURE_MESSAGING
            if(is_ev2) {
                // One MAC over all frames comes with the last one.
                munit_assert_size(
                    response_len, ==, 7 + (framing == DfcReaderFramingIso7816 ? 2 : 1));
            } else
#endif
            {
                uint8_t continuation[DFC_COMMAND_MAX_APDU];
                size_t continuation_len = 0;
                munit_assert_int(
                    dfc_reader_step(
                        &version_exchange,
                        response,
                        response_len,
                        continuation,
                        sizeof(continuation),
                        &continuation_len),
                    ==,
                    DfcReaderPending);
                munit_assert_size(continuation_len, >, 0);
            }
            munit_assert_true(dfc_reader_session_is_authenticated(&link.session));

            DfcCommand read;
            DfcReaderExchange read_exchange;
            munit_assert_int(dfc_command_read_data(&read, FileMac, 0, 1), ==, DfcCommandOk);
            DfcReaderOptions read_options = {
                .comm_mode = is_ev2 ? DFC_COMM_MAC : DFC_COMM_PLAIN,
            };
            munit_assert_int(
                dfc_reader_exchange_begin(
                    &read_exchange, &link.session, framing, &read, &read_options),
                ==,
                DfcReaderOk);
            uint8_t read_apdu[DFC_COMMAND_MAX_APDU];
            size_t read_apdu_len = 0;
            munit_assert_int(
                dfc_reader_step(
                    &read_exchange, NULL, 0, read_apdu, sizeof(read_apdu), &read_apdu_len),
                ==,
                DfcReaderPending);

            size_t exact_capacity = framing == DfcReaderFramingIso7816 ? 2 : 1;
            memset(response, 0xA5, sizeof(response));
            response_len = SIZE_MAX;
            munit_assert_int(
                dfc_virtual_picc_iso_dep_exchange(
                    link.picc,
                    read_apdu,
                    read_apdu_len,
                    response,
                    exact_capacity - 1,
                    &response_len),
                ==,
                DfcVirtualPiccStatusBufferTooSmall);
            munit_assert_size(response_len, ==, 0);
            munit_assert_uint8(response[0], ==, 0xA5);
            assert_transaction_aborted(&link, backup_before);
#if DFC_ENABLE_EV2_SECURE_MESSAGING
            if(is_ev2) {
                assert_ev2_emulator_session_wiped(link.picc->emulator);
            } else
#endif
            {
                assert_native_session_wiped(link.picc->emulator);
            }

            DfcEmulator emulator_after_error = *link.picc->emulator;
            response_len = SIZE_MAX;
            munit_assert_int(
                dfc_virtual_picc_iso_dep_exchange(
                    link.picc, read_apdu, read_apdu_len, response, exact_capacity, &response_len),
                ==,
                DfcVirtualPiccStatusOk);
            assert_plain_native_status(
                framing, response, response_len, DFC_STATUS_COMMAND_ABORTED);
            munit_assert_memory_equal(
                sizeof(emulator_after_error), &emulator_after_error, link.picc->emulator);

            uint8_t ignored_output[DFC_COMMAND_MAX_APDU];
            size_t ignored = SIZE_MAX;
            munit_assert_int(
                dfc_reader_step(
                    &read_exchange,
                    response,
                    response_len,
                    ignored_output,
                    sizeof(ignored_output),
                    &ignored),
                ==,
                DfcReaderCardError);
            munit_assert_size(ignored, ==, 0);
            munit_assert_uint8(
                dfc_reader_result_status(&read_exchange), ==, DFC_STATUS_COMMAND_ABORTED);
            munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
            link_close(&link);
        }
    }

    static Link legacy;
    link_open(&legacy, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&legacy, AID_D40);
    munit_assert_int(
        authenticate(&legacy, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, sizeof(DES_KEY_0)),
        ==,
        DfcReaderOk);
    uint8_t backup_before[32];
    begin_open_transaction(&legacy, backup_before);

    DfcCommand version;
    DfcReaderExchange version_exchange;
    DfcReaderOptions plain = {.comm_mode = DFC_COMM_PLAIN};
    munit_assert_int(dfc_command_get_version(&version), ==, DfcCommandOk);
    munit_assert_int(
        dfc_reader_exchange_begin(
            &version_exchange, &legacy.session, legacy.framing, &version, &plain),
        ==,
        DfcReaderOk);
    uint8_t version_apdu[DFC_COMMAND_MAX_APDU];
    size_t version_apdu_len = 0;
    munit_assert_int(
        dfc_reader_step(
            &version_exchange, NULL, 0, version_apdu, sizeof(version_apdu), &version_apdu_len),
        ==,
        DfcReaderPending);
    uint8_t response[64];
    size_t response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            legacy.picc, version_apdu, version_apdu_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    uint8_t continuation[DFC_COMMAND_MAX_APDU];
    size_t continuation_len = 0;
    munit_assert_int(
        dfc_reader_step(
            &version_exchange,
            response,
            response_len,
            continuation,
            sizeof(continuation),
            &continuation_len),
        ==,
        DfcReaderPending);

    DfcCommand read;
    DfcReaderExchange read_exchange;
    munit_assert_int(dfc_command_read_data(&read, FilePlain, 0, 1), ==, DfcCommandOk);
    munit_assert_int(
        dfc_reader_exchange_begin(&read_exchange, &legacy.session, legacy.framing, &read, &plain),
        ==,
        DfcReaderOk);
    uint8_t read_apdu[DFC_COMMAND_MAX_APDU];
    size_t read_apdu_len = 0;
    munit_assert_int(
        dfc_reader_step(&read_exchange, NULL, 0, read_apdu, sizeof(read_apdu), &read_apdu_len),
        ==,
        DfcReaderPending);
    response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            legacy.picc, read_apdu, read_apdu_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    assert_plain_native_status(legacy.framing, response, response_len, DFC_STATUS_COMMAND_ABORTED);
    assert_transaction_aborted(&legacy, backup_before);
    munit_assert_true(dfc_emulator_native_authentication_active(legacy.picc->emulator));

    uint8_t ignored_output[DFC_COMMAND_MAX_APDU];
    size_t ignored = SIZE_MAX;
    munit_assert_int(
        dfc_reader_step(
            &read_exchange,
            response,
            response_len,
            ignored_output,
            sizeof(ignored_output),
            &ignored),
        ==,
        DfcReaderCardError);
    munit_assert_size(ignored, ==, 0);
    munit_assert_true(dfc_reader_session_is_authenticated(&legacy.session));
    read_file(&legacy, FilePlain, DFC_COMM_PLAIN, 0, 1);
    link_close(&legacy);
    return MUNIT_OK;
}

static MunitResult
    test_reader_rejects_protected_terminal_errors(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const DfcReaderFraming framings[] = {
        DfcReaderFramingNative,
        DfcReaderFramingIso7816,
    };

    for(size_t i = 0; i < sizeof(framings) / sizeof(framings[0]); i++) {
        static Link link;
        DfcReaderFraming framing = framings[i];
        link_open(&link, DfcGenerationEv2, framing);
        select_app(&link, AID_AES);
        munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

        DfcCommand command;
        DfcReaderExchange exchange;
        munit_assert_int(dfc_command_read_data(&command, FileMac, 0, 1), ==, DfcCommandOk);
        DfcReaderOptions options = {.comm_mode = DFC_COMM_MAC};
        munit_assert_int(
            dfc_reader_exchange_begin(&exchange, &link.session, framing, &command, &options),
            ==,
            DfcReaderOk);
        uint8_t command_apdu[DFC_COMMAND_MAX_APDU];
        size_t command_apdu_len = 0;
        munit_assert_int(
            dfc_reader_step(
                &exchange, NULL, 0, command_apdu, sizeof(command_apdu), &command_apdu_len),
            ==,
            DfcReaderPending);
        munit_assert_size(command_apdu_len, >, 0);

        uint8_t mac[DFC_WIRE_MAC_LENGTH];
        munit_assert_true(dfc_ev2_mac(
            link.session.ev2_mac_key,
            DFC_STATUS_FILE_NOT_FOUND,
            (uint16_t)(link.session.ev2_command_counter + 1),
            link.session.ev2_transaction_identifier,
            NULL,
            0,
            NULL,
            0,
            mac));
        uint8_t response[DFC_WIRE_MAC_LENGTH + DFC_ISO7816_STATUS_WORD_LENGTH];
        size_t response_len;
        if(framing == DfcReaderFramingIso7816) {
            memcpy(response, mac, sizeof(mac));
            response[sizeof(mac)] = 0x91;
            response[sizeof(mac) + 1] = DFC_STATUS_FILE_NOT_FOUND;
            response_len = sizeof(mac) + DFC_ISO7816_STATUS_WORD_LENGTH;
        } else {
            response[0] = DFC_STATUS_FILE_NOT_FOUND;
            memcpy(response + 1, mac, sizeof(mac));
            response_len = 1 + sizeof(mac);
        }

        uint8_t ignored_output[DFC_COMMAND_MAX_APDU];
        size_t ignored = SIZE_MAX;
        munit_assert_int(
            dfc_reader_step(
                &exchange, response, response_len, ignored_output, sizeof(ignored_output), &ignored),
            ==,
            DfcReaderProtocolError);
        munit_assert_size(ignored, ==, 0);
        munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
        link_close(&link);
    }
    return MUNIT_OK;
}

static MunitResult
    test_ev2_invalid_command_is_plain_terminal(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

    uint8_t backup_before[32];
    begin_open_transaction(&link, backup_before);

    DfcCommand command;
    DfcReaderExchange exchange;
    uint8_t valid_apdu[DFC_COMMAND_MAX_APDU];
    munit_assert_int(dfc_command_read_data(&command, FileMac, 0, 1), ==, DfcCommandOk);
    size_t apdu_len = prepare_ev2_apdu(&link, &command, DFC_COMM_MAC, &exchange, valid_apdu);
    munit_assert_size(apdu_len, >=, 2);
    uint8_t bad_apdu[DFC_COMMAND_MAX_APDU];
    memcpy(bad_apdu, valid_apdu, apdu_len);
    bad_apdu[apdu_len - 2] ^= 0x80;

    uint8_t response[64];
    memset(response, 0xA5, sizeof(response));
    size_t response_len = SIZE_MAX;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, bad_apdu, apdu_len, response, 1, &response_len),
        ==,
        DfcVirtualPiccStatusBufferTooSmall);
    munit_assert_size(response_len, ==, 0);
    munit_assert_uint8(response[0], ==, 0xA5);
    assert_transaction_aborted(&link, backup_before);
    assert_ev2_emulator_session_wiped(link.picc->emulator);

    response_len = SIZE_MAX;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, bad_apdu, apdu_len, response, 2, &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(response_len, ==, 2);
    munit_assert_memory_equal(
        response_len, response, ((uint8_t[]){0x91, DFC_STATUS_INTEGRITY_ERROR}));
    assert_transaction_aborted(&link, backup_before);
    assert_ev2_emulator_session_wiped(link.picc->emulator);

    response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, valid_apdu, apdu_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(response_len, ==, 2);
    munit_assert_uint8(response[0], ==, 0x91);
    munit_assert_uint8(response[1], !=, DFC_STATUS_OK);
    assert_ev2_emulator_session_wiped(link.picc->emulator);

    link_close(&link);
    return MUNIT_OK;
}

static MunitResult
    test_ev2_invalid_full_command_is_plain_terminal(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

    uint8_t backup_before[32];
    begin_open_transaction(&link, backup_before);

    const uint8_t new_key[DFC_AES_KEY_LENGTH] = {0x71};
    DfcCommand command;
    munit_assert_int(
        dfc_reader_change_key_ev2_command(&link.session, 0, 1, new_key, AES_KEY_1, 0x09, &command),
        ==,
        DfcReaderOk);

    DfcReaderExchange exchange;
    uint8_t apdu[DFC_COMMAND_MAX_APDU];
    size_t apdu_len = prepare_ev2_apdu(&link, &command, DFC_COMM_PLAIN, &exchange, apdu);
    size_t secured_len = apdu[4] - DFC_WIRE_MAC_LENGTH;
    size_t encrypted_header_len = DFC_CHANGE_KEY_EV2_HEADER_LENGTH - 1;
    size_t encrypted_len = secured_len - encrypted_header_len;
    munit_assert_size(encrypted_len, >=, 2 * DFC_AES_KEY_LENGTH);
    apdu[5 + encrypted_header_len + encrypted_len - DFC_AES_KEY_LENGTH - 1] ^= 0x01;
    uint8_t mac[DFC_WIRE_MAC_LENGTH];
    munit_assert_true(dfc_ev2_mac(
        link.session.ev2_mac_key,
        apdu[1],
        link.session.ev2_command_counter,
        link.session.ev2_transaction_identifier,
        apdu + 5,
        secured_len,
        NULL,
        0,
        mac));
    memcpy(apdu + 5 + secured_len, mac, sizeof(mac));
    uint8_t response[64];
    memset(response, 0xA5, sizeof(response));
    size_t response_len = SIZE_MAX;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(link.picc, apdu, apdu_len, response, 1, &response_len),
        ==,
        DfcVirtualPiccStatusBufferTooSmall);
    munit_assert_size(response_len, ==, 0);
    munit_assert_uint8(response[0], ==, 0xA5);
    assert_transaction_aborted(&link, backup_before);
    assert_ev2_emulator_session_wiped(link.picc->emulator);

    response_len = SIZE_MAX;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(link.picc, apdu, apdu_len, response, 2, &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(response_len, ==, 2);
    munit_assert_memory_equal(
        response_len, response, ((uint8_t[]){0x91, DFC_STATUS_INTEGRITY_ERROR}));
    assert_transaction_aborted(&link, backup_before);
    assert_ev2_emulator_session_wiped(link.picc->emulator);

    response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link.picc, apdu, apdu_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(response_len, ==, 2);
    munit_assert_uint8(response[0], ==, 0x91);
    munit_assert_uint8(response[1], !=, DFC_STATUS_OK);
    assert_ev2_emulator_session_wiped(link.picc->emulator);

    link_close(&link);
    return MUNIT_OK;
}

static MunitResult
    test_ev2_full_read_errors_are_plain_terminal(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    enum {
        FullReadData,
        FullReadRecords,
        FullGetValue,
    };
    const unsigned cases[] = {FullReadData, FullReadRecords, FullGetValue};
    const uint8_t expected_statuses[] = {
        DFC_STATUS_BOUNDARY_ERROR,
        DFC_STATUS_BOUNDARY_ERROR,
        DFC_STATUS_PERMISSION_DENIED,
    };

    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        static Link link;
        link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
        if(cases[i] == FullReadRecords) {
            DfcFile* record = dfc_credential_create_file(&link.credential, 0, FileRecordFull);
            munit_assert_not_null(record);
            record->type = DFC_FILE_TYPE_LINEAR_RECORD;
            record->comm_settings = DFC_COMM_ENCIPHERED;
            record->access_rights = 0x0000;
            record->state.record.size = 4;
            record->state.record.max_records = 1;
            record->state.record.count = 1;
            munit_assert_true(
                dfc_file_resize(&link.credential, record, record->state.record.size));
        }
        select_app(&link, AID_AES);
        munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

        uint8_t backup_before[32];
        begin_open_transaction(&link, backup_before);

        DfcCommand command;
        if(cases[i] == FullReadData) {
            munit_assert_int(dfc_command_read_data(&command, FileFull, 32, 1), ==, DfcCommandOk);
        } else if(cases[i] == FullReadRecords) {
            munit_assert_int(
                dfc_command_read_records(&command, FileRecordFull, 1, 1, false), ==, DfcCommandOk);
        } else {
            DfcFile* value = dfc_credential_find_file_in_app(&link.credential, 0, FileValueFull);
            munit_assert_not_null(value);
            value->access_rights = 0xFFFF;
            munit_assert_int(dfc_command_get_value(&command, FileValueFull), ==, DfcCommandOk);
        }

        DfcReaderExchange exchange;
        uint8_t apdu[DFC_COMMAND_MAX_APDU];
        size_t apdu_len = prepare_ev2_apdu(&link, &command, DFC_COMM_ENCIPHERED, &exchange, apdu);
        uint8_t response[16];
        memset(response, 0xA5, sizeof(response));
        size_t response_len = SIZE_MAX;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc, apdu, apdu_len, response, 1, &response_len),
            ==,
            DfcVirtualPiccStatusBufferTooSmall);
        munit_assert_size(response_len, ==, 0);
        munit_assert_uint8(response[0], ==, 0xA5);
        assert_transaction_aborted(&link, backup_before);
        assert_ev2_emulator_session_wiped(link.picc->emulator);

        response_len = SIZE_MAX;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc, apdu, apdu_len, response, 2, &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        munit_assert_size(response_len, ==, 2);
        munit_assert_memory_equal(
            response_len, response, ((uint8_t[]){0x91, expected_statuses[i]}));

        response_len = 0;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(
                link.picc, apdu, apdu_len, response, sizeof(response), &response_len),
            ==,
            DfcVirtualPiccStatusOk);
        munit_assert_size(response_len, ==, 2);
        munit_assert_uint8(response[0], ==, 0x91);
        munit_assert_uint8(response[1], !=, DFC_STATUS_OK);
        assert_ev2_emulator_session_wiped(link.picc->emulator);

        link_close(&link);
    }
    return MUNIT_OK;
}

static void assert_get_card_uid(Link* link) {
    DfcCommand command;
    DfcReaderExchange exchange;
    munit_assert_int(dfc_command_get_card_uid(&command), ==, DfcCommandOk);
    // GetCardUID chooses Full response protection itself. Callers do not need
    // to duplicate that rule in the per-command options.
    DfcReaderOptions options = {.comm_mode = DFC_COMM_PLAIN};
    munit_assert_int(
        dfc_reader_exchange_begin(&exchange, &link->session, link->framing, &command, &options),
        ==,
        DfcReaderOk);

    uint8_t request[DFC_COMMAND_MAX_APDU];
    size_t request_len = 0;
    munit_assert_int(
        dfc_reader_step(&exchange, NULL, 0, request, sizeof(request), &request_len),
        ==,
        DfcReaderPending);
    uint8_t response[64];
    size_t response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link->picc, request, request_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    for(size_t offset = 0; offset + link->credential.uid_len <= response_len; offset++) {
        munit_assert_int(
            memcmp(response + offset, link->credential.uid, link->credential.uid_len), !=, 0);
    }

    // A damaged ciphertext must not publish even a partial result, and must
    // retire the reader-side copy of the session.
    DfcReaderSession corrupt_session = link->session;
    DfcReaderExchange corrupt_exchange = exchange;
    corrupt_exchange.session = &corrupt_session;
    uint8_t corrupt_response[sizeof(response)];
    memcpy(corrupt_response, response, response_len);
    corrupt_response[0] ^= 0x01;
    size_t ignored_len = 0;
    munit_assert_int(
        dfc_reader_step(
            &corrupt_exchange,
            corrupt_response,
            response_len,
            request,
            sizeof(request),
            &ignored_len),
        ==,
        DfcReaderIntegrityError);
    munit_assert_size(ignored_len, ==, 0);
    munit_assert_false(dfc_reader_session_is_authenticated(&corrupt_session));

    munit_assert_int(
        dfc_reader_step(&exchange, response, response_len, request, sizeof(request), &request_len),
        ==,
        DfcReaderOk);

    size_t uid_len = 0;
    const uint8_t* uid = dfc_reader_result_data(&exchange, &uid_len);
    munit_assert_size(uid_len, ==, link->credential.uid_len);
    munit_assert_memory_equal(uid_len, uid, link->credential.uid);
}

static MunitResult
    test_reader_proximity_and_selection_edge_cases(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;

    // 1. dfc_reader_proximity_check_mac must zero mac on invalid inputs.
    uint8_t key[DFC_AES_KEY_LENGTH] = {0};
    uint8_t published[5] = {0x01, 0x03, 0x20, 0x00, 0xFF};
    uint8_t transcript[DFC_PROXIMITY_TRANSCRIPT_MAX + 1] = {0};
    uint8_t mac[DFC_WIRE_MAC_LENGTH];
    const uint8_t zeros[DFC_WIRE_MAC_LENGTH] = {0};

    memset(mac, 0xAA, sizeof(mac));
    munit_assert_false(
        dfc_reader_proximity_check_mac(NULL, false, published, 4, transcript, 16, mac));
    munit_assert_memory_equal(sizeof(mac), mac, zeros);

    memset(mac, 0xAA, sizeof(mac));
    munit_assert_false(
        dfc_reader_proximity_check_mac(key, false, published, 5, transcript, 16, mac));
    munit_assert_memory_equal(sizeof(mac), mac, zeros);

    memset(mac, 0xAA, sizeof(mac));
    munit_assert_false(dfc_reader_proximity_check_mac(
        key, false, published, 4, transcript, DFC_PROXIMITY_TRANSCRIPT_MAX + 1, mac));
    munit_assert_memory_equal(sizeof(mac), mac, zeros);

    // 2. Malformed native ProximityCheck (length byte 0x01 without random byte)
    // receiving 1-byte error 0x0C must report DfcReaderCardError, not DfcReaderOk.
    DfcReaderSession session;
    dfc_reader_session_init(&session);
    DfcCommand cmd = {.ins = DFC_CMD_PROXIMITY_CHECK, .data = {0x01}, .data_len = 1};
    DfcReaderExchange ex;
    uint8_t out[64];
    size_t out_len = 0;
    munit_assert_int(
        dfc_reader_exchange_begin(&ex, &session, DfcReaderFramingNative, &cmd, NULL),
        ==,
        DfcReaderOk);
    munit_assert_int(
        dfc_reader_step(&ex, NULL, 0, out, sizeof(out), &out_len), ==, DfcReaderPending);
    const uint8_t err_0c[] = {DFC_STATUS_NO_CHANGES};
    munit_assert_int(
        dfc_reader_step(&ex, err_0c, sizeof(err_0c), out, sizeof(out), &out_len),
        ==,
        DfcReaderCardError);
    munit_assert_uint8(dfc_reader_result_status(&ex), ==, DFC_STATUS_NO_CHANGES);

    // 3. SelectApplication error handling: 91 A0 and 91 7E reset to PICC and clear
    // D40 session; 91 CA and 91 0B preserve selected_application_is_picc.
    static const struct {
        uint8_t status;
        bool expect_picc;
        bool expect_auth;
    } sel_cases[] = {
        {DFC_STATUS_APPLICATION_NOT_FOUND, true, false},
        {DFC_STATUS_LENGTH_ERROR, true, false},
        {DFC_STATUS_COMMAND_ABORTED, false, true},
        {DFC_STATUS_UNEXPECTED_COMMAND, false, true},
    };
    for(size_t i = 0; i < sizeof(sel_cases) / sizeof(sel_cases[0]); i++) {
        dfc_reader_session_init(&session);
        session.selected_application_is_picc = false;
        session.auth_mode = DFC_CMD_AUTHENTICATE_LEGACY;
        DfcCommand sel = {.ins = DFC_CMD_SELECT_APPLICATION, .data = {1, 2, 3}, .data_len = 3};
        munit_assert_int(
            dfc_reader_exchange_begin(&ex, &session, DfcReaderFramingIso7816, &sel, NULL),
            ==,
            DfcReaderOk);
        munit_assert_int(
            dfc_reader_step(&ex, NULL, 0, out, sizeof(out), &out_len), ==, DfcReaderPending);
        const uint8_t sw[2] = {0x91, sel_cases[i].status};
        munit_assert_int(
            dfc_reader_step(&ex, sw, sizeof(sw), out, sizeof(out), &out_len),
            ==,
            DfcReaderCardError);
        munit_assert_int(session.selected_application_is_picc, ==, sel_cases[i].expect_picc);
        munit_assert_int(
            dfc_reader_session_is_authenticated(&session), ==, sel_cases[i].expect_auth);
    }

#if DFC_ENABLE_ISO7816
    // 4. ISO SELECT returning 36-byte VC FCI stays at PICC; ISO SELECT failing
    // with 69 85 keeps selected_application_is_picc unchanged.
    dfc_reader_session_init(&session);
    session.selected_application_is_picc = false;
    const uint8_t vc_sel[] = {0x00, DFC_ISO7816_INS_SELECT, 0x04, 0x00, 0x03, 0xEE, 0xE0, 0x00, 0};
    munit_assert_int(
        dfc_reader_iso_exchange_begin(&ex, &session, vc_sel, sizeof(vc_sel), NULL),
        ==,
        DfcReaderOk);
    munit_assert_int(
        dfc_reader_step(&ex, NULL, 0, out, sizeof(out), &out_len), ==, DfcReaderPending);
    uint8_t vc_fci[38] = {0x6F, 0x22, 0x85, 0x20};
    vc_fci[36] = 0x90;
    vc_fci[37] = 0x00;
    munit_assert_int(
        dfc_reader_step(&ex, vc_fci, sizeof(vc_fci), out, sizeof(out), &out_len), ==, DfcReaderOk);
    munit_assert_true(session.selected_application_is_picc);

    dfc_reader_session_init(&session);
    session.selected_application_is_picc = false;
    munit_assert_int(
        dfc_reader_iso_exchange_begin(&ex, &session, vc_sel, sizeof(vc_sel), NULL),
        ==,
        DfcReaderOk);
    munit_assert_int(
        dfc_reader_step(&ex, NULL, 0, out, sizeof(out), &out_len), ==, DfcReaderPending);
    const uint8_t sw_6985[2] = {0x69, 0x85};
    munit_assert_int(
        dfc_reader_step(&ex, sw_6985, sizeof(sw_6985), out, sizeof(out), &out_len),
        ==,
        DfcReaderCardError);
    munit_assert_false(session.selected_application_is_picc);
#endif

    return MUNIT_OK;
}

static void assert_malformed_get_card_uid_session(Link* link, bool retires_session) {
    const uint8_t unexpected_data = 0x00;
    DfcCommand command;
    DfcReaderExchange exchange;
    munit_assert_int(
        dfc_command_encode_raw(
            &command, DFC_CMD_GET_CARD_UID, &unexpected_data, sizeof(unexpected_data)),
        ==,
        DfcCommandOk);
    munit_assert_int(link_send(link, &command, DFC_COMM_PLAIN, &exchange), ==, DfcReaderCardError);
    munit_assert_uint8(dfc_reader_result_status(&exchange), ==, DFC_STATUS_LENGTH_ERROR);
    size_t response_len = SIZE_MAX;
    (void)dfc_reader_result_data(&exchange, &response_len);
    munit_assert_size(response_len, ==, 0);
    munit_assert_int(dfc_reader_session_is_authenticated(&link->session), ==, !retires_session);
}

static MunitResult
    test_get_card_uid_uses_full_response_protection(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;

    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 1, AES_KEY_1, sizeof(AES_KEY_1)),
        ==,
        DfcReaderOk);
    assert_get_card_uid(&link);
    assert_malformed_get_card_uid_session(&link, true);
    link_close(&link);

    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&link, AID_ISO);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_ISO, 0, TDES_KEY_0, sizeof(TDES_KEY_0)),
        ==,
        DfcReaderOk);
    assert_get_card_uid(&link);
    assert_malformed_get_card_uid_session(&link, true);
    link_close(&link);

    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&link, AID_D40);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_LEGACY, 0, DES_KEY_0, sizeof(DES_KEY_0)),
        ==,
        DfcReaderOk);
    assert_get_card_uid(&link);
    assert_malformed_get_card_uid_session(&link, false);
    link_close(&link);

#if DFC_ENABLE_EV2_SECURE_MESSAGING
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 1, AES_KEY_1), ==, DfcReaderOk);
    assert_get_card_uid(&link);
    munit_assert_uint16(link.session.ev2_command_counter, ==, 1);
    munit_assert_uint16(link.picc->emulator->ev2_command_counter, ==, 1);
    assert_malformed_get_card_uid_session(&link, true);
    link_close(&link);
#endif

    return MUNIT_OK;
}

static MunitResult test_ev2_session(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    munit_assert_uint8(link.session.auth_mode, ==, DFC_READER_AUTH_EV2);
    munit_assert_uint16(link.session.ev2_command_counter, ==, 0);

    read_file(&link, FilePlain, DFC_COMM_PLAIN, 0, 32);
    munit_assert_uint16(link.session.ev2_command_counter, ==, 1);
    read_file(&link, FileMac, DFC_COMM_MAC, 0, 32);
    munit_assert_uint16(link.session.ev2_command_counter, ==, 2);
    read_file(&link, FileFull, DFC_COMM_ENCIPHERED, 0, 32);
    write_then_read(&link, FileMac, DFC_COMM_MAC);
    write_then_read(&link, FileFull, DFC_COMM_ENCIPHERED);
    credit_and_commit(&link, FileValueMac, DFC_COMM_MAC);
    credit_and_commit(&link, FileValueFull, DFC_COMM_ENCIPHERED);

    uint8_t transaction[4];
    memcpy(transaction, link.session.ev2_transaction_identifier, sizeof(transaction));
    munit_assert_uint16(link.session.ev2_command_counter, >, 2);
    uint16_t counter_before_nonfirst = link.session.ev2_command_counter;
    // Key 1 opens a session but the files name key 0, so the refusal retires
    // the session.
    munit_assert_int(authenticate_ev2(&link, false, 1, AES_KEY_1), ==, DfcReaderOk);
    munit_assert_memory_equal(
        sizeof(transaction), link.session.ev2_transaction_identifier, transaction);
    munit_assert_uint16(link.session.ev2_command_counter, ==, counter_before_nonfirst);
    munit_assert_uint16(link.picc->emulator->ev2_command_counter, ==, counter_before_nonfirst);
    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(dfc_command_read_data(&command, FileMac, 0, 16), ==, DfcCommandOk);
    DfcReaderOptions options = {.comm_mode = DFC_COMM_MAC};
    munit_assert_int(
        dfc_reader_exchange_begin(&ex, &link.session, link.framing, &command, &options),
        ==,
        DfcReaderOk);
    uint8_t wire[DFC_COMMAND_MAX_APDU];
    size_t wire_len = 0;
    munit_assert_int(
        dfc_reader_step(&ex, NULL, 0, wire, sizeof(wire), &wire_len), ==, DfcReaderPending);
    const uint8_t expected_prefix[] = {
        0x90,
        0xBD,
        0x00,
        0x00,
        0x0F,
        0x02,
        0x00,
        0x00,
        0x00,
        0x10,
        0x00,
        0x00,
    };
    munit_assert_size(wire_len, ==, sizeof(expected_prefix) + DFC_WIRE_MAC_LENGTH + 1);
    munit_assert_memory_equal(sizeof(expected_prefix), wire, expected_prefix);
    munit_assert_uint8(wire[wire_len - 1], ==, 0x00);

    munit_assert_int(link_send(&link, &command, DFC_COMM_MAC, &ex), ==, DfcReaderCardError);
    munit_assert_uint8(dfc_reader_result_status(&ex), ==, DFC_STATUS_AUTHENTICATION_ERR);
    munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
    munit_assert_uint16(link.session.ev2_command_counter, ==, 0);
    assert_ev2_emulator_session_wiped(link.picc->emulator);

    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    read_file(&link, FileMac, DFC_COMM_MAC, 12, 16);
    link_close(&link);
    return MUNIT_OK;
}

static void assert_commit_reader_id_requires_mac(Link* link) {
    uint8_t reader_id[DFC_COMMAND_READER_ID_LENGTH] = {0};
    DfcCommand command;
    munit_assert_int(dfc_command_commit_reader_id(&command, reader_id), ==, DfcCommandOk);
    const uint8_t rejected_modes[] = {DFC_COMM_PLAIN, DFC_COMM_ENCIPHERED};
    for(size_t index = 0; index < sizeof(rejected_modes); index++) {
        DfcReaderSession before = link->session;
        DfcReaderExchange exchange;
        DfcReaderOptions options = {.comm_mode = rejected_modes[index]};
        munit_assert_int(
            dfc_reader_exchange_begin(&exchange, &link->session, link->framing, &command, &options),
            ==,
            DfcReaderInvalid);
        munit_assert_memory_equal(sizeof(before), &before, &link->session);
    }
    DfcReaderExchange exchange;
    DfcReaderOptions mac = {.comm_mode = DFC_COMM_MAC};
    munit_assert_int(
        dfc_reader_exchange_begin(&exchange, &link->session, link->framing, &command, &mac),
        ==,
        DfcReaderOk);
}

static MunitResult
    test_commit_reader_id_requires_mac_mode(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;

    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, sizeof(AES_KEY_0)),
        ==,
        DfcReaderOk);
    assert_commit_reader_id_requires_mac(&link);
    link_close(&link);

#if DFC_ENABLE_EV2_SECURE_MESSAGING
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    assert_commit_reader_id_requires_mac(&link);
    link_close(&link);
#endif
    return MUNIT_OK;
}

static MunitResult
    test_ev2_change_file_settings_effective_comm(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

    DfcFile* file = dfc_credential_find_file_in_app(&link.credential, 0, FileFull);
    munit_assert_not_null(file);
    DfcCommand command;
    DfcReaderExchange exchange;

    munit_assert_int(
        dfc_command_change_file_settings(&command, FileFull, DFC_COMM_ENCIPHERED, 0x000E, NULL, 0),
        ==,
        DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_ENCIPHERED, &exchange), ==, DfcReaderOk);
    munit_assert_uint16(link.session.ev2_command_counter, ==, 1);
    munit_assert_uint16(link.picc->emulator->ev2_command_counter, ==, 1);
    munit_assert_uint16(file->access_rights, ==, 0x000E);

    munit_assert_int(
        dfc_command_change_file_settings(&command, FileFull, DFC_COMM_MAC, 0x000E, NULL, 0),
        ==,
        DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &exchange), ==, DfcReaderOk);
    munit_assert_uint16(link.session.ev2_command_counter, ==, 2);
    munit_assert_uint16(link.picc->emulator->ev2_command_counter, ==, 2);
    munit_assert_uint8(file->comm_settings, ==, DFC_COMM_MAC);
    munit_assert_uint16(file->access_rights, ==, 0x000E);

    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_ev2_change_key_settings(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

    DfcApplication* app = dfc_credential_get_application(&link.credential, 0);
    munit_assert_not_null(app);
    const uint8_t settings = 0x0E;
    DfcCommand command;
    DfcReaderExchange exchange;
    munit_assert_int(
        dfc_command_change_key_settings(&command, &settings, sizeof(settings)), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_ENCIPHERED, &exchange), ==, DfcReaderOk);
    munit_assert_uint8(app->key_settings_1, ==, settings);
    munit_assert_uint16(link.session.ev2_command_counter, ==, 1);
    munit_assert_uint16(link.picc->emulator->ev2_command_counter, ==, 1);
    link_close(&link);
    return MUNIT_OK;
}

// EV2 ChangeKey must apply the same per-key rules as native ChangeKey. Key 0
// (the application master key) can only be changed by a session authenticated as
// key 0 and only while the master-key-changeable bit is set. Before this was
// enforced, the EV2 path skipped that rule: with the bit cleared the master could
// still change key 0, and a key named in the change-key field could change key 0
// when it knew the old value. In both cases the key must stay as it was.
static MunitResult
    test_ev2_change_key_applies_the_per_key_rules(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    const uint8_t new_key[16] = {
        0x70,
        0x71,
        0x72,
        0x73,
        0x74,
        0x75,
        0x76,
        0x77,
        0x78,
        0x79,
        0x7A,
        0x7B,
        0x7C,
        0x7D,
        0x7E,
        0x7F};
    DfcCommand command;
    DfcReaderExchange ex;

    // Case 1: the master-key-changeable bit is clear, so not even key 0 may do it.
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    DfcApplication* app = dfc_credential_get_application(&link.credential, 0);
    app->key_settings_1 = 0x0A;
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    munit_assert_int(
        dfc_reader_change_key_ev2_command(&link.session, 0, 0, new_key, NULL, 0x33, &command),
        ==,
        DfcReaderOk);
    (void)link_send(&link, &command, DFC_COMM_PLAIN, &ex);
    munit_assert_uint8(dfc_reader_result_status(&ex), ==, 0x9D);
    munit_assert_memory_equal(
        sizeof(AES_KEY_0), dfc_credential_key_const(&link.credential, app, 0), AES_KEY_0);
    link_close(&link);

    // Case 2: key 1 is allowed to change keys (change-key field 1) and knows the
    // old value of key 0, but key 0 is only ever changed by key 0.
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    app = dfc_credential_get_application(&link.credential, 0);
    app->key_settings_1 = 0x1F;
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 1, AES_KEY_1), ==, DfcReaderOk);
    munit_assert_int(
        dfc_reader_change_key_ev2_command(&link.session, 0, 0, new_key, AES_KEY_0, 0x33, &command),
        ==,
        DfcReaderOk);
    (void)link_send(&link, &command, DFC_COMM_PLAIN, &ex);
    // Another login could change it (hardware_physical_ev3_8k_key_changes.vec).
    munit_assert_uint8(dfc_reader_result_status(&ex), ==, DFC_STATUS_AUTHENTICATION_ERR);
    munit_assert_memory_equal(
        sizeof(AES_KEY_0), dfc_credential_key_const(&link.credential, app, 0), AES_KEY_0);
    link_close(&link);
    return MUNIT_OK;
}

static MunitResult test_ev2_change_key(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    // Application key encoding follows the selected application's type, not the
    // unrelated PICC master-key type.
    link.credential.picc_key_settings_2 = DFC_KEY_TYPE_DES_2K3DES | 0x01;
    DfcApplication* app = dfc_credential_get_application(&link.credential, 0);
    select_app(&link, AID_AES);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

    const uint8_t new_key_1[16] = {
        0x71,
        0x72,
        0x73,
        0x74,
        0x75,
        0x76,
        0x77,
        0x78,
        0x79,
        0x7A,
        0x7B,
        0x7C,
        0x7D,
        0x7E,
        0x7F,
        0x70};
    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(
        dfc_reader_change_key_ev2_command(
            &link.session, 0, 1, new_key_1, AES_KEY_1, 0x09, &command),
        ==,
        DfcReaderOk);
    uint8_t stored_key_before[DFC_AES_KEY_LENGTH];
    memcpy(
        stored_key_before,
        dfc_credential_key_const(&link.credential, app, 1),
        sizeof(stored_key_before));
    command.data[2 + DFC_AES_KEY_LENGTH + DFC_CHANGE_KEY_EV2_VERSION_LENGTH] ^= 0x01;
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderCardError);
    munit_assert_uint8(dfc_reader_result_status(&ex), ==, DFC_STATUS_INTEGRITY_ERROR);
    munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
    assert_ev2_emulator_session_wiped(link.picc->emulator);
    munit_assert_memory_equal(
        sizeof(stored_key_before),
        dfc_credential_key_const(&link.credential, app, 1),
        stored_key_before);
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    munit_assert_int(
        dfc_reader_change_key_ev2_command(
            &link.session, 0, 1, new_key_1, AES_KEY_1, 0x09, &command),
        ==,
        DfcReaderOk);
    DfcReaderStatus st = link_send(&link, &command, DFC_COMM_PLAIN, &ex);
    if(st != DfcReaderOk)
        munit_logf(MUNIT_LOG_WARNING, "status %02X", dfc_reader_result_status(&ex));
    munit_assert_int(st, ==, DfcReaderOk);
    munit_assert_true(dfc_reader_session_is_authenticated(&link.session));
    read_file(&link, FileMac, DFC_COMM_MAC, 0, 8);
    munit_assert_int(authenticate_ev2(&link, false, 1, new_key_1), ==, DfcReaderOk);

    // Key 1 may not change keys here; the application's ChangeKey key is key 0.
    munit_assert_int(
        dfc_reader_change_key_ev2_command(&link.session, 0, 1, AES_KEY_1, NULL, 0x0A, &command),
        ==,
        DfcReaderOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderCardError);
    munit_assert_uint8(dfc_reader_result_status(&ex), ==, DFC_STATUS_AUTHENTICATION_ERR);
    munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
    assert_ev2_emulator_session_wiped(link.picc->emulator);

    // The authenticated key itself: the card ends the session.
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    munit_assert_int(
        dfc_reader_change_key_ev2_command(&link.session, 0, 0, AES_KEY_1, NULL, 0x0A, &command),
        ==,
        DfcReaderOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_1), ==, DfcReaderOk);
    link_close(&link);
    return MUNIT_OK;
}

static uint8_t send_picc_master_change_key_ev2(
    Link* link,
    uint8_t requested_type,
    const uint8_t* new_key,
    size_t new_key_len) {
    uint8_t clear[DFC_MAX_KEY_LEN + DFC_CHANGE_KEY_EV2_VERSION_LENGTH];
    memcpy(clear, new_key, new_key_len);
    size_t clear_len = new_key_len;
    if(requested_type == DFC_KEY_TYPE_AES) clear[clear_len++] = 0x42;

    uint8_t encrypted[32];
    size_t encrypted_len = 0;
    munit_assert_true(dfc_ev2_encrypt_data(
        link->session.ev2_encryption_key,
        DfcEv2DirectionCommand,
        link->session.ev2_command_counter,
        link->session.ev2_transaction_identifier,
        clear,
        clear_len,
        encrypted,
        sizeof(encrypted),
        &encrypted_len));

    uint8_t secured_data[1 + sizeof(encrypted)];
    secured_data[0] = requested_type;
    memcpy(secured_data + 1, encrypted, encrypted_len);
    size_t secured_data_len = 1 + encrypted_len;
    uint8_t mac[DFC_WIRE_MAC_LENGTH];
    munit_assert_true(dfc_ev2_mac(
        link->session.ev2_mac_key,
        DFC_CMD_CHANGE_KEY,
        link->session.ev2_command_counter,
        link->session.ev2_transaction_identifier,
        secured_data,
        secured_data_len,
        NULL,
        0,
        mac));

    uint8_t apdu[6 + sizeof(secured_data) + sizeof(mac)];
    size_t apdu_len = 0;
    apdu[apdu_len++] = 0x90;
    apdu[apdu_len++] = DFC_CMD_CHANGE_KEY;
    apdu[apdu_len++] = 0x00;
    apdu[apdu_len++] = 0x00;
    apdu[apdu_len++] = (uint8_t)(secured_data_len + sizeof(mac));
    memcpy(apdu + apdu_len, secured_data, secured_data_len);
    apdu_len += secured_data_len;
    memcpy(apdu + apdu_len, mac, sizeof(mac));
    apdu_len += sizeof(mac);
    apdu[apdu_len++] = 0x00;

    uint8_t response[32];
    size_t response_len = 0;
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            link->picc, apdu, apdu_len, response, sizeof(response), &response_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(response_len, ==, 2);
    munit_assert_uint8(response[0], ==, 0x91);
    return response[1];
}

static MunitResult
    test_ev2_picc_master_key_type_change(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        uint8_t type;
        size_t key_len;
        bool type_changes;
    } cases[] = {
        {DFC_KEY_TYPE_DES_2K3DES, 16, true},
        {DFC_KEY_TYPE_3K3DES, 24, true},
        {DFC_KEY_TYPE_AES, 16, false},
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        static Link link;
        link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
        link.credential.picc_key_settings_2 = DFC_KEY_TYPE_AES | 0x01;
        link.credential.picc_key_len = DFC_AES_KEY_LENGTH;
        link.credential.picc_auth_command = DFC_CMD_AUTHENTICATE_AES;
        link.credential.picc_has_auth_commands = true;
        link.credential.picc_auth_commands = DFC_AUTH_COMMAND_EV2_FIRST;
        link.credential.picc_has_preferred_auth_command = true;
        link.credential.picc_preferred_auth_command = DFC_AUTH_COMMAND_EV2_FIRST;
        munit_assert_true(
            dfc_credential_keys_resize(&link.credential, NULL, 1, DFC_AES_KEY_LENGTH));
        munit_assert_true(
            dfc_credential_set_key(&link.credential, NULL, 0, AES_KEY_0, sizeof(AES_KEY_0)));
#if DFC_ENABLE_DELEGATED_APPLICATIONS
        link.credential.picc_has_dam_keys = true;
        memset(link.credential.picc_dam_auth_key, 0xA5, sizeof(link.credential.picc_dam_auth_key));
#endif
        munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);

        uint8_t new_key[DFC_MAX_KEY_LEN];
        for(size_t j = 0; j < cases[i].key_len; j++)
            new_key[j] = (uint8_t)(0x40 + j);
        munit_assert_uint8(
            send_picc_master_change_key_ev2(&link, cases[i].type, new_key, cases[i].key_len),
            ==,
            DFC_STATUS_OK);
        munit_assert_uint8(
            link.credential.picc_key_settings_2 & DFC_KEY_TYPE_MASK, ==, cases[i].type);
        munit_assert_size(link.credential.picc_key_len, ==, cases[i].key_len);
        munit_assert_memory_equal(
            cases[i].key_len, dfc_credential_key_const(&link.credential, NULL, 0), new_key);
        munit_assert_uint8(
            link.credential.picc_auth_commands,
            ==,
            cases[i].type_changes ?
                dfc_credential_default_picc_auth_commands(
                    link.credential.picc_key_settings_2, link.credential.card.generation) :
                DFC_AUTH_COMMAND_EV2_FIRST);
        uint8_t expected_auth_command =
            cases[i].type == DFC_KEY_TYPE_AES    ? DFC_CMD_AUTHENTICATE_AES :
            cases[i].type == DFC_KEY_TYPE_3K3DES ? DFC_CMD_AUTHENTICATE_ISO :
                                                   DFC_CMD_AUTHENTICATE_LEGACY;
        munit_assert_uint8(link.credential.picc_auth_command, ==, expected_auth_command);
        munit_assert_int(
            link.credential.picc_has_preferred_auth_command,
            ==,
            cases[i].type_changes ? false : true);
        if(cases[i].type_changes)
            munit_assert_uint8(link.credential.picc_preferred_auth_command, ==, 0);
        else
            munit_assert_uint8(
                link.credential.picc_preferred_auth_command, ==, DFC_AUTH_COMMAND_EV2_FIRST);
        DfcCredential persistable;
        dfc_credential_clear(&persistable);
        persistable.uid_len = link.credential.uid_len;
        memcpy(persistable.uid, link.credential.uid, link.credential.uid_len);
        persistable.card.generation = link.credential.card.generation;
        persistable.card.storage = 2048;
        persistable.picc_key_settings_1 = 0x0F;
        persistable.picc_key_settings_2 = link.credential.picc_key_settings_2;
        persistable.picc_auth_command = link.credential.picc_auth_command;
        persistable.picc_has_auth_commands = link.credential.picc_has_auth_commands;
        persistable.picc_auth_commands = link.credential.picc_auth_commands;
        persistable.picc_has_preferred_auth_command =
            link.credential.picc_has_preferred_auth_command;
        persistable.picc_preferred_auth_command = link.credential.picc_preferred_auth_command;
        munit_assert_true(
            dfc_credential_keys_resize(&persistable, NULL, 1, link.credential.picc_key_len));
        munit_assert_true(dfc_credential_set_key(
            &persistable,
            NULL,
            0,
            dfc_credential_key_const(&link.credential, NULL, 0),
            link.credential.picc_key_len));
        munit_assert_int(dfc_credential_validate_model(&persistable), ==, DfcModelOk);
        size_t encoded_size = 0;
        munit_assert_int(dfc_der_encoded_size(&persistable, &encoded_size), ==, DfcDerOk);
        uint8_t* encoded = malloc(encoded_size);
        munit_assert_not_null(encoded);
        size_t encoded_len = 0;
        munit_assert_int(
            dfc_der_encode(&persistable, encoded, encoded_size, &encoded_len), ==, DfcDerOk);
        munit_assert_size(encoded_len, ==, encoded_size);
        free(encoded);
#if DFC_ENABLE_DELEGATED_APPLICATIONS
        munit_assert_int(
            link.credential.picc_has_dam_keys, ==, cases[i].type_changes ? false : true);
#endif
        munit_assert_false(link.picc->emulator->ev2_session_active);
        munit_assert_true(link.picc->emulator->ev2_response_plain);
        assert_ev2_session_secrets_wiped(link.picc->emulator);
        dfc_reader_session_clear(&link.session);
        DfcReaderStatus reauth =
            cases[i].type_changes ?
                authenticate(&link, expected_auth_command, 0, new_key, cases[i].key_len) :
                authenticate_ev2(&link, true, 0, new_key);
        if(reauth != DfcReaderOk)
            munit_logf(
                MUNIT_LOG_WARNING,
                "type %02X command %02X status %d auth mask %02X",
                cases[i].type,
                expected_auth_command,
                reauth,
                link.credential.picc_auth_commands);
        munit_assert_int(reauth, ==, DfcReaderOk);
        link_close(&link);
    }

    static Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    link.credential.picc_key_settings_2 = DFC_KEY_TYPE_AES | 0x01;
    link.credential.picc_key_len = DFC_AES_KEY_LENGTH;
    link.credential.picc_auth_command = DFC_CMD_AUTHENTICATE_AES;
    link.credential.picc_has_auth_commands = true;
    link.credential.picc_auth_commands = dfc_credential_default_auth_commands(
        link.credential.picc_key_settings_2, link.credential.card.generation);
    munit_assert_true(dfc_credential_keys_resize(&link.credential, NULL, 1, DFC_AES_KEY_LENGTH));
    munit_assert_true(
        dfc_credential_set_key(&link.credential, NULL, 0, AES_KEY_0, sizeof(AES_KEY_0)));
    munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
    munit_assert_uint8(
        send_picc_master_change_key_ev2(&link, DFC_KEY_TYPE_MASK, AES_KEY_1, sizeof(AES_KEY_1)),
        ==,
        DFC_STATUS_PARAMETER_ERROR);
    munit_assert_uint8(
        link.credential.picc_key_settings_2 & DFC_KEY_TYPE_MASK, ==, DFC_KEY_TYPE_AES);
    munit_assert_memory_equal(
        sizeof(AES_KEY_0), dfc_credential_key_const(&link.credential, NULL, 0), AES_KEY_0);
    link_close(&link);
    return MUNIT_OK;
}
#endif

static MunitResult
    test_ev1_picc_master_key_type_change(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        uint8_t source_type;
        size_t source_len;
        uint8_t auth_command;
    } cases[] = {
        {DFC_KEY_TYPE_DES_2K3DES, 16, DFC_CMD_AUTHENTICATE_LEGACY},
        {DFC_KEY_TYPE_DES_2K3DES, 16, DFC_CMD_AUTHENTICATE_ISO},
        {DFC_KEY_TYPE_3K3DES, 24, DFC_CMD_AUTHENTICATE_ISO},
    };
    static const DfcReaderFraming framings[] = {
        DfcReaderFramingIso7816,
        DfcReaderFramingNative,
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        for(size_t framing = 0; framing < sizeof(framings) / sizeof(framings[0]); framing++) {
            static Link link;
            link_open(&link, DfcGenerationEv3, framings[framing]);
            link.credential.picc_key_settings_2 = cases[i].source_type | 0x01;
            link.credential.picc_key_len = cases[i].source_len;
            link.credential.picc_auth_command = cases[i].auth_command;
            link.credential.picc_has_auth_commands = true;
            link.credential.picc_auth_commands = dfc_credential_default_auth_commands(
                link.credential.picc_key_settings_2, link.credential.card.generation);
            munit_assert_true(
                dfc_credential_keys_resize(&link.credential, NULL, 1, cases[i].source_len));
            const uint8_t source_key[DFC_MAX_KEY_LEN] = {0};
            munit_assert_true(dfc_credential_set_key(
                &link.credential, NULL, 0, source_key, cases[i].source_len));
            munit_assert_int(
                authenticate(&link, cases[i].auth_command, 0, source_key, cases[i].source_len),
                ==,
                DfcReaderOk);

            uint8_t cryptogram[64];
            size_t cryptogram_len = 0;
            munit_assert_int(
                dfc_reader_change_key_cryptogram(
                    &link.session,
                    DFC_KEY_TYPE_AES,
                    AES_KEY_1,
                    sizeof(AES_KEY_1),
                    NULL,
                    true,
                    0x42,
                    cryptogram,
                    sizeof(cryptogram),
                    &cryptogram_len),
                ==,
                DfcReaderOk);
            DfcCommand command;
            DfcReaderExchange exchange;
            munit_assert_int(
                dfc_command_change_key(&command, DFC_KEY_TYPE_AES, cryptogram, cryptogram_len),
                ==,
                DfcCommandOk);
            DfcReaderStatus change_status = link_send(&link, &command, DFC_COMM_PLAIN, &exchange);
            if(change_status != DfcReaderOk) {
                munit_logf(
                    MUNIT_LOG_WARNING,
                    "case %zu framing %zu reader %d card %02X",
                    i,
                    framing,
                    change_status,
                    dfc_reader_result_status(&exchange));
            }
            munit_assert_int(change_status, ==, DfcReaderOk);
            munit_assert_uint8(
                link.credential.picc_key_settings_2 & DFC_KEY_TYPE_MASK, ==, DFC_KEY_TYPE_AES);
            munit_assert_size(link.credential.picc_key_len, ==, DFC_AES_KEY_LENGTH);
            munit_assert_memory_equal(
                sizeof(AES_KEY_1), dfc_credential_key_const(&link.credential, NULL, 0), AES_KEY_1);
            munit_assert_false(dfc_reader_session_is_authenticated(&link.session));
            munit_assert_int(
                authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_1, sizeof(AES_KEY_1)),
                ==,
                DfcReaderOk);
            link_close(&link);
        }
    }
    return MUNIT_OK;
}

static MunitResult
    test_ev1_change_key_settings_is_enciphered(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;

    static Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    link.credential.picc_key_settings_1 = 0x0F;
    link.credential.picc_key_settings_2 = DFC_KEY_TYPE_DES_2K3DES | 0x01;
    link.credential.picc_key_len = 16;
    link.credential.picc_auth_command = DFC_CMD_AUTHENTICATE_ISO;
    link.credential.picc_has_auth_commands = true;
    link.credential.picc_auth_commands = dfc_credential_default_auth_commands(
        link.credential.picc_key_settings_2, link.credential.card.generation);
    munit_assert_true(dfc_credential_keys_resize(&link.credential, NULL, 1, 16));
    const uint8_t key[16] = {0};
    munit_assert_true(dfc_credential_set_key(&link.credential, NULL, 0, key, sizeof(key)));
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_ISO, 0, key, sizeof(key)), ==, DfcReaderOk);

    DfcCommand command;
    DfcReaderExchange exchange;
    const uint8_t settings[] = {0x0E};
    munit_assert_int(
        dfc_command_change_key_settings(&command, settings, sizeof(settings)), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_ENCIPHERED, &exchange), ==, DfcReaderOk);
    munit_assert_uint8(link.credential.picc_key_settings_1, ==, 0x0E);

    link_close(&link);
    return MUNIT_OK;
}

#if DFC_ENABLE_PROXIMITY_CHECK
static MunitResult test_proximity_check(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv3, DfcReaderFramingIso7816);
    const uint8_t key[16] = {
        0x0A,
        0x0B,
        0x0C,
        0x0D,
        0x0E,
        0x0F,
        0x10,
        0x11,
        0x12,
        0x13,
        0x14,
        0x15,
        0x16,
        0x17,
        0x18,
        0x19};
    link.credential.picc_has_proximity_key = true;
    memcpy(link.credential.picc_proximity_key, key, sizeof(key));
    link.credential.picc_proximity_option = 0x00;
    link.credential.picc_proximity_published_response_time = 0x0102;

    DfcCommand command;
    DfcReaderExchange ex;
    munit_assert_int(dfc_command_prepare_proximity_check(&command), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    munit_assert_uint8(dfc_reader_result_status(&ex), ==, DFC_STATUS_SPECIAL_SUCCESS);
    size_t published_len = 0;
    const uint8_t* published_data = dfc_reader_result_data(&ex, &published_len);
    uint8_t published[4];
    munit_assert_size(published_len, ==, 3);
    memcpy(published, published_data, published_len);

    uint8_t transcript[DFC_PROXIMITY_TRANSCRIPT_MAX];
    size_t transcript_len = 0;
    for(size_t round = 0; round < 2; round++) {
        uint8_t challenge[1 + 4];
        challenge[0] = 4;
        for(size_t i = 0; i < 4; i++)
            challenge[1 + i] = (uint8_t)(0xC0 + round * 4 + i);
        munit_assert_int(
            dfc_command_proximity_check(&command, challenge, sizeof(challenge)), ==, DfcCommandOk);
        munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
        size_t answer_len = 0;
        const uint8_t* answer = dfc_reader_result_data(&ex, &answer_len);
        munit_assert_size(answer_len, ==, 4);
        memcpy(transcript + transcript_len, answer, 4);
        memcpy(transcript + transcript_len + 4, challenge + 1, 4);
        transcript_len += 8;
    }

    uint8_t mac[8];
    munit_assert_true(dfc_reader_proximity_check_mac(
        key, false, published, published_len, transcript, transcript_len, mac));
    munit_assert_int(
        dfc_command_verify_proximity_check(&command, mac, sizeof(mac)), ==, DfcCommandOk);
    munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
    size_t card_mac_len = 0;
    const uint8_t* card_mac = dfc_reader_result_data(&ex, &card_mac_len);
    munit_assert_true(dfc_reader_proximity_check_mac(
        key, true, published, published_len, transcript, transcript_len, mac));
    munit_assert_size(card_mac_len, ==, sizeof(mac));
    munit_assert_memory_equal(sizeof(mac), card_mac, mac);
    link_close(&link);
    return MUNIT_OK;
}
#endif

#if DFC_ENABLE_VIRTUAL_CARD
static MunitResult test_virtual_card_select(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    DfcCredential* c = &link.credential;
    const uint8_t iid[] = {0xF0, 0x01, 0x02, 0x03, 0x04};
    const uint8_t enc_key[16] = {
        0x21,
        0x22,
        0x23,
        0x24,
        0x25,
        0x26,
        0x27,
        0x28,
        0x29,
        0x2A,
        0x2B,
        0x2C,
        0x2D,
        0x2E,
        0x2F,
        0x20};
    const uint8_t mac_key[16] = {
        0x31,
        0x32,
        0x33,
        0x34,
        0x35,
        0x36,
        0x37,
        0x38,
        0x39,
        0x3A,
        0x3B,
        0x3C,
        0x3D,
        0x3E,
        0x3F,
        0x30};
    c->virtual_card_configured = true;
    c->virtual_card_authentication_mandatory = true;
    memcpy(c->virtual_card_installation_id, iid, sizeof(iid));
    c->virtual_card_installation_id_len = sizeof(iid);
    memcpy(c->virtual_card_select_encryption_key, enc_key, sizeof(enc_key));
    memcpy(c->virtual_card_select_mac_key, mac_key, sizeof(mac_key));
    c->virtual_card_information = 0x5A;
    c->virtual_card_uid_len = 7;
    memcpy(c->virtual_card_uid, c->uid, 7);

    uint8_t apdu[32];
    size_t apdu_len = 0;
    munit_assert_int(
        dfc_reader_virtual_card_select_apdu(iid, sizeof(iid), apdu, sizeof(apdu), &apdu_len),
        ==,
        DfcReaderOk);
    uint8_t rx[64];
    size_t rx_len = 0;
    DfcVirtualPiccSession session_before = *link.picc;
    DfcEmulator emulator_before = *link.picc->emulator;
    for(size_t capacity = 0; capacity < DFC_ISO7816_STATUS_WORD_LENGTH; capacity++) {
        rx_len = SIZE_MAX;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(link.picc, apdu, apdu_len, rx, capacity, &rx_len),
            ==,
            DfcVirtualPiccStatusBufferTooSmall);
        munit_assert_size(rx_len, ==, 0);
        munit_assert_memory_equal(sizeof(session_before), &session_before, link.picc);
        munit_assert_memory_equal(sizeof(emulator_before), &emulator_before, link.picc->emulator);
    }
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(link.picc, apdu, apdu_len, rx, sizeof(rx), &rx_len),
        ==,
        DfcVirtualPiccStatusOk);
    uint8_t challenge[16];
    uint8_t clear[16];
    munit_assert_int(
        dfc_reader_virtual_card_open(enc_key, rx, rx_len, challenge, clear), ==, DfcReaderOk);
    munit_assert_uint8(clear[0], ==, 0x5A);
    munit_assert_memory_equal(7, clear + 3, c->uid);

    munit_assert_int(
        dfc_reader_virtual_card_authenticate_apdu(
            mac_key, challenge, clear, apdu, sizeof(apdu), &apdu_len),
        ==,
        DfcReaderOk);
    session_before = *link.picc;
    emulator_before = *link.picc->emulator;
    for(size_t capacity = 0; capacity < DFC_ISO7816_STATUS_WORD_LENGTH; capacity++) {
        rx_len = SIZE_MAX;
        munit_assert_int(
            dfc_virtual_picc_iso_dep_exchange(link.picc, apdu, apdu_len, rx, capacity, &rx_len),
            ==,
            DfcVirtualPiccStatusBufferTooSmall);
        munit_assert_size(rx_len, ==, 0);
        munit_assert_memory_equal(sizeof(session_before), &session_before, link.picc);
        munit_assert_memory_equal(sizeof(emulator_before), &emulator_before, link.picc->emulator);
    }
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(link.picc, apdu, apdu_len, rx, sizeof(rx), &rx_len),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(rx_len, ==, 2);
    munit_assert_uint8(rx[0], ==, 0x90);
    munit_assert_true(link.picc->emulator->virtual_card_selected);
    link_close(&link);
    return MUNIT_OK;
}
#endif

#if DFC_ENABLE_DELEGATED_APPLICATIONS
static MunitResult test_delegated_application(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    link_open(&link, DfcGenerationEv2, DfcReaderFramingIso7816);
    DfcCredential* c = &link.credential;
    // The quota has to fit on the card.
    c->card.storage = DfcStorage8KByteCount;
    const uint8_t dam_auth[16] = {
        0x41,
        0x42,
        0x43,
        0x44,
        0x45,
        0x46,
        0x47,
        0x48,
        0x49,
        0x4A,
        0x4B,
        0x4C,
        0x4D,
        0x4E,
        0x4F,
        0x40};
    const uint8_t dam_mac[16] = {
        0x51,
        0x52,
        0x53,
        0x54,
        0x55,
        0x56,
        0x57,
        0x58,
        0x59,
        0x5A,
        0x5B,
        0x5C,
        0x5D,
        0x5E,
        0x5F,
        0x50};
    const uint8_t dam_enc[16] = {
        0x61,
        0x62,
        0x63,
        0x64,
        0x65,
        0x66,
        0x67,
        0x68,
        0x69,
        0x6A,
        0x6B,
        0x6C,
        0x6D,
        0x6E,
        0x6F,
        0x60};
    // EV2 authentication at the PICC level needs an AES master key.
    c->picc_key_settings_2 = DFC_KEY_TYPE_AES | 1;
    c->picc_auth_command = DFC_CMD_AUTHENTICATE_AES;
    c->picc_has_auth_commands = true;
    c->picc_auth_commands = DFC_AUTH_COMMAND_AES | DFC_AUTH_COMMAND_EV2_FIRST;
    munit_assert_true(dfc_credential_keys_resize(c, NULL, 1, 16));
    c->picc_has_dam_keys = true;
    memcpy(c->picc_dam_auth_key, dam_auth, 16);
    memcpy(c->picc_dam_mac_key, dam_mac, 16);
    memcpy(c->picc_dam_encryption_key, dam_enc, 16);

    const uint8_t picc[3] = {0x00, 0x00, 0x00};
    select_app(&link, picc);
    munit_assert_int(
        authenticate_ev2(&link, true, DFC_DAM_AUTH_KEY_NUMBER, dam_auth), ==, DfcReaderOk);
    DfcCommandCreateDelegatedApplication app = {
        {0x0A, 0x0B, 0x0C}, 0x0001, 0x00, 0x0040, 0x0F, DFC_KEY_TYPE_AES | 1};
    const uint8_t prefix[7] = {1, 2, 3, 4, 5, 6, 7};
    const uint8_t initial[16] = {
        0xAB,
        0xAB,
        0xAB,
        0xAB,
        0xAB,
        0xAB,
        0xAB,
        0xAB,
        0xCD,
        0xCD,
        0xCD,
        0xCD,
        0xCD,
        0xCD,
        0xCD,
        0xCD};
    DfcReaderExchange ex;
    munit_assert_int(
        dfc_reader_create_delegated_application_begin(
            &ex,
            &link.session,
            link.framing,
            &app,
            dam_enc,
            dam_mac,
            prefix,
            initial,
            sizeof(initial),
            0x03),
        ==,
        DfcReaderOk);
    const size_t allocations_before = dfc_host_allocation_count(DfcAllocByteBuf);
    // No storage is needed after the two long-lived emulator allocations. If a
    // command-local allocation returns, this injection makes the exchange fail.
    dfc_host_fail_next_allocation(DfcAllocByteBuf);
    DfcReaderStatus st = link_run(&link, &ex);
    if(st != DfcReaderOk)
        munit_logf(MUNIT_LOG_WARNING, "status %02X", dfc_reader_result_status(&ex));
    munit_assert_int(st, ==, DfcReaderOk);
    munit_assert_size(dfc_host_allocation_count(DfcAllocByteBuf), ==, allocations_before);
    // Prove that the injected failure was not consumed by the delegated command.
    munit_assert_null(dfc_platform_alloc(1, DfcAllocByteBuf));
    munit_assert_uint16(link.session.ev2_command_counter, ==, 1);

    const uint8_t aid[3] = {0x0C, 0x0B, 0x0A};
    select_app(&link, aid);
    munit_assert_int(
        authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, initial, 16), ==, DfcReaderOk);
    link_close(&link);
    return MUNIT_OK;
}
#endif

// One message in 256 has a CRC that ends in 00 and then also agrees one octet early.
// Enough messages go each way here to meet several of those.
static MunitResult
    test_enciphered_lengths_are_the_announced_ones(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        const uint8_t* aid;
        uint8_t cipher;
        const uint8_t* key;
    } SESSIONS[] = {
        {AID_AES, DFC_CMD_AUTHENTICATE_AES, AES_KEY_0},
        {AID_D40, DFC_CMD_AUTHENTICATE_LEGACY, DES_KEY_0},
    };
    static Link link;
    DfcReaderExchange ex;
    DfcCommand command;
    for(size_t s = 0; s < sizeof(SESSIONS) / sizeof(SESSIONS[0]); s++) {
        link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
        select_app(&link, SESSIONS[s].aid);
        munit_assert_int(
            authenticate(&link, SESSIONS[s].cipher, 0, SESSIONS[s].key, 16), ==, DfcReaderOk);
        for(unsigned round = 0; round < 1500; round++) {
            uint8_t clear[13];
            for(size_t i = 0; i < sizeof(clear); i++)
                clear[i] = (uint8_t)((round >> ((i & 1) * 8)) ^ (i * 37));
            dfc_command_write_data(&command, FileFull, 0, clear, sizeof(clear));
            munit_assert_int(
                link_send(&link, &command, DFC_COMM_ENCIPHERED, &ex), ==, DfcReaderOk);
            dfc_command_read_data(&command, FileFull, 0, sizeof(clear));
            munit_assert_int(
                link_send(&link, &command, DFC_COMM_ENCIPHERED, &ex), ==, DfcReaderOk);
            size_t got = 0;
            const uint8_t* read = dfc_reader_result_data(&ex, &got);
            munit_assert_size(got, ==, sizeof(clear));
            munit_assert_memory_equal(sizeof(clear), read, clear);
        }
        // Settings, whose length shows only once they are deciphered.
        static const uint8_t RIGHTS[] = {0x0, 0x1, 0xE, 0xF};
        for(uint8_t file = FilePlain; file <= FileLong; file++) {
            for(unsigned pick = 0; pick < 4 * 4 * 4 * 3; pick++) {
                static const uint8_t MODES[] = {DFC_COMM_PLAIN, DFC_COMM_MAC, DFC_COMM_ENCIPHERED};
                const uint16_t rights =
                    (uint16_t)((RIGHTS[pick & 3] << 12) | (RIGHTS[(pick >> 2) & 3] << 8) |
                               (RIGHTS[(pick >> 4) & 3] << 4));
                dfc_command_change_file_settings(
                    &command, file, MODES[pick / 64], rights, NULL, 0);
                munit_assert_int(
                    link_send(&link, &command, DFC_COMM_ENCIPHERED, &ex), ==, DfcReaderOk);
            }
        }
        link_close(&link);
    }
    return MUNIT_OK;
}

#if DFC_ENABLE_EV2_SECURE_MESSAGING
// A plain file answers in several frames inside an EV2 session, and the read counts once.
static MunitResult test_ev2_plain_reads_span_frames(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    for(int framing = 0; framing < 2; framing++) {
        for(uint32_t length = 40; length <= 300; length += 20) {
            link_open(
                &link,
                DfcGenerationEv2,
                framing ? DfcReaderFramingNative : DfcReaderFramingIso7816);
            add_data_file(&link.credential, 0, 9, DFC_COMM_PLAIN, 300);
            select_app(&link, AID_AES);
            munit_assert_int(authenticate_ev2(&link, true, 0, AES_KEY_0), ==, DfcReaderOk);
            DfcCommand command;
            DfcReaderExchange ex;
            dfc_command_read_data(&command, 9, 0, length);
            munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
            size_t got = 0;
            const uint8_t* read = dfc_reader_result_data(&ex, &got);
            munit_assert_size(got, ==, length);
            for(uint32_t i = 0; i < length; i++)
                munit_assert_uint8(read[i], ==, (uint8_t)(0x90 + i));
            // The next MAC fits only when both sides counted the same.
            dfc_command_read_data(&command, FileMac, 0, 8);
            munit_assert_int(link_send(&link, &command, DFC_COMM_MAC, &ex), ==, DfcReaderOk);
            link_close(&link);
        }
    }
    return MUNIT_OK;
}
#endif

#if DFC_ENABLE_RECORD_FILES && DFC_ENABLE_DER_ENCODER && DFC_ENABLE_DER_DECODER && \
    DFC_ENABLE_TEXT_CODEC
// A record file with room left can be read and written after the card was saved and loaded.
static MunitResult test_saved_record_files_still_work(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Link link;
    static uint8_t encoded[8192], again[8192];
    static char text[65536];
    static DfcCredential loaded;
    uint8_t record[16] = {1, 2, 3};
    DfcReaderExchange ex;
    DfcCommand command;
    for(int as_text = 0; as_text < 2; as_text++) {
        for(unsigned written = 0; written <= 5; written++) {
            link_open(&link, DfcGenerationEv1, DfcReaderFramingIso7816);
            for(size_t i = 0; i < link.credential.num_files; i++) {
                DfcFile* file = &link.credential.files[i];
                if(file->type == DFC_FILE_TYPE_STANDARD_DATA)
                    munit_assert_true(dfc_file_set_declared_size(file, (uint32_t)file->data_len));
                file->contents_complete = true;
            }
            select_app(&link, AID_AES);
            authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, 16);
            memset(&command, 0, sizeof(command));
            command.ins = DFC_CMD_CREATE_LINEAR_RECORD_FILE;
            const uint8_t settings[] = {9, 0, 0, 0, sizeof(record), 0, 0, 5, 0, 0};
            memcpy(command.data, settings, sizeof(settings));
            command.data_len = sizeof(settings);
            munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
            // A file behind it moves when the records get their room back.
            add_data_file(&link.credential, 0, 10, DFC_COMM_PLAIN, 32);
            DfcFile* behind = dfc_credential_find_file_in_app(&link.credential, 0, 10);
            munit_assert_true(dfc_file_set_declared_size(behind, 32));
            behind->contents_complete = true;
            for(unsigned i = 0; i < written; i++) {
                record[0] = (uint8_t)i;
                dfc_command_write_record(&command, 9, 0, record, sizeof(record), false);
                munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
                dfc_command_commit_transaction(&command);
                munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
            }
            size_t length = 0, text_length = 0, again_length = 0;
            munit_assert_int(
                dfc_der_encode(&link.credential, encoded, sizeof(encoded), &length), ==, DfcDerOk);
            if(as_text) {
                munit_assert_int(
                    dfc_text_write(&link.credential, text, sizeof(text), &text_length),
                    ==,
                    DfcTextOk);
                munit_assert_int(dfc_text_parse(&loaded, text, text_length, NULL), ==, DfcTextOk);
            } else {
                munit_assert_int(dfc_der_decode(&loaded, encoded, length), ==, DfcDerOk);
            }
            munit_assert_int(
                dfc_der_encode(&loaded, again, sizeof(again), &again_length), ==, DfcDerOk);
            munit_assert_size(again_length, ==, length);
            munit_assert_memory_equal(length, again, encoded);
            link_close(&link);

            dfc_credential_copy_model(&link.credential, &loaded);
            link.picc = dfc_virtual_picc_session_alloc(&link.credential);
            munit_assert_not_null(link.picc);
            DfcVirtualPiccActivation activation;
            dfc_virtual_picc_scan_iso14443a(link.picc, &activation);
            dfc_reader_session_init(&link.session);
            select_app(&link, AID_AES);
            authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, 16);
            record[0] = (uint8_t)written;
            dfc_command_write_record(&command, 9, 0, record, sizeof(record), false);
            const DfcReaderStatus wrote = link_send(&link, &command, DFC_COMM_PLAIN, &ex);
            munit_assert_int(wrote, ==, written < 5 ? DfcReaderOk : DfcReaderCardError);
            if(wrote == DfcReaderOk) {
                dfc_command_commit_transaction(&command);
                munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
            }
            const size_t count = written < 5 ? written + 1 : 5;
            authenticate(&link, DFC_CMD_AUTHENTICATE_AES, 0, AES_KEY_0, 16);
            dfc_command_read_records(&command, 9, 0, 0, false);
            munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
            size_t got = 0;
            const uint8_t* read = dfc_reader_result_data(&ex, &got);
            munit_assert_size(got, ==, count * sizeof(record));
            for(size_t i = 0; i < count; i++)
                munit_assert_uint8(read[i * sizeof(record)], ==, (uint8_t)i);
            dfc_command_read_data(&command, 10, 0, 32);
            munit_assert_int(link_send(&link, &command, DFC_COMM_PLAIN, &ex), ==, DfcReaderOk);
            read = dfc_reader_result_data(&ex, &got);
            munit_assert_size(got, ==, 32);
            for(size_t i = 0; i < 32; i++)
                munit_assert_uint8(read[i], ==, (uint8_t)(0xA0 + i));
            link_close(&link);
        }
    }
    return MUNIT_OK;
}
#endif

static MunitTest tests[] = {
    {"/enciphered-lengths-are-the-announced-ones",
     test_enciphered_lengths_are_the_announced_ones,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    {"/ev2-plain-reads-span-frames",
     test_ev2_plain_reads_span_frames,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
#if DFC_ENABLE_RECORD_FILES && DFC_ENABLE_DER_ENCODER && DFC_ENABLE_DER_DECODER && \
    DFC_ENABLE_TEXT_CODEC
    {"/saved-record-files-still-work",
     test_saved_record_files_still_work,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
    {"/iso-append-record-helpers",
     test_iso_append_record_helpers,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/command-output-capacity-retries",
     test_command_output_capacity_retries,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/authentication-output-capacity-retries",
     test_authentication_output_capacity_retries,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/authentication-boundaries-match-shared-contract",
     test_authentication_boundaries_match_shared_contract,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/virtual-picc-output-capacity-retries",
     test_virtual_picc_output_capacity_retries,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/stream-state-deterministic-representation",
     test_stream_state_has_deterministic_representation,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/random-failures-are-atomic",
     test_random_failures_are_atomic,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/aborted-native-reauthentication-clears-authorization",
     test_aborted_native_reauthentication_clears_authorization,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/rejected-authentication-start-clears-authorization",
     test_rejected_authentication_start_clears_authorization,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/internal-response-overflow-is-terminal",
     test_internal_response_overflow_is_terminal,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/aes-session", test_aes_session, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/iso-session", test_iso_session, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/ev1-user-ats-length-marker",
     test_ev1_user_ats_uses_length_marker,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#if DFC_ENABLE_ISO7816_AUTH
    {"/iso7816-mutual-authentication",
     test_iso7816_mutual_authentication,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/iso7816-rejected-authentication-transitions",
     test_iso7816_rejected_authentication_transitions,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
    {"/3k3des-session", test_3k3des_session, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/d40-session", test_d40_session, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/d40-reader-rejects-empty-mac-response",
     test_d40_reader_rejects_empty_mac_response,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/d40-reader-rejects-empty-read-all-records-response",
     test_d40_reader_rejects_empty_read_all_records_response,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/native-framing", test_native_framing, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/native-proximity-round",
     test_native_proximity_round,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/native-command-chaining",
     test_native_command_chaining,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/multiframe-terminal-response-retires-unsent-command",
     test_multiframe_terminal_response_retires_unsent_command,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/authenticated-directory-framing",
     test_authenticated_directory_framing,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/long-plain-read", test_long_plain_read, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    {"/ev2-enciphered-chained-read",
     test_ev2_enciphered_chained_read,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev2-standard-change-other-key",
     test_ev2_standard_change_other_key,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev2-chained-enciphered-write",
     test_ev2_chained_enciphered_write,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev2-chained-standard-write-disable",
     test_ev2_chained_standard_write_disable,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
    {"/streamed-secure-write", test_streamed_secure_write, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/streamed-secure-record",
     test_streamed_secure_record,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/get-version-under-session",
     test_get_version_under_session,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/wrong-key-clears-session",
     test_wrong_key_clears_session,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/change-key", test_change_key, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/change-key-type-bits-are-authenticated",
     test_change_key_type_bits_are_authenticated,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev1-picc-master-key-type-change",
     test_ev1_picc_master_key_type_change,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev1-change-key-settings-is-enciphered",
     test_ev1_change_key_settings_is_enciphered,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/d40-change-key", test_d40_change_key, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/get-card-uid-uses-full-response-protection",
     test_get_card_uid_uses_full_response_protection,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    {"/authenticated-errors-are-plain-terminal",
     test_authenticated_errors_are_plain_terminal,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/interrupted-authenticated-chains-are-plain-terminal",
     test_interrupted_authenticated_chains_are_plain_terminal,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/reader-rejects-protected-terminal-errors",
     test_reader_rejects_protected_terminal_errors,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev2-invalid-command-is-plain-terminal",
     test_ev2_invalid_command_is_plain_terminal,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev2-invalid-full-command-is-plain-terminal",
     test_ev2_invalid_full_command_is_plain_terminal,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev2-full-read-errors-are-plain-terminal",
     test_ev2_full_read_errors_are_plain_terminal,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev2-session", test_ev2_session, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/nonfirst-login-follows-the-card",
     test_nonfirst_login_follows_the_card,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev2-change-file-settings-effective-comm",
     test_ev2_change_file_settings_effective_comm,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev2-change-key-settings",
     test_ev2_change_key_settings,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev2-change-key", test_ev2_change_key, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/ev2-picc-master-key-type-change",
     test_ev2_picc_master_key_type_change,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/ev2-change-key-applies-the-per-key-rules",
     test_ev2_change_key_applies_the_per_key_rules,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
    {"/delete-application-answer",
     test_delete_application_answer,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/commit-reader-id-requires-mac",
     test_commit_reader_id_requires_mac_mode,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#if DFC_ENABLE_PROXIMITY_CHECK
    {"/proximity-check", test_proximity_check, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {"/proximity-and-selection-edge-cases",
     test_reader_proximity_and_selection_edge_cases,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#if DFC_ENABLE_VIRTUAL_CARD
    {"/virtual-card-select", test_virtual_card_select, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    {"/delegated-application", test_delegated_application, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/dfc_reader", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[MUNIT_ARRAY_PARAM(argc + 1)]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
