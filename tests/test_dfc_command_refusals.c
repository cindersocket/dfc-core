// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
//
// Commands a card refuses, and what is left of the session afterwards.

#include "dfc_virtual_picc_test_helpers.h"

#include "dfc_emulator_i.h"

#include <string.h>

typedef struct {
    DfcCredential credential;
    DfcVirtualPiccSession* session;
    uint8_t reply[64];
    size_t reply_length;
} Bench;

static void bench_open(Bench* bench, uint8_t generation) {
    memset(bench, 0, sizeof(*bench));
    load_standard_credential(&bench->credential);
    bench->credential.card.generation = generation;
    bench->session = dfc_virtual_picc_session_alloc(&bench->credential);
    munit_assert_not_null(bench->session);
    DfcVirtualPiccActivation activation;
    munit_assert_int(
        dfc_virtual_picc_scan_iso14443a(bench->session, &activation), ==, DfcVirtualPiccStatusOk);
    // An EV3 can start inside an application.
    dfc_emulator_select_application(
        bench->session->emulator, DfcEmulatorSelectedApplicationPicc, 0);
}

static void bench_close(Bench* bench) {
    dfc_virtual_picc_session_free(bench->session);
}

// The status octet of a wrapped command.
static uint8_t send(Bench* bench, const uint8_t* command, size_t length) {
    munit_assert_int(
        dfc_virtual_picc_iso_dep_exchange(
            bench->session,
            command,
            length,
            bench->reply,
            sizeof(bench->reply),
            &bench->reply_length),
        ==,
        DfcVirtualPiccStatusOk);
    munit_assert_size(bench->reply_length, >=, 2);
    munit_assert_uint8(bench->reply[bench->reply_length - 2], ==, 0x91);
    return bench->reply[bench->reply_length - 1];
}

#define SEND(bench, ...) \
    send((bench), (const uint8_t[]){__VA_ARGS__}, sizeof((const uint8_t[]){__VA_ARGS__}))

static bool logged_in(const Bench* bench) {
    const DfcEmulator* emulator = bench->session->emulator;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(emulator->ev2_session_active) return true;
#endif
    return dfc_emulator_native_authentication_active(emulator);
}

#if DFC_ENABLE_EV2_SECURE_MESSAGING

// EV3 has two more keys at card level, and says so (hardware_physical_ev3_8k_ev2_picc_level.vec).
// With its four originality keys it starts a login that nothing completes
// (hardware_physical_ev3_4k_originality-ev2-first.vec).
static MunitResult test_missing_card_keys(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    for(uint8_t generation = DfcGenerationEv2; generation <= DfcGenerationEv3; generation++) {
        for(uint8_t key = 1; key < 0x20; key++) {
            Bench bench;
            bench_open(&bench, generation);
            // Both have keys 10 to 12, for delegated applications, not yet enabled.
            bool refused = (key >= 0x10 && key <= 0x12) ||
                           (generation == DfcGenerationEv3 && (key == 0x18 || key == 0x19));
            const bool originality = generation == DfcGenerationEv3 && key <= 4;
            munit_assert_uint8(
                SEND(&bench, 0x90, 0x71, 0, 0, 2, key, 0, 0),
                ==,
                originality ? DFC_CMD_ADDITIONAL_FRAME :
                refused     ? DFC_STATUS_PERMISSION_DENIED :
                              DFC_STATUS_NO_SUCH_KEY);
            if(originality) {
                uint8_t answer[6 + 32] = {0x90, DFC_CMD_ADDITIONAL_FRAME, 0, 0, 32};
                munit_assert_uint8(
                    send(&bench, answer, sizeof(answer)), ==, DFC_STATUS_AUTHENTICATION_ERR);
                munit_assert_false(logged_in(&bench));
            }
            bench_close(&bench);
        }
    }
    return MUNIT_OK;
}

// A malformed APDU ends an EV2 session like any other error.
static MunitResult test_malformed_ends_ev2_session(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Bench bench;
    bench_open(&bench, DfcGenerationEv3);
    bench.session->emulator->ev2_session_active = true;
    munit_assert_uint8(SEND(&bench, 0x90, 0x60, 0, 0, 2, 0), ==, DFC_STATUS_LENGTH_ERROR);
    munit_assert_false(logged_in(&bench));
    bench_close(&bench);
    return MUNIT_OK;
}

#endif

#if DFC_ENABLE_PROXIMITY_CHECK

static MunitResult test_proximity_without_prepare(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Bench bench;
    bench_open(&bench, DfcGenerationEv3);
    munit_assert_uint8(
        SEND(&bench, 0x90, DFC_CMD_PROXIMITY_CHECK, 0, 0, 1, 0, 0), ==, DFC_STATUS_NO_CHANGES);
    munit_assert_uint8(
        SEND(&bench, 0x90, DFC_CMD_PROXIMITY_CHECK, 0, 0, 2, 2, 0, 0), ==, DFC_STATUS_NO_CHANGES);
    munit_assert_uint8(
        SEND(&bench, 0x90, DFC_CMD_PROXIMITY_CHECK, 0, 0, 2, 1, 0, 0),
        ==,
        DFC_STATUS_PROXIMITY_KEY_DISABLED);
    munit_assert_uint8(
        SEND(&bench, 0x90, DFC_CMD_PROXIMITY_CHECK, 0, 0, 9, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0),
        ==,
        DFC_STATUS_PROXIMITY_KEY_DISABLED);
    munit_assert_uint8(
        SEND(&bench, 0x90, DFC_CMD_PROXIMITY_CHECK, 0, 0, 10, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0),
        ==,
        DFC_STATUS_NO_CHANGES);
    bench_close(&bench);
    return MUNIT_OK;
}

#endif

// The card key 00 is the only one whose number also names its type. A command for any
// other is measured against the type of the card (hardware_physical_ev3_8k_key_changes.vec).
static MunitResult test_change_key_lengths(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        uint8_t key, length, status;
    } cases[] = {
        {0x01, 24, DFC_STATUS_LENGTH_ERROR},
        {0x01, 32, DFC_STATUS_AUTHENTICATION_ERR},
        {0x00, 24, DFC_STATUS_AUTHENTICATION_ERR},
        {0x00, 16, DFC_STATUS_LENGTH_ERROR},
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        Bench bench;
        bench_open(&bench, DfcGenerationEv3);
        bench.credential.picc_key_settings_2 = DFC_KEY_TYPE_3K3DES | 1;
        uint8_t command[48] = {0x90, 0xC4, 0, 0, (uint8_t)(1 + cases[i].length), cases[i].key};
        munit_assert_uint8(
            send(&bench, command, (size_t)cases[i].length + 7), ==, cases[i].status);
        bench_close(&bench);
    }
    return MUNIT_OK;
}

// Only the later cards take an extended Le behind an empty body.
static MunitResult test_extended_le(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const uint8_t get_version[7] = {0x90, 0x60};
    for(uint8_t generation = DfcGenerationEv1; generation <= DfcGenerationEv3; generation++) {
        Bench bench;
        bench_open(&bench, generation);
        munit_assert_uint8(
            send(&bench, get_version, 7),
            ==,
            generation == DfcGenerationEv1 ? DFC_STATUS_LENGTH_ERROR : DFC_CMD_ADDITIONAL_FRAME);
        bench_close(&bench);

        bench_open(&bench, generation);
        munit_assert_uint8(send(&bench, get_version, 6), ==, DFC_STATUS_LENGTH_ERROR);
        bench_close(&bench);
    }
    return MUNIT_OK;
}

// Nothing of a session may be left in memory once the field is gone.
static MunitResult test_activation_wipes_session_keys(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const uint8_t key[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    static const DfcSecureMessaging blank;
    Bench bench;
    bench_open(&bench, DfcGenerationEv3);
    DfcSecureMessaging* session =
        dfc_secure_messaging_alloc(DFC_CMD_AUTHENTICATE_ISO, key, sizeof(key), NULL);
    munit_assert_not_null(session);
    bench.session->emulator->secure_messaging = session;
    dfc_emulator_reset_activation(bench.session->emulator);
    munit_assert_memory_equal(sizeof(blank), session, &blank);
    bench_close(&bench);
    return MUNIT_OK;
}

#define TEST(name, function) {name, function, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}

static MunitTest tests[] = {
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    TEST("/missing-card-keys", test_missing_card_keys),
    TEST("/malformed-ends-ev2-session", test_malformed_ends_ev2_session),
#endif
#if DFC_ENABLE_PROXIMITY_CHECK
    TEST("/proximity-without-prepare", test_proximity_without_prepare),
#endif
    TEST("/change-key-lengths", test_change_key_lengths),
    TEST("/extended-le", test_extended_le),
    TEST("/activation-wipes-session-keys", test_activation_wipes_session_keys),
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/dfc-command-refusals", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
