// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
//
// The Ultimate Magic Card, where the recordings in vectors/gen4 do not reach.

#include "munit/munit.h"

#include "dfc_gen4.h"
#include "dfc_port_host.h"

#include <string.h>

static uint8_t memory[DFC_GEN4_MEMORY_LENGTH + 16], store[DFC_GEN4_MEMORY_LENGTH + 16];
static uint8_t settings[DFC_GEN4_SETTINGS_LENGTH + 16];
static DfcGen4 card;
static DfcTypeAFrame reply;

static DfcGen4Config config_with(uint8_t* hidden) {
    memset(memory, 0xC5, sizeof(memory));
    memset(store, 0xC5, sizeof(store));
    memset(settings, 0xC5, sizeof(settings));
    for(size_t i = 0; i < DFC_GEN4_MEMORY_LENGTH; i++) {
        static const uint8_t trailer[] = {0xFF, 0x07, 0x80, 0x69};
        size_t column = i % 16;
        bool last = i < 128 * 16 ? i / 16 % 4 == 3 : i / 16 % 16 == 15;
        memory[i] = !last ? (uint8_t)i : column >= 6 && column < 10 ? trailer[column - 6] : 0xFF;
    }
    memcpy(store, memory, DFC_GEN4_MEMORY_LENGTH);
    memset(settings, 0, DFC_GEN4_SETTINGS_LENGTH);
    settings[DfcGen4Atqa] = 0x04;
    settings[DfcGen4Sak] = 0x08;
    settings[DfcGen4LastBlock] = 0xFF;
    return (DfcGen4Config){.memory = memory, .settings = settings, .store = hidden};
}

static void start(uint8_t* hidden) {
    const DfcGen4Config config = config_with(hidden);
    munit_assert_true(dfc_gen4_init(&card, &config));
}

static void send(const uint8_t* data, size_t length, bool crc) {
    DfcTypeAFrame request;
    dfc_type_a_reply(&request, data, length, crc);
    dfc_gen4_exchange(&card, &request, &reply);
}
#define SEND(...) \
    send((const uint8_t[]){__VA_ARGS__}, sizeof((const uint8_t[]){__VA_ARGS__}), true)

// This card needs no UID to be selected, only the right counts.
static bool select_card(void) {
    DfcTypeAFrame wake = {.data = {DFC_TYPE_A_WUPA}, .bits = 7};
    dfc_gen4_field_off(&card);
    dfc_gen4_exchange(&card, &wake, &reply);
    for(uint8_t level = 0; reply.bits != 0 && level < 3; level++) {
        const uint8_t select[] = {(uint8_t)(0x93 + 2 * level), 0x70};
        send(select, sizeof(select), false);
        if(card.classic.selection.state == DfcTypeASelected) return true;
    }
    return false;
}

static void become_ultralight(uint8_t mode) {
    settings[DfcGen4Ultralight] = 1;
    settings[DfcGen4UidLength] = 1;
    settings[DfcGen4UltralightMode] = mode;
    munit_assert_true(select_card());
}

static MunitResult test_configuration(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcGen4Config config = config_with(store);
    munit_assert_false(dfc_gen4_init(NULL, &config));
    munit_assert_false(dfc_gen4_init(&card, NULL));
    config.memory = NULL;
    munit_assert_false(dfc_gen4_init(&card, &config));
    config = config_with(store);
    config.settings = NULL;
    munit_assert_false(dfc_gen4_init(&card, &config));
    config = config_with(store);
    settings[DfcGen4UidLength] = 3;
    munit_assert_false(dfc_gen4_init(&card, &config));
    config = config_with(store);
    settings[DfcGen4AtsLength] = DFC_GEN4_ATS_MAX + 1;
    munit_assert_false(dfc_gen4_init(&card, &config));
    static const uint8_t levels[] = {4, 7, 10};
    for(uint8_t i = 0; i < 3; i++) {
        start(store);
        settings[DfcGen4UidLength] = i;
        munit_assert_true(select_card());
        munit_assert_uint8(card.classic.config.identity.uid_length, ==, levels[i]);
    }
    return MUNIT_OK;
}

static MunitResult test_wrong_password_freezes(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    start(store);
    munit_assert_true(select_card());
    SEND(0xCF, 1, 2, 3, 4, 0xC6);
    munit_assert_uint16(reply.bits, ==, 0);
    munit_assert_true(card.frozen);
    DfcTypeAFrame wake = {.data = {DFC_TYPE_A_WUPA}, .bits = 7};
    dfc_gen4_exchange(&card, &wake, &reply);
    munit_assert_uint16(reply.bits, ==, 0);
    munit_assert_true(select_card()); // In a new field
    uint8_t before[DFC_GEN4_SETTINGS_LENGTH];
    memcpy(before, settings, sizeof(before));
    SEND(0xCF, 0, 0, 0, 0, 0xC6);
    munit_assert_uint16(reply.bits, ==, (DFC_GEN4_SETTINGS_LENGTH + 4) * 8);
    munit_assert_memory_equal(sizeof(before), reply.data, before);
    // The report itself brings the limit of the memory back to its default.
    munit_assert_uint8(settings[DfcGen4LastBlock], ==, 0x6B);
    return MUNIT_OK;
}

// A build short of memory leaves the store out. The card then loses what a shadow mode
// would have kept, and is otherwise the same.
static MunitResult test_without_store(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const uint8_t shown[] = {0x50, 0x51, 0x52, 0x53}, written[] = {1, 2, 3, 4};
    for(size_t with = 0; with < 2; with++) {
        start(with ? store : NULL);
        settings[DfcGen4Shadow] = DFC_GEN4_SHADOW_HIDE;
        become_ultralight(0);
        SEND(0xA2, 5, 1, 2, 3, 4);
        munit_assert_uint16(reply.bits, ==, 4);
        munit_assert_uint8(reply.data[0], ==, DFC_TYPE_A_ACK);
        SEND(0x30, 5);
        munit_assert_uint16(reply.bits, ==, 18 * 8);
        munit_assert_memory_equal(4, reply.data, shown);
        munit_assert_true(select_card());
        SEND(0xCF, 0, 0, 0, 0, 0x32, DFC_GEN4_SHADOW_DEFAULT);
        munit_assert_uint8(settings[DfcGen4Shadow], ==, DFC_GEN4_SHADOW_DEFAULT);
        munit_assert_memory_equal(4, memory + 5 * 16, with ? written : shown);

        settings[DfcGen4Shadow] = DFC_GEN4_SHADOW_READ_ONCE;
        munit_assert_true(select_card());
        SEND(0xA2, 6, 1, 2, 3, 4);
        SEND(0x30, 6);
        munit_assert_memory_equal(4, reply.data, with ? written : memory + 6 * 16);
        SEND(0x30, 6);
        munit_assert_memory_equal(4, reply.data, memory + 6 * 16);
        munit_assert_uint8(memory[6 * 16], ==, 0x60);

        // The one look at what was written does not outlast the field.
        SEND(0xA2, 8, 1, 2, 3, 4);
        munit_assert_true(card.read_once);
        munit_assert_true(select_card());
        SEND(0x30, 8);
        munit_assert_memory_equal(4, reply.data, memory + 8 * 16);
        munit_assert_uint8(reply.data[0], ==, 0x80);
    }
    return MUNIT_OK;
}

// Lengths that would reach past the UID or the ATS are not stored.
static MunitResult test_lengths_out_of_range(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    start(store);
    munit_assert_true(select_card());
    SEND(0xCF, 0, 0, 0, 0, 0x68, 3);
    munit_assert_uint8(settings[DfcGen4UidLength], ==, 0);

    uint8_t before[DFC_GEN4_SETTINGS_LENGTH], command[6 + DFC_GEN4_SETTINGS_LENGTH] = {0xCF};
    memcpy(before, settings, sizeof(before));
    static const struct {
        uint8_t at, value;
    } bad[] = {{DfcGen4AtsLength, DFC_GEN4_ATS_MAX + 1}, {DfcGen4UidLength, 3}};
    for(size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        munit_assert_true(select_card());
        command[5] = 0xF0;
        memcpy(command + 6, before, sizeof(before));
        command[6 + bad[i].at] = bad[i].value;
        send(command, sizeof(command), true);
        munit_assert_uint16(reply.bits, ==, 0);
        munit_assert_memory_equal(sizeof(before), settings, before);
    }
    munit_assert_true(select_card());
    command[6 + DfcGen4UidLength] = 1;
    send(command, sizeof(command), true);
    munit_assert_uint16(reply.bits, >, 0);
    munit_assert_uint8(settings[DfcGen4UidLength], ==, 1);
    return MUNIT_OK;
}

static MunitResult test_random_failure_is_silent(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const uint8_t one;
    start(store);
    become_ultralight(DFC_GEN4_MODE_ULTRALIGHT_C);
    dfc_host_set_random_buffer(&one, 1);
    SEND(0x1A, 0x00);
    dfc_host_clear_random_buffer();
    munit_assert_uint16(reply.bits, ==, 0);
    munit_assert_int(card.phase, ==, DfcGen4PhaseCommand);
    munit_assert_true(select_card());
    SEND(0x1A, 0x00);
    munit_assert_uint16(reply.bits, ==, 11 * 8);
    munit_assert_int(card.phase, ==, DfcGen4PhaseLogin);
    return MUNIT_OK;
}

// The last page the settings allow, and the one that the card gives out beyond it.
static MunitResult test_fast_read_limit(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    start(NULL);
    settings[DfcGen4LastBlock] = 0x20;
    become_ultralight(1);
    SEND(0x3A, 0x1F, 0x21);
    munit_assert_uint(reply.bits, ==, (3 * 4 + 2) * 8);
    SEND(0x3A, 0x1F, 0x22);
    munit_assert_uint(reply.bits, ==, 4);
    munit_assert_true(select_card());
    SEND(0x3A, 0x20, 0x1F);
    munit_assert_uint(reply.bits, ==, 4);
    return MUNIT_OK;
}

// Whatever arrives, in either shape, with or without a login.
static MunitResult test_arbitrary_frames(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const uint8_t opcodes[] = {0x30, 0x3A, 0x39, 0x3C, 0x3E, 0xA0, 0xA2, 0x1A, 0xAF, 0x1B,
                                      0x60, 0x61, 0xB0, 0xC0, 0xC1, 0xC2, 0xE0, 0x02, 0x0A, 0x50};
    static const uint8_t functions[] = {
        0x32, 0x34, 0x35, 0x68, 0x69, 0x6A, 0x6B, 0xC6, 0xCC, 0xCD, 0xCE, 0xF0, 0x00};
    for(size_t with = 0; with < 2; with++) {
        start(with ? store : NULL);
        for(unsigned round = 0; round < 100000; round++) {
            if(card.classic.selection.state != DfcTypeASelected) munit_assert_true(select_card());
            uint8_t frame[40];
            munit_rand_memory(sizeof(frame), frame);
            size_t length = (size_t)munit_rand_int_range(1, 38);
            if(round % 4 == 0) {
                frame[0] = 0xCF;
                memcpy(frame + 1, settings + DfcGen4Password, DFC_GEN4_PASSWORD_LENGTH);
                frame[5] = functions[frame[5] % sizeof(functions)];
            } else if(round % 16) {
                frame[0] = opcodes[frame[0] % sizeof(opcodes)];
                if(round % 3) length = frame[0] == 0xA2 ? 6 : 2;
            }
            card.classic.authenticated = card.classic.encrypted = round % 5 == 0;
            DfcTypeAFrame request = {0};
            dfc_type_a_reply(&request, frame, length, round % 7 != 0);
            request.parity_unknown = round % 2;
            if(round % 32 == 1) request.bits = (uint16_t)munit_rand_int_range(0, 65535);
            dfc_gen4_exchange(&card, &request, &reply);
            munit_assert_uint(reply.bits, <=, DFC_TYPE_A_FRAME_MAX * 8);
            munit_assert_uint8(card.classic.config.identity.uid_length, <=, DFC_TYPE_A_UID_MAX);
        }
        for(size_t i = 0; i < 16; i++) {
            munit_assert_uint8(memory[DFC_GEN4_MEMORY_LENGTH + i], ==, 0xC5);
            munit_assert_uint8(store[DFC_GEN4_MEMORY_LENGTH + i], ==, 0xC5);
            munit_assert_uint8(settings[DFC_GEN4_SETTINGS_LENGTH + i], ==, 0xC5);
        }
    }
    return MUNIT_OK;
}

#define TEST(name, function) {name, function, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}

static MunitTest tests[] = {
    TEST("/configuration", test_configuration),
    TEST("/wrong-password", test_wrong_password_freezes),
    TEST("/without-store", test_without_store),
    TEST("/lengths-out-of-range", test_lengths_out_of_range),
    TEST("/random-failure", test_random_failure_is_silent),
    TEST("/fast-read-limit", test_fast_read_limit),
    TEST("/arbitrary-frames", test_arbitrary_frames),
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/gen4", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
