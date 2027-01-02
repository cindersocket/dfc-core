// The readers of the MIFARE family against the emulated cards, frame by frame. The
// published MIFARE Plus examples pin that reader to NXP's own numbers. Recorded sessions
// of real cards do the same for the others in test_dfc_mifare_replay.c.
#include <stdio.h>
#include <string.h>

#include "dfc_challenge.h"
#include "dfc_gen4_reader.h"
#include "dfc_iso_dep_reader.h"
#include "dfc_mfc_reader.h"
#include "dfc_mfp_reader.h"
#include "dfc_mfu_reader.h"
#include "dfc_port_host.h"
#include "dfc_type_a_reader.h"
#include "dfc_virtual_picc_test_helpers.h"
#include "munit.h"

static const DfcTypeAFrame silence;

typedef void (*Exchange)(void* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply);

static void classic_card(void* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    dfc_mfc_exchange(card, request, reply);
}

static void ultralight_card(void* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    dfc_mfu_exchange(card, request, reply);
}

static void plus_card(void* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    dfc_mfp_exchange(card, request, reply);
}

static void magic_card(void* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    dfc_gen4_exchange(card, request, reply);
}

// Damages the answer with this number, counted from 1, by one bit. Zero harms none.
static unsigned damaged_answer;
static uint16_t damaged_bit;

static void harm(DfcTypeAFrame* answer) {
    if(damaged_answer == 0 || --damaged_answer != 0) return;
    munit_assert_uint(damaged_bit, <, answer->bits);
    answer->data[damaged_bit / 8] ^= (uint8_t)(1 << (damaged_bit % 8));
}

static DfcTypeAFrame answer; // Holds what a reader's `data` points to

static DfcReaderStatus finish_select(DfcTypeAReader* reader, Exchange exchange, void* card) {
    DfcTypeAFrame request;
    DfcReaderStatus status;
    answer = silence;
    while((status = dfc_type_a_reader_step(reader, &answer, &request)) == DfcReaderPending) {
        exchange(card, &request, &answer);
        harm(&answer);
    }
    munit_assert_uint(request.bits, ==, 0);
    return status;
}

static DfcTypeAIdentity select_card(Exchange exchange, void* card) {
    DfcTypeAReader reader;
    dfc_type_a_reader_begin(&reader, true);
    DfcReaderStatus status = finish_select(&reader, exchange, card);
    if(status == DfcReaderCardError) {
        // It was in use, and only dropped out.
        dfc_type_a_reader_begin(&reader, true);
        status = finish_select(&reader, exchange, card);
    }
    munit_assert_int(status, ==, DfcReaderOk);
    return reader.identity;
}

static size_t unhex(const char* text, uint8_t* output) {
    size_t length = strlen(text) / 2;
    for(size_t i = 0; i < length; i++) {
        unsigned value = 0;
        munit_assert_int(sscanf(text + 2 * i, "%2x", &value), ==, 1);
        output[i] = (uint8_t)value;
    }
    return length;
}

static void queue(const char* octets) {
    uint8_t data[DFC_HOST_RANDOM_BUFFER_MAX];
    dfc_host_set_random_buffer(data, unhex(octets, data));
}

// MIFARE Classic

typedef struct {
    DfcMfc card;
    uint8_t memory[72 * DFC_MFC_BLOCK_LENGTH];
    DfcMfcReader reader;
} Classic;

static const uint8_t factory_key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
static const uint8_t other_key[6] = {1, 2, 3, 4, 5, 6};
static const uint8_t reader_random[16] =
    {0x51, 0x2E, 0x77, 0x90, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

static void classic_init(Classic* bench, uint8_t uid_length, DfcMfcBehavior behavior) {
    memset(bench, 0, sizeof(*bench));
    dfc_host_clear_random_buffer();
    DfcMfcConfig config = {
        .identity =
            {.uid = {0x04, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC},
             .uid_length = uid_length,
             .atqa = {uid_length == 4 ? 0x04 : 0x44},
             .sak = 0x08},
        .type = DfcMfc1K,
        .behavior = behavior,
        .memory = bench->memory,
        .block_count = 64,
    };
    if(uid_length == 4) {
        config.identity.uid[0] = 0x9C;
        memset(config.identity.uid + 4, 0, 3);
    }
    for(size_t block = 3; block < 64; block += 4) {
        uint8_t* trailer = bench->memory + block * DFC_MFC_BLOCK_LENGTH;
        memset(trailer, 0xFF, DFC_MFC_BLOCK_LENGTH);
        unhex("FF078069", trailer + 6);
    }
    // Sector 2 has a key B of its own and value blocks that only it may charge.
    uint8_t* trailer = bench->memory + 11 * DFC_MFC_BLOCK_LENGTH;
    unhex("08778F00", trailer + 6);
    memcpy(trailer + 10, other_key, 6);
    munit_assert_true(dfc_mfc_init(&bench->card, &config));
}

static DfcReaderStatus classic_run(Classic* bench, DfcReaderStatus begun) {
    DfcTypeAFrame request;
    DfcReaderStatus status;
    munit_assert_int(begun, ==, DfcReaderOk);
    answer = silence;
    while((status = dfc_mfc_reader_step(&bench->reader, &answer, &request)) == DfcReaderPending) {
        dfc_mfc_exchange(&bench->card, &request, &answer);
        harm(&answer);
    }
    munit_assert_uint(request.bits, ==, 0);
    return status;
}

static void classic_select(Classic* bench) {
    DfcTypeAIdentity identity = select_card(classic_card, &bench->card);
    munit_assert_memory_equal(sizeof(identity), &identity, &bench->card.config.identity);
    dfc_mfc_reader_init(&bench->reader, &identity);
}

static DfcReaderStatus
    classic_login(Classic* bench, DfcMfcLogin login, uint8_t block, const uint8_t* key) {
    return classic_run(
        bench, dfc_mfc_reader_begin_login(&bench->reader, login, block, key, reader_random));
}

#define RUN(bench, operation, ...) \
    classic_run(bench, dfc_mfc_reader_begin_##operation(&(bench)->reader, ##__VA_ARGS__))

static MunitResult test_classic(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Classic bench;
    uint8_t block[16], value[16];
    int32_t amount;
    uint8_t address;
    for(uint8_t i = 0; i < sizeof(block); i++)
        block[i] = (uint8_t)(0xA0 + i);
    for(uint8_t uid_length = 4; uid_length <= 7; uid_length += 3) {
        for(int nonce = 0; nonce < 2; nonce++) {
            DfcMfcBehavior behavior = {.nonce = nonce ? DfcMfcNonceRandom : DfcMfcNonceWeak};
            classic_init(&bench, uid_length, behavior);
            classic_select(&bench);
            munit_assert_int(classic_login(&bench, DfcMfcLoginA, 4, factory_key), ==, DfcReaderOk);
            static const uint8_t wiped[6] = {0};
            munit_assert_memory_equal(6, bench.reader.key, wiped);
            munit_assert_int(RUN(&bench, write, 4, block), ==, DfcReaderOk);
            munit_assert_memory_equal(16, bench.memory + 4 * 16, block);
            memset(bench.reader.data, 0, 16);
            munit_assert_int(RUN(&bench, read, 4), ==, DfcReaderOk);
            munit_assert_memory_equal(16, bench.reader.data, block);

            // On to another sector and key without selecting the card again.
            munit_assert_int(classic_login(&bench, DfcMfcLoginB, 8, other_key), ==, DfcReaderOk);
            dfc_mfc_format_value(value, 100, 8);
            munit_assert_int(RUN(&bench, write, 8, value), ==, DfcReaderOk);
            munit_assert_int(RUN(&bench, value, DfcMfcIncrement, 8, 25), ==, DfcReaderOk);
            munit_assert_int(RUN(&bench, transfer, 9), ==, DfcReaderOk);
            munit_assert_int(RUN(&bench, value, DfcMfcDecrement, 9, 50), ==, DfcReaderOk);
            munit_assert_int(RUN(&bench, transfer, 9), ==, DfcReaderOk);
            munit_assert_int(RUN(&bench, read, 9), ==, DfcReaderOk);
            munit_assert_true(dfc_mfc_parse_value(bench.reader.data, &amount, &address));
            munit_assert_int(amount, ==, 75);
            munit_assert_int(RUN(&bench, value, DfcMfcRestore, 8, 0), ==, DfcReaderOk);
            munit_assert_int(RUN(&bench, transfer, 10), ==, DfcReaderOk);
            munit_assert_true(dfc_mfc_parse_value(bench.memory + 10 * 16, &amount, &address));
            munit_assert_int(amount, ==, 100);
            munit_assert_uint8(address, ==, 8);
            munit_assert_int(RUN(&bench, halt), ==, DfcReaderOk);
            munit_assert_int(dfc_mfc_reader_begin_read(&bench.reader, 8), ==, DfcReaderInvalid);

            // Halted, so only the call for halted cards wakes it.
            DfcTypeAReader finder;
            dfc_type_a_reader_begin(&finder, false);
            munit_assert_int(
                finish_select(&finder, classic_card, &bench.card), ==, DfcReaderCardError);
            classic_select(&bench);
        }
    }
    return MUNIT_OK;
}

static MunitResult test_classic_refusals(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Classic bench;
    DfcMfcReader* reader = &bench.reader;
    DfcTypeAFrame request;
    classic_init(&bench, 4, (DfcMfcBehavior){.set_mod_type = true});
    classic_select(&bench);
    munit_assert_int(dfc_mfc_reader_step(reader, &silence, &request), ==, DfcReaderInvalid);
    munit_assert_int(dfc_mfc_reader_begin_read(reader, 0), ==, DfcReaderInvalid);
    munit_assert_int(
        dfc_mfc_reader_begin_login(reader, (DfcMfcLogin)0x62, 0, factory_key, reader_random),
        ==,
        DfcReaderInvalid);

    // A wrong key: silence, and the session is gone on both sides.
    munit_assert_int(classic_login(&bench, DfcMfcLoginA, 0, other_key), ==, DfcReaderCardError);
    munit_assert_uint8(reader->refusal, ==, DFC_READER_SILENCE);
    munit_assert_false(reader->encrypted);
    classic_select(&bench);
    munit_assert_int(classic_login(&bench, DfcMfcLoginA, 0, factory_key), ==, DfcReaderOk);
    // Another sector, for which this login is not good.
    munit_assert_int(RUN(&bench, read, 4), ==, DfcReaderCardError);
    munit_assert_uint8(reader->refusal, ==, 4);
    munit_assert_int(dfc_mfc_reader_begin_read(reader, 0), ==, DfcReaderInvalid);

    // A block that holds no value.
    classic_select(&bench);
    munit_assert_int(classic_login(&bench, DfcMfcLoginB, 8, other_key), ==, DfcReaderOk);
    munit_assert_int(
        dfc_mfc_reader_begin_value(reader, DfcMfcIncrement, 8, 0x80000000), ==, DfcReaderInvalid);
    munit_assert_int(
        dfc_mfc_reader_begin_value(reader, (DfcMfcValueStep)0xB0, 8, 1), ==, DfcReaderInvalid);
    munit_assert_int(RUN(&bench, value, DfcMfcIncrement, 8, 1), ==, DfcReaderCardError);
    munit_assert_uint8(reader->refusal, !=, DFC_READER_SILENCE);

    // One operation at a time.
    classic_select(&bench);
    munit_assert_int(classic_login(&bench, DfcMfcLoginA, 0, factory_key), ==, DfcReaderOk);
    munit_assert_int(dfc_mfc_reader_begin_read(reader, 0), ==, DfcReaderOk);
    munit_assert_int(dfc_mfc_reader_begin_halt(reader), ==, DfcReaderInvalid);
    munit_assert_int(dfc_mfc_reader_begin_unlock(reader), ==, DfcReaderInvalid);
    munit_assert_int(classic_run(&bench, DfcReaderOk), ==, DfcReaderOk);
    munit_assert_int(RUN(&bench, modulation, true), ==, DfcReaderOk);

    // One bit of damage anywhere shows.
    for(damaged_bit = 0; damaged_bit < 144; damaged_bit += 11) {
        classic_select(&bench);
        munit_assert_int(classic_login(&bench, DfcMfcLoginA, 0, factory_key), ==, DfcReaderOk);
        damaged_answer = 1;
        munit_assert_int(RUN(&bench, read, 0), ==, DfcReaderIntegrityError);
        munit_assert_false(reader->authenticated);
    }
    for(unsigned number = 1; number <= 2; number++) {
        for(damaged_bit = 0; damaged_bit < 32; damaged_bit += 5) {
            classic_select(&bench);
            damaged_answer = number;
            munit_assert_int(
                classic_login(&bench, DfcMfcLoginA, 0, factory_key), ==, DfcReaderIntegrityError);
        }
    }
    return MUNIT_OK;
}

static MunitResult test_classic_unlock(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Classic bench;
    uint8_t block[16] = {0xDE, 0xAD, 0xBE, 0xEF, 0x22};
    classic_init(&bench, 4, (DfcMfcBehavior){.gen1a_backdoor = true});
    dfc_mfc_reader_init(&bench.reader, NULL);
    munit_assert_int(RUN(&bench, unlock), ==, DfcReaderOk);
    munit_assert_int(RUN(&bench, write, 0, block), ==, DfcReaderOk);
    munit_assert_int(RUN(&bench, read, 0), ==, DfcReaderOk);
    munit_assert_memory_equal(16, bench.reader.data, block);
    munit_assert_int(dfc_mfc_reader_begin_transfer(&bench.reader, 0), ==, DfcReaderInvalid);
    munit_assert_int(
        dfc_mfc_reader_begin_value(&bench.reader, DfcMfcRestore, 0, 0), ==, DfcReaderInvalid);
    // A card without the backdoor says nothing to it.
    classic_init(&bench, 4, (DfcMfcBehavior){0});
    dfc_mfc_reader_init(&bench.reader, NULL);
    munit_assert_int(RUN(&bench, unlock), ==, DfcReaderCardError);
    return MUNIT_OK;
}

static MunitResult test_selection(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Classic bench;
    DfcTypeAReader reader;
    DfcTypeAFrame request;
    classic_init(&bench, 7, (DfcMfcBehavior){0});
    DfcTypeAIdentity identity = bench.card.config.identity;
    dfc_type_a_reader_begin_known(&reader, identity.uid, 7);
    munit_assert_int(finish_select(&reader, classic_card, &bench.card), ==, DfcReaderOk);
    munit_assert_memory_equal(sizeof(identity), &identity, &reader.identity);

    // Another card's UID, at either level.
    for(size_t octet = 1; octet < 7; octet += 4) {
        uint8_t uid[7];
        memcpy(uid, identity.uid, 7);
        uid[octet] ^= 1;
        dfc_mfc_field_off(&bench.card);
        dfc_type_a_reader_begin_known(&reader, uid, 7);
        munit_assert_int(
            finish_select(&reader, classic_card, &bench.card), ==, DfcReaderCardError);
    }
    // Every answer damaged in turn: ATQA is not protected, all others are.
    for(unsigned number = 2; number <= 5; number++) {
        dfc_mfc_field_off(&bench.card);
        dfc_type_a_reader_begin(&reader, false);
        damaged_answer = number;
        damaged_bit = 3;
        munit_assert_int(
            finish_select(&reader, classic_card, &bench.card), ==, DfcReaderIntegrityError);
    }
    munit_assert_int(dfc_type_a_reader_step(&reader, &silence, &request), ==, DfcReaderInvalid);

    dfc_type_a_build_halt(&request);
    munit_assert_true(dfc_type_a_is_halt(request.data, dfc_type_a_octets(&request)));
    return MUNIT_OK;
}

// MIFARE Ultralight

typedef struct {
    DfcMfu card;
    uint8_t memory[DFC_MFU_PAGES_MAX * DFC_MFU_PAGE_LENGTH];
    DfcMfuRecord record;
    DfcMfuReader reader;
} Ultralight;

static void ultralight_init(Ultralight* bench, DfcMfuType type) {
    static const size_t pages[] = {
        [DfcMfuOriginal] = 16, [DfcMfuC] = 48, [DfcMfuEv1] = 41, [DfcMfuAes] = 60};
    memset(bench, 0, sizeof(*bench));
    dfc_host_clear_random_buffer();
    DfcMfuConfig config = {
        .identity = {.uid = {4, 1, 2, 3, 4, 5, 6}, .uid_length = 7, .atqa = {0x44}},
        .type = type,
        .memory = bench->memory,
        .page_count = pages[type],
        .record = &bench->record,
    };
    unhex("0004030101000E03", bench->record.version);
    for(size_t i = 0; i < sizeof(bench->record.signature); i++)
        bench->record.signature[i] = (uint8_t)(i + 1);
    for(size_t i = 4 * 4; i < 12 * 4; i++)
        bench->memory[i] = (uint8_t)i;
    if(type == DfcMfuC) bench->memory[0x2A * 4] = 0x30; // Protects nothing
    if(type == DfcMfuEv1) memset(bench->memory + 37 * 4 + 3, 0xFF, 1);
    if(type == DfcMfuAes) bench->memory[0x29 * 4 + 3] = 0x3C;
    munit_assert_true(dfc_mfu_init(&bench->card, &config));
}

static void ultralight_select(Ultralight* bench) {
    dfc_mfu_field_off(&bench->card);
    munit_assert_uint8(select_card(ultralight_card, &bench->card).uid_length, ==, 7);
    dfc_mfu_reader_init(&bench->reader, bench->card.config.type);
}

static DfcReaderStatus ultralight_run(Ultralight* bench, DfcReaderStatus begun) {
    DfcTypeAFrame request;
    DfcReaderStatus status;
    if(begun != DfcReaderOk) return begun;
    answer = silence;
    while((status = dfc_mfu_reader_step(&bench->reader, &answer, &request)) == DfcReaderPending) {
        dfc_mfu_exchange(&bench->card, &request, &answer);
        harm(&answer);
    }
    munit_assert_uint(request.bits, ==, 0);
    return status;
}

#undef RUN
#define RUN(bench, operation, ...) \
    ultralight_run(bench, dfc_mfu_reader_begin_##operation(&(bench)->reader, ##__VA_ARGS__))

static const uint8_t page[4] = {0xCA, 0xFE, 0xBA, 0xBE};

static MunitResult test_ultralight(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Ultralight bench;
    static const DfcMfuType types[] = {DfcMfuOriginal, DfcMfuC, DfcMfuEv1, DfcMfuAes};
    for(size_t i = 0; i < 4; i++) {
        DfcMfuType type = types[i];
        bool newer = type == DfcMfuEv1 || type == DfcMfuAes;
        DfcReaderStatus only_newer = newer ? DfcReaderOk : DfcReaderUnsupported;
        ultralight_init(&bench, type);
        ultralight_select(&bench);
        munit_assert_int(RUN(&bench, read, 4), ==, DfcReaderOk);
        munit_assert_size(bench.reader.length, ==, 16);
        munit_assert_memory_equal(16, bench.reader.data, bench.memory + 16);
        munit_assert_int(RUN(&bench, write, 5, page), ==, DfcReaderOk);
        munit_assert_memory_equal(4, bench.memory + 20, page);
        munit_assert_null(bench.reader.data);
        munit_assert_int(
            RUN(&bench, compatible_write, 6, page),
            ==,
            type == DfcMfuAes ? DfcReaderUnsupported : DfcReaderOk);
        if(type != DfcMfuAes) munit_assert_memory_equal(4, bench.memory + 24, page);

        munit_assert_int(RUN(&bench, version), ==, only_newer);
        if(newer) munit_assert_memory_equal(8, bench.reader.data, bench.record.version);
        munit_assert_int(RUN(&bench, read_signature), ==, only_newer);
        if(newer) {
            munit_assert_size(bench.reader.length, ==, type == DfcMfuAes ? 48 : 32);
            munit_assert_memory_equal(
                bench.reader.length, bench.reader.data, bench.record.signature);
        }
        munit_assert_int(RUN(&bench, fast_read, 4, 11), ==, only_newer);
        if(newer) munit_assert_memory_equal(32, bench.reader.data, bench.memory + 16);
        munit_assert_int(RUN(&bench, increment, 0, 0x010203), ==, only_newer);
        munit_assert_int(RUN(&bench, read_counter, 0), ==, only_newer);
        if(newer) munit_assert_memory_equal(3, bench.reader.data, "\x03\x02\x01");
        munit_assert_int(
            RUN(&bench, check_tearing, 0),
            ==,
            type == DfcMfuEv1 ? DfcReaderOk : DfcReaderUnsupported);
        if(type == DfcMfuEv1) munit_assert_uint8(bench.reader.data[0], ==, 0xBD);
        munit_assert_int(RUN(&bench, halt), ==, DfcReaderOk);

        // A page the card does not have.
        ultralight_select(&bench);
        munit_assert_int(RUN(&bench, write, 0xF0, page), ==, DfcReaderCardError);
        munit_assert_uint8(bench.reader.refusal, !=, DFC_READER_SILENCE);
        for(damaged_bit = 0; damaged_bit < 144; damaged_bit += 13) {
            ultralight_select(&bench);
            damaged_answer = 1;
            munit_assert_int(RUN(&bench, read, 4), ==, DfcReaderIntegrityError);
            munit_assert_null(bench.reader.data);
        }
    }
    munit_assert_int(dfc_mfu_reader_begin_fast_read(&bench.reader, 5, 4), ==, DfcReaderInvalid);
    munit_assert_int(dfc_mfu_reader_begin_fast_read(&bench.reader, 0, 255), ==, DfcReaderInvalid);
    munit_assert_int(
        dfc_mfu_reader_begin_increment(&bench.reader, 0, 0x1000000), ==, DfcReaderInvalid);

    // The password of an EV1 and its answer.
    ultralight_init(&bench, DfcMfuEv1);
    memcpy(bench.memory + 39 * 4, page, 4);
    memcpy(bench.memory + 40 * 4, "\x12\x34", 2);
    ultralight_select(&bench);
    munit_assert_int(RUN(&bench, password, page), ==, DfcReaderOk);
    munit_assert_memory_equal(2, bench.reader.data, "\x12\x34");
    static const uint8_t wrong[4] = {0};
    munit_assert_int(RUN(&bench, password, wrong), ==, DfcReaderCardError);
    munit_assert_uint8(bench.reader.refusal, ==, DFC_READER_SILENCE);
    return MUNIT_OK;
}

static MunitResult test_ultralight_logins(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Ultralight bench;
    uint8_t key[16], pages[16], wrong[16];
    for(size_t i = 0; i < sizeof(key); i++)
        key[i] = (uint8_t)(0x49 + i * 7);
    memcpy(wrong, key, sizeof(key));
    wrong[3] ^= 0x10;

    for(int aes = 0; aes < 2; aes++) {
        DfcMfuType type = aes ? DfcMfuAes : DfcMfuC;
        uint8_t first = aes ? 0x30 : 0x2C;
        ultralight_init(&bench, type);
        ultralight_select(&bench);
        // Give the card its key as a reader does, then lock everything behind it.
        dfc_mfu_reader_key_pages(type, key, pages);
        for(uint8_t i = 0; i < 4; i++)
            munit_assert_int(RUN(&bench, write, first + i, pages + 4 * i), ==, DfcReaderOk);
        bench.memory[aes ? 0x29 * 4 + 3 : 0x2A * 4] = 4;
        if(aes) bench.memory[0x2A * 4] |= 0x80;
        ultralight_select(&bench);
        munit_assert_int(RUN(&bench, read, 4), ==, DfcReaderCardError);
        ultralight_select(&bench);
        munit_assert_int(
            RUN(&bench, login, 0, wrong, reader_random, false), ==, DfcReaderCardError);
        ultralight_select(&bench);
        munit_assert_int(RUN(&bench, login, 0, key, reader_random, false), ==, DfcReaderOk);
        static const uint8_t wiped[16] = {0};
        munit_assert_memory_equal(16, bench.reader.key, wiped);
        munit_assert_int(RUN(&bench, read, 4), ==, DfcReaderOk);
        munit_assert_memory_equal(16, bench.reader.data, bench.memory + 16);
        munit_assert_int(RUN(&bench, write, 5, page), ==, DfcReaderOk);
        // A card that does not know the key cannot prove that it does.
        ultralight_select(&bench);
        damaged_answer = 2;
        damaged_bit = 20;
        munit_assert_int(
            RUN(&bench, login, 0, key, reader_random, false), ==, DfcReaderIntegrityError);
    }
    munit_assert_int(
        dfc_mfu_reader_begin_login(&bench.reader, 0, NULL, reader_random, false),
        ==,
        DfcReaderInvalid);
    dfc_mfu_reader_init(&bench.reader, DfcMfuC);
    munit_assert_int(
        dfc_mfu_reader_begin_login(&bench.reader, 1, key, reader_random, false),
        ==,
        DfcReaderInvalid);
    munit_assert_int(
        dfc_mfu_reader_begin_login(&bench.reader, 0, key, reader_random, true),
        ==,
        DfcReaderInvalid);
    return MUNIT_OK;
}

static MunitResult test_ultralight_messaging(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Ultralight bench;
    static const uint8_t key[16] = {0};
    ultralight_init(&bench, DfcMfuAes);
    bench.memory[0x29 * 4] |= 0x02; // Messaging from the next activation on
    ultralight_select(&bench);
    munit_assert_true(bench.card.messaging_enabled);
    munit_assert_int(RUN(&bench, login, 0, key, reader_random, true), ==, DfcReaderOk);
    munit_assert_true(bench.reader.messaging);
    munit_assert_int(RUN(&bench, read, 4), ==, DfcReaderOk);
    munit_assert_size(bench.reader.length, ==, 16);
    munit_assert_memory_equal(16, bench.reader.data, bench.memory + 16);
    munit_assert_int(RUN(&bench, write, 6, page), ==, DfcReaderOk);
    munit_assert_memory_equal(4, bench.memory + 24, page);
    munit_assert_int(RUN(&bench, fast_read, 0, 59), ==, DfcReaderOk);
    munit_assert_size(bench.reader.length, ==, 240);
    munit_assert_int(RUN(&bench, increment, 1, 5), ==, DfcReaderOk);
    munit_assert_int(RUN(&bench, read_counter, 1), ==, DfcReaderOk);
    munit_assert_memory_equal(3, bench.reader.data, "\x05\x00\x00");
    munit_assert_uint(bench.reader.message_counter, ==, bench.card.message_counter);
    // The count must not run out, since a repeated one repeats a MAC.
    DfcMfuReader spent = bench.reader;
    spent.message_counter = UINT16_MAX - 1;
    DfcTypeAFrame request;
    munit_assert_int(dfc_mfu_reader_begin_read(&spent, 4), ==, DfcReaderOk);
    munit_assert_int(dfc_mfu_reader_step(&spent, &silence, &request), ==, DfcReaderInvalid);
    munit_assert_uint(request.bits, ==, 0);

    // An answer with a good CRC and a wrong MAC.
    munit_assert_int(dfc_mfu_reader_begin_read(&bench.reader, 4), ==, DfcReaderOk);
    dfc_mfu_reader_step(&bench.reader, &silence, &request);
    dfc_mfu_exchange(&bench.card, &request, &answer);
    uint8_t forged[24];
    memcpy(forged, answer.data, sizeof(forged));
    forged[2] ^= 1;
    dfc_type_a_reply(&answer, forged, sizeof(forged), true);
    munit_assert_int(
        dfc_mfu_reader_step(&bench.reader, &answer, &request), ==, DfcReaderIntegrityError);
    munit_assert_false(bench.reader.messaging);
    return MUNIT_OK;
}

// ISO/IEC 14443-4 and MIFARE Plus

typedef struct {
    DfcMfp card;
    uint8_t memory[128 * DFC_MFC_BLOCK_LENGTH];
    DfcMfpRecord record;
    DfcIsoDepReader link;
    DfcMfpReader reader;
    unsigned lose_request, lose_answer; // The frame with this number never arrives
} Plus;

static void plus_init(Plus* bench, uint8_t level) {
    memset(bench, 0, sizeof(*bench));
    dfc_host_clear_random_buffer();
    DfcMfpConfig config = {
        .identity =
            {.uid = {4, 0x45, 0x55, 0xA9, 0x61, 0x28, 0x80}, .uid_length = 7, .atqa = {0x44}},
        .memory = bench->memory,
        .block_count = 128,
        .record = &bench->record,
    };
    bench->record.level = level;
    memset(bench->record.card_keys, 0xFF, sizeof(bench->record.card_keys));
    memset(bench->record.sector_keys, 0xFF, sizeof(bench->record.sector_keys));
    for(size_t block = 3; block < 128; block += 4) {
        uint8_t* trailer = bench->memory + block * DFC_MFC_BLOCK_LENGTH;
        memset(trailer, 0xFF, 16);
        if(level == 3) trailer[5] = 0x0F;
        unhex("FF078069", trailer + 6);
    }
    munit_assert_true(dfc_mfp_init(&bench->card, &config));
}

static DfcReaderStatus plus_link(Plus* bench) {
    uint8_t output[DFC_ISO_DEP_READER_FRAME_MAX];
    size_t length, octets = 0;
    DfcReaderStatus status;
    answer = silence;
    while((status = dfc_iso_dep_reader_step(&bench->link, answer.data, octets, output, &length)) ==
          DfcReaderPending) {
        DfcTypeAFrame request;
        munit_assert_size(length, !=, 0);
        dfc_type_a_reply(&request, output, length, true);
        answer = silence;
        if(bench->lose_request == 0 || --bench->lose_request != 0)
            dfc_mfp_exchange(&bench->card, &request, &answer);
        if(bench->lose_answer && --bench->lose_answer == 0) answer = silence;
        octets = dfc_type_a_octets(&answer);
        octets = octets > 2 && dfc_type_a_crc_ok(answer.data, octets) ? octets - 2 : 0;
    }
    return status;
}

static void plus_activate(Plus* bench) {
    dfc_mfp_field_off(&bench->card);
    select_card(plus_card, &bench->card);
    dfc_iso_dep_reader_begin(&bench->link, 8);
    munit_assert_int(plus_link(bench), ==, DfcReaderOk);
    munit_assert_uint8(bench->link.ats[0], ==, 0x0C);
    munit_assert_uint8(bench->link.max_inf, ==, 61);
    dfc_mfp_reader_init(&bench->reader);
}

// Every message the reader sent and got, for comparison with published ones.
static uint8_t sent[4][DFC_MFP_READER_MESSAGE_MAX], got[256];
static size_t sent_length[4], got_length, sent_count;

static DfcReaderStatus plus_run(Plus* bench, DfcReaderStatus begun) {
    uint8_t request[DFC_MFP_READER_MESSAGE_MAX];
    DfcReaderStatus status;
    munit_assert_int(begun, ==, DfcReaderOk);
    got_length = sent_count = 0;
    while((status = dfc_mfp_reader_step(
               &bench->reader, got, got_length, request, &sent_length[sent_count])) ==
          DfcReaderPending) {
        memcpy(sent[sent_count], request, sent_length[sent_count]);
        munit_assert_int(
            dfc_iso_dep_reader_begin_message(
                &bench->link, request, sent_length[sent_count], got, sizeof(got)),
            ==,
            DfcReaderOk);
        munit_assert_int(plus_link(bench), ==, DfcReaderOk);
        got_length = bench->link.answer_length;
        munit_assert_size(++sent_count, <, 4);
    }
    return status;
}

static void expect_sent(size_t index, const char* message) {
    uint8_t expected[DFC_MFP_READER_MESSAGE_MAX];
    size_t length = unhex(message, expected);
    munit_assert_size(sent_length[index], ==, length);
    munit_assert_memory_equal(length, sent[index], expected);
}

static void expect_got(const char* message) {
    uint8_t expected[256];
    size_t length = unhex(message, expected);
    munit_assert_size(got_length, ==, length);
    munit_assert_memory_equal(length, got, expected);
}

#undef RUN
#define RUN(bench, operation, ...) \
    plus_run(bench, dfc_mfp_reader_begin_##operation(&(bench)->reader, ##__VA_ARGS__))

// The reader's challenge in a published login: the first half of its second message.
static void published_random(const char* key, const char* token, uint8_t random[16]) {
    uint8_t octets[16], cipher[16], iv[16] = {0};
    unhex(key, octets);
    unhex(token, cipher);
    munit_assert_true(dfc_cipher_cbc(DfcCipherAes, false, octets, 16, iv, cipher, random, 16));
}

#define PUBLISHED_KEY "52EE0408D0C3270B4FE91B73235736C5"

static MunitResult test_plus_published(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Plus bench;
    uint8_t key[16], random[16], blocks[32];
    plus_init(&bench, 3);
    unhex(PUBLISHED_KEY, bench.record.sector_keys[4]);
    plus_activate(&bench);
    unhex(PUBLISHED_KEY, key);
    published_random(PUBLISHED_KEY, "E867F59E464796779760B9084D616C82", random);
    queue("5B07D2084EC3A8497198B9994691320F3908B69C");
    munit_assert_uint(dfc_mfp_sector_key_number(2, false), ==, 0x4004);
    munit_assert_int(RUN(&bench, login, true, 0x4004, key, random), ==, DfcReaderOk);
    expect_sent(0, "70044000");
    expect_sent(1, "72E867F59E464796779760B9084D616C826B028E99DD7A4A37C042C56413962BDE");
    munit_assert_memory_equal(4, bench.reader.transaction_id, bench.card.transaction_id);
    munit_assert_int(RUN(&bench, read, 8, 3, false), ==, DfcReaderOk);
    expect_sent(0, "310800033D23D7C1D54980CF");
    expect_got(
        "9001B4C5DFF1EF0EFD845AB40DC28FF77E30327D1492712D7DB37AAC666EDB30E00637DAA81A051D"
        "4E843DAA4CB18B5FE668D31A68AA3D8361");
    munit_assert_size(bench.reader.length, ==, 48);
    munit_assert_memory_equal(48, bench.reader.data, bench.memory + 8 * 16);
    for(uint8_t i = 0; i < sizeof(blocks); i++)
        blocks[i] = i;
    munit_assert_int(RUN(&bench, write, 8, 2, blocks), ==, DfcReaderOk);
    expect_sent(
        0,
        "A108009DFC4D442D3DC57E71DABC211337C8CC768CB8CFE37E0A8F47641C3F8D7E4DB3B2DB04AD9D3B3BD0");
    munit_assert_memory_equal(32, bench.memory + 8 * 16, blocks);

    // The login of level 1, and the move to level 3.
    plus_init(&bench, 1);
    plus_activate(&bench);
    memset(key, 0xFF, sizeof(key));
    const char* factory = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
    published_random(factory, "56B865122809158E61E408A90B6FDF37", random);
    queue("6D50565A887ADEE16BBFC17F4B4633EE");
    munit_assert_int(
        RUN(&bench, login, false, DFC_MFP_CARD_KEY_BASE + DfcMfpKeyLevel3, key, random),
        ==,
        DfcReaderOk);
    expect_sent(0, "760390");
    expect_sent(1, "7256B865122809158E61E408A90B6FDF37698F32640C822F0FA28023412162C2C0");
    expect_got("90D4CD9501C4BC8A92AD148F4E31C6A0CE");
    munit_assert_uint8(bench.record.level, ==, 3);
    munit_assert_false(bench.reader.authenticated);
    return MUNIT_OK;
}

static MunitResult test_plus_life(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Plus bench;
    uint8_t key[16] = {7, 7, 7}, wrong[16] = {0}, blocks[48];
    plus_init(&bench, 0);
    plus_activate(&bench);
    munit_assert_int(RUN(&bench, commit), ==, DfcReaderCardError); // Keys missing
    munit_assert_uint8(bench.reader.refusal, ==, 0x0B);
    static const uint16_t needed[] = {0x9000, 0x9001, 0x9003, 0x4002};
    for(size_t i = 0; i < 4; i++)
        munit_assert_int(RUN(&bench, personalize, needed[i], key), ==, DfcReaderOk);
    munit_assert_int(RUN(&bench, commit), ==, DfcReaderOk);
    plus_activate(&bench);
    munit_assert_int(RUN(&bench, login, false, 0x9003, key, reader_random), ==, DfcReaderOk);
    plus_activate(&bench);
    munit_assert_int(dfc_mfp_reader_begin_read(&bench.reader, 4, 1, false), ==, DfcReaderInvalid);
    munit_assert_int(
        RUN(&bench, login, true, 0x4002, wrong, reader_random), ==, DfcReaderCardError);
    munit_assert_int(RUN(&bench, login, true, 0x4002, key, reader_random), ==, DfcReaderOk);
    munit_assert_true(bench.reader.authenticated);
    for(uint8_t i = 0; i < sizeof(blocks); i++)
        blocks[i] = (uint8_t)(3 * i);
    munit_assert_int(RUN(&bench, write, 4, 3, blocks), ==, DfcReaderOk);
    munit_assert_memory_equal(48, bench.memory + 4 * 16, blocks);
    munit_assert_int(RUN(&bench, read, 4, 3, false), ==, DfcReaderOk);
    munit_assert_memory_equal(48, bench.reader.data, blocks);
    munit_assert_int(RUN(&bench, read, 5, 1, true), ==, DfcReaderOk);
    munit_assert_memory_equal(16, bench.reader.data, blocks + 16);
    munit_assert_int(RUN(&bench, read, 4, 3, false), ==, DfcReaderOk);
    // A second login in the session proves the key again and leaves counters alone.
    munit_assert_uint(bench.reader.reads, ==, 3);
    munit_assert_uint(bench.reader.writes, ==, 1);
    munit_assert_int(dfc_mfp_reader_begin_read(&bench.reader, 4, 0, false), ==, DfcReaderInvalid);
    munit_assert_int(dfc_mfp_reader_begin_read(&bench.reader, 4, 16, false), ==, DfcReaderInvalid);
    munit_assert_int(
        dfc_mfp_reader_begin_write(&bench.reader, 4, 4, blocks), ==, DfcReaderInvalid);

    // Forged answers, one bit at a time.
    DfcMfpReader before = bench.reader;
    DfcMfp card = bench.card;
    for(size_t octet = 1; octet < 25; octet += 3) {
        uint8_t request[DFC_MFP_READER_MESSAGE_MAX];
        size_t length;
        bench.reader = before;
        bench.card = card;
        munit_assert_int(dfc_mfp_reader_begin_read(&bench.reader, 4, 1, false), ==, DfcReaderOk);
        dfc_mfp_reader_step(&bench.reader, NULL, 0, request, &length);
        DfcIsoDepReader link = bench.link;
        dfc_iso_dep_reader_begin_message(&bench.link, request, length, got, sizeof(got));
        munit_assert_int(plus_link(&bench), ==, DfcReaderOk);
        munit_assert_size(bench.link.answer_length, ==, 25);
        bench.link = link;
        got[octet] ^= 0x40;
        munit_assert_int(
            dfc_mfp_reader_step(&bench.reader, got, 25, request, &length),
            ==,
            DfcReaderIntegrityError);
        munit_assert_false(bench.reader.authenticated);
        munit_assert_size(bench.reader.length, ==, 0);
    }
    return MUNIT_OK;
}

static MunitResult test_iso_dep_losses(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Plus bench;
    uint8_t key[16];
    memset(key, 0xFF, sizeof(key));
    // Lose each frame of a long read once, on the way out and on the way back.
    for(unsigned number = 1; number <= 2; number++) {
        for(int answers = 0; answers < 2; answers++) {
            plus_init(&bench, 3);
            for(size_t i = 0; i < 48; i++)
                bench.memory[4 * 16 + i] = (uint8_t)(i ^ 0x5A);
            plus_activate(&bench);
            munit_assert_int(
                RUN(&bench, login, true, 0x4002, key, reader_random), ==, DfcReaderOk);
            *(answers ? &bench.lose_answer : &bench.lose_request) = number;
            munit_assert_int(RUN(&bench, read, 4, 3, false), ==, DfcReaderOk);
            munit_assert_memory_equal(48, bench.reader.data, bench.memory + 4 * 16);
            munit_assert_uint(bench.card.reads, ==, 1); // The card worked once
            bench.lose_request = bench.lose_answer = 0;
            munit_assert_int(RUN(&bench, read, 4, 1, false), ==, DfcReaderOk);
        }
    }
    munit_assert_int(dfc_iso_dep_reader_begin_deselect(&bench.link), ==, DfcReaderOk);
    munit_assert_int(plus_link(&bench), ==, DfcReaderOk);
    munit_assert_false(bench.link.active);
    munit_assert_int(
        dfc_iso_dep_reader_begin_message(&bench.link, key, 1, got, sizeof(got)),
        ==,
        DfcReaderInvalid);
    return MUNIT_OK;
}

static DfcReaderStatus link_step(DfcIsoDepReader* link, const char* in, const char* out) {
    uint8_t frame[64], output[DFC_ISO_DEP_READER_FRAME_MAX], expected[64];
    size_t length, wanted = unhex(out, expected);
    DfcReaderStatus status =
        dfc_iso_dep_reader_step(link, frame, unhex(in, frame), output, &length);
    munit_assert_size(length, ==, wanted);
    munit_assert_memory_equal(length, output, expected);
    return status;
}

// By the rules of the standard alone, with no card behind it.
static MunitResult test_iso_dep_rules(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcIsoDepReader link, ready;
    uint8_t message[20], reply[8];
    memset(message, 0xEE, sizeof(message));
    dfc_iso_dep_reader_begin(&ready, 5);
    munit_assert_int(link_step(&ready, "", "E050"), ==, DfcReaderPending);
    link = ready;
    munit_assert_int(link_step(&link, "", ""), ==, DfcReaderCardError);
    link = ready;
    munit_assert_int(link_step(&link, "0578", ""), ==, DfcReaderProtocolError);
    munit_assert_int(link_step(&ready, "0270", ""), ==, DfcReaderOk); // 16 octets a frame
    munit_assert_uint8(ready.max_inf, ==, 13);

    // Sent in two parts, the first repeated because the card missed it. The card asks for
    // time, and its answer comes in two parts too.
    link = ready;
    munit_assert_int(
        dfc_iso_dep_reader_begin_message(&link, message, 20, reply, sizeof(reply)),
        ==,
        DfcReaderOk);
    const char* first = "12EEEEEEEEEEEEEEEEEEEEEEEEEE";
    munit_assert_int(link_step(&link, "", first), ==, DfcReaderPending);
    munit_assert_int(link_step(&link, "", "B2"), ==, DfcReaderPending);
    munit_assert_int(link_step(&link, "A3", first), ==, DfcReaderPending);
    munit_assert_int(link_step(&link, "A2", "03EEEEEEEEEEEEEE"), ==, DfcReaderPending);
    munit_assert_uint8(link.extra_time, ==, 0);
    munit_assert_int(link_step(&link, "F20B", "F20B"), ==, DfcReaderPending);
    munit_assert_uint8(link.extra_time, ==, 11);
    munit_assert_int(link_step(&link, "13010203", "A2"), ==, DfcReaderPending);
    munit_assert_uint8(link.extra_time, ==, 0);
    munit_assert_int(link_step(&link, "", "A2"), ==, DfcReaderPending); // Not a NAK here
    munit_assert_int(link_step(&link, "0204", ""), ==, DfcReaderOk);
    munit_assert_size(link.answer_length, ==, 4);
    munit_assert_memory_equal(4, reply, "\x01\x02\x03\x04");

    static const struct {
        const char* answer;
        DfcReaderStatus status;
    } wrong[] = {
        {"0301", DfcReaderProtocolError}, // Another block's number
        {"12", DfcReaderProtocolError}, // Goes on but brings nothing
        {"A2", DfcReaderProtocolError}, // Asks for more when there is none
        {"B2", DfcReaderProtocolError}, // Only a reader sends a NAK
        {"0A0001", DfcReaderProtocolError}, // A card number we never gave
        {"02010203040506070809", DfcReaderBufferTooSmall},
    };
    for(size_t i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++) {
        link = ready;
        dfc_iso_dep_reader_begin_message(&link, message, 2, reply, sizeof(reply));
        munit_assert_int(link_step(&link, "", "02EEEE"), ==, DfcReaderPending);
        munit_assert_int(link_step(&link, wrong[i].answer, ""), ==, wrong[i].status);
        munit_assert_false(link.active);
    }
    // Two more tries, then no more.
    link = ready;
    dfc_iso_dep_reader_begin_message(&link, message, 2, reply, sizeof(reply));
    link_step(&link, "", "02EEEE");
    munit_assert_int(link_step(&link, "", "B2"), ==, DfcReaderPending);
    munit_assert_int(link_step(&link, "F200", "B2"), ==, DfcReaderPending); // No such time
    munit_assert_int(link_step(&link, "", ""), ==, DfcReaderCardError);
    return MUNIT_OK;
}

// The same link to a DESFire.
static MunitResult test_iso_dep_desfire(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential* credential = dfc_credential_alloc();
    load_standard_credential(credential);
    DfcVirtualPiccSession* session = dfc_virtual_picc_session_alloc(credential);
    DfcVirtualPiccActivation activation;
    munit_assert_not_null(session);
    munit_assert_int(
        dfc_virtual_picc_scan_iso14443a(session, &activation), ==, DfcVirtualPiccStatusOk);
    static const uint8_t get_version[] = {0x90, 0x60, 0, 0, 0};
    static const uint8_t go_on[] = {0x90, 0xAF, 0, 0, 0};
    DfcIsoDepReader link;
    uint8_t frame[256], output[DFC_ISO_DEP_READER_FRAME_MAX], reply[64];
    size_t length, frame_length;
    dfc_iso_dep_reader_begin(&link, 5);
    for(int message = 0; message < 5; message++) {
        DfcReaderStatus status;
        frame_length = 0;
        if(message)
            munit_assert_int(
                dfc_iso_dep_reader_begin_message(
                    &link, message == 1 ? get_version : go_on, 5, reply, sizeof(reply)),
                ==,
                message < 4 ? DfcReaderOk : DfcReaderInvalid);
        if(message == 4) break; // Deselected
        while((status = dfc_iso_dep_reader_step(&link, frame, frame_length, output, &length)) ==
              DfcReaderPending)
            munit_assert_int(
                dfc_virtual_picc_iso_dep_frame_exchange(
                    session, output, length, frame, sizeof(frame), &frame_length),
                ==,
                DfcVirtualPiccStatusOk);
        munit_assert_int(status, ==, DfcReaderOk);
        if(message == 0) {
            munit_assert_size(link.ats[0], ==, frame_length);
        } else {
            munit_assert_size(link.answer_length, ==, message < 3 ? 9 : 16);
            munit_assert_uint8(reply[link.answer_length - 2], ==, 0x91);
            munit_assert_uint8(reply[link.answer_length - 1], ==, message < 3 ? 0xAF : 0x00);
        }
        if(message == 3) {
            frame_length = 0;
            munit_assert_int(dfc_iso_dep_reader_begin_deselect(&link), ==, DfcReaderOk);
            while((status = dfc_iso_dep_reader_step(
                       &link, frame, frame_length, output, &length)) == DfcReaderPending)
                dfc_virtual_picc_iso_dep_frame_exchange(
                    session, output, length, frame, sizeof(frame), &frame_length);
            munit_assert_int(status, ==, DfcReaderOk);
        }
    }
    dfc_virtual_picc_session_free(session);
    dfc_credential_free(credential);
    return MUNIT_OK;
}

// The Ultimate Magic Card

static MunitResult test_magic(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static DfcGen4 card;
    static uint8_t memory[DFC_GEN4_MEMORY_LENGTH], settings[DFC_GEN4_SETTINGS_LENGTH];
    static const uint8_t password[4] = {0}, wrong[4] = {1};
    const uint8_t* octets;
    size_t length;
    DfcTypeAFrame request;
    uint8_t arguments[40] = {5};
    memset(memory, 0, sizeof(memory));
    unhex("9C1234569C", memory);
    memory[4] = 0x9C ^ 0x12 ^ 0x34 ^ 0x56;
    memset(settings, 0, sizeof(settings));
    settings[DfcGen4Atqa] = 4;
    settings[DfcGen4Sak] = 8;
    settings[DfcGen4LastBlock] = 63;
    munit_assert_true(
        dfc_gen4_init(&card, &(DfcGen4Config){.memory = memory, .settings = settings}));
    select_card(magic_card, &card);

    // No length makes up for a function that does not exist.
    munit_assert_false(
        dfc_gen4_build_command(&request, password, (DfcGen4Function)0xF1, arguments, SIZE_MAX));
    memset(arguments + 1, 0x77, 16);
    munit_assert_true(
        dfc_gen4_build_command(&request, password, DfcGen4WriteBlock, arguments, 17));
    dfc_gen4_exchange(&card, &request, &answer);
    munit_assert_int(
        dfc_gen4_read_answer(&answer, DfcGen4WriteBlock, &octets, &length), ==, DfcReaderOk);
    munit_assert_size(length, ==, 0);
    munit_assert_memory_equal(16, memory + 5 * 16, arguments + 1);
    munit_assert_true(dfc_gen4_build_command(&request, password, DfcGen4ReadBlock, arguments, 1));
    dfc_gen4_exchange(&card, &request, &answer);
    munit_assert_int(
        dfc_gen4_read_answer(&answer, DfcGen4ReadBlock, &octets, &length), ==, DfcReaderOk);
    munit_assert_size(length, ==, 16);
    munit_assert_memory_equal(16, octets, arguments + 1);
    // The card loses the limit of its memory over this, so the settings come from before.
    uint8_t reported[DFC_GEN4_SETTINGS_LENGTH];
    memcpy(reported, settings, sizeof(reported));
    munit_assert_true(dfc_gen4_build_command(&request, password, DfcGen4GetSettings, NULL, 0));
    dfc_gen4_exchange(&card, &request, &answer);
    munit_assert_int(
        dfc_gen4_read_answer(&answer, DfcGen4GetSettings, &octets, &length), ==, DfcReaderOk);
    munit_assert_memory_equal(DFC_GEN4_SETTINGS_LENGTH, octets, reported);

    // The one command that never comes out, and arguments of the wrong size.
    munit_assert_false(
        dfc_gen4_build_command(&request, password, (DfcGen4Function)0xF1, settings, 30));
    munit_assert_uint(request.bits, ==, 0);
    munit_assert_false(dfc_gen4_build_command(&request, password, (DfcGen4Function)0xF1, NULL, 0));
    munit_assert_false(
        dfc_gen4_build_command(&request, password, DfcGen4SetSettings, settings, 29));
    munit_assert_false(dfc_gen4_build_command(&request, password, DfcGen4SetPassword, wrong, 3));

    dfc_gen4_field_off(&card);
    select_card(magic_card, &card);
    munit_assert_true(dfc_gen4_build_command(&request, wrong, DfcGen4GetVersion, NULL, 0));
    dfc_gen4_exchange(&card, &request, &answer);
    munit_assert_int(
        dfc_gen4_read_answer(&answer, DfcGen4GetVersion, &octets, &length),
        ==,
        DfcReaderCardError);
    dfc_type_a_reply(&answer, password, 4, true);
    munit_assert_int(
        dfc_gen4_read_answer(&answer, DfcGen4GetVersion, &octets, &length),
        ==,
        DfcReaderProtocolError);
    munit_assert_int(
        dfc_gen4_read_answer(&answer, DfcGen4SetShadow, &octets, &length),
        ==,
        DfcReaderProtocolError);
    answer.data[1] ^= 1;
    munit_assert_int(
        dfc_gen4_read_answer(&answer, DfcGen4GetVersion, &octets, &length),
        ==,
        DfcReaderIntegrityError);
    return MUNIT_OK;
}

#define TEST(name, function) {name, function, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}

static MunitTest tests[] = {
    TEST("/selection", test_selection),
    TEST("/classic", test_classic),
    TEST("/classic-refusals", test_classic_refusals),
    TEST("/classic-unlock", test_classic_unlock),
    TEST("/ultralight", test_ultralight),
    TEST("/ultralight-logins", test_ultralight_logins),
    TEST("/ultralight-messaging", test_ultralight_messaging),
    TEST("/iso-dep-rules", test_iso_dep_rules),
    TEST("/iso-dep-losses", test_iso_dep_losses),
    TEST("/iso-dep-desfire", test_iso_dep_desfire),
    TEST("/plus-published", test_plus_published),
    TEST("/plus-life", test_plus_life),
    TEST("/magic", test_magic),
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/mifare-reader", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[MUNIT_ARRAY_PARAM(argc + 1)]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
