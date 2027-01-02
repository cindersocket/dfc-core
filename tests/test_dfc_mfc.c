// MIFARE Classic behaviour that no trace covers. What the traced cards did is
// tested by test_dfc_mifare_replay. Every case here is synthetic but /genuine-ev1,
// whose captures record commands and answers and not the frames on air.
#include <dirent.h>
#include <stdio.h>
#include <string.h>

#include "dfc_base.h"
#include "dfc_mfc.h"
#include "dfc_port_host.h"
#include "munit.h"

#define NO_REPLY  (-1)
#define NOT_SHORT (-2)

static const uint8_t factory_key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
static const uint8_t other_key[6] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x65};
static const uint8_t factory_access[4] = {0xFF, 0x07, 0x80, 0x69};

// A card and the reader talking to it, each with its own cipher.
typedef struct {
    DfcMfc card;
    uint8_t memory[256 * DFC_MFC_BLOCK_LENGTH];
    DfcCrypto1 cipher;
    bool encrypted;
    // One more than the login octet whose parity bit is sent wrong, or zero.
    unsigned wrong_parity;
    // The card's radio reports no parity.
    bool parity_unknown;
    DfcTypeAFrame reply;
} Bench;

static uint8_t* block_at(Bench* bench, unsigned block) {
    return bench->memory + block * DFC_MFC_BLOCK_LENGTH;
}

static void set_trailer(Bench* bench, unsigned block, const uint8_t access[4]) {
    memcpy(block_at(bench, block), factory_key, 6);
    memcpy(block_at(bench, block) + 6, access, 4);
    memcpy(block_at(bench, block) + 10, other_key, 6);
}

static DfcMfcConfig
    bench_config(Bench* bench, DfcMfcType type, uint8_t uid_length, DfcMfcBehavior behavior) {
    memset(bench, 0, sizeof(*bench));
    DfcMfcConfig config = {
        .identity = {{0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}, uid_length, {0x04, 0x00}, 0x08},
        .type = type,
        .behavior = behavior,
        .memory = bench->memory,
        .block_count = dfc_mfc_block_count(type),
    };
    for(unsigned block = 3; block < config.block_count; block += block < 127 ? 4 : 16)
        set_trailer(bench, block, factory_access);
    return config;
}

static void bench_init(Bench* bench, DfcMfcType type, DfcMfcBehavior behavior) {
    DfcMfcConfig config = bench_config(bench, type, 4, behavior);
    munit_assert_true(dfc_mfc_init(&bench->card, &config));
}

// Encrypts and sends octets, and leaves the reply as it was on air.
static void transmit(Bench* bench, const uint8_t* data, size_t length, bool crc, bool damaged) {
    DfcTypeAFrame frame;
    dfc_type_a_reply(&frame, data, length, crc);
    for(size_t i = 0; bench->encrypted && i < frame.bits / 8u; i++) {
        bool parity = dfc_type_a_parity_bit(&frame, i);
        frame.data[i] ^= dfc_crypto1_byte(&bench->cipher, 0, false);
        dfc_type_a_set_parity_bit(&frame, i, parity ^ dfc_crypto1_peek(&bench->cipher));
    }
    if(damaged) dfc_type_a_set_parity_bit(&frame, 0, !dfc_type_a_parity_bit(&frame, 0));
    frame.parity_unknown = bench->parity_unknown;
    dfc_mfc_exchange(&bench->card, &frame, &bench->reply);
}

// The same, with the reply decrypted. Returns a short reply's value.
static int exchange(Bench* bench, const uint8_t* data, size_t length, bool crc, bool damaged) {
    transmit(bench, data, length, crc, damaged);
    if(bench->reply.bits == 0) return NO_REPLY;
    if(bench->reply.bits != 4) {
        for(size_t i = 0; bench->encrypted && i < bench->reply.bits / 8u; i++) {
            bench->reply.data[i] ^= dfc_crypto1_byte(&bench->cipher, 0, false);
            bool parity = dfc_type_a_parity_bit(&bench->reply, i);
            munit_assert_uint(
                parity ^ dfc_crypto1_peek(&bench->cipher),
                ==,
                dfc_type_a_odd_parity(bench->reply.data[i]));
        }
        return NOT_SHORT;
    }
    uint8_t value = bench->reply.data[0];
    for(unsigned i = 0; bench->encrypted && i < 4; i++)
        value ^= (uint8_t)(dfc_crypto1_bit(&bench->cipher, 0, false) << i);
    return value;
}

static int command(Bench* bench, uint8_t code, uint8_t block) {
    uint8_t data[2] = {code, block};
    return exchange(bench, data, sizeof(data), true, false);
}

static bool wake(Bench* bench, uint8_t code) {
    DfcTypeAFrame frame = {.data = {code}, .bits = 7};
    dfc_mfc_exchange(&bench->card, &frame, &bench->reply);
    bench->encrypted = false;
    return bench->reply.bits == 16;
}

static void select_level(Bench* bench, uint8_t code) {
    uint8_t anticollision[2] = {code, 0x20};
    exchange(bench, anticollision, sizeof(anticollision), false, false);
    munit_assert_uint(bench->reply.bits, ==, 40);
    uint8_t select[7] = {code, 0x70};
    memcpy(select + 2, bench->reply.data, 5);
    exchange(bench, select, sizeof(select), true, false);
    munit_assert_uint(bench->reply.bits, ==, 24);
}

static void new_field(Bench* bench) {
    dfc_mfc_field_off(&bench->card);
    munit_assert_true(wake(bench, 0x26));
    select_level(bench, 0x93);
    if(bench->card.config.identity.uid_length == 7) {
        munit_assert_uint(bench->reply.data[0], ==, 0x04);
        select_level(bench, 0x95);
    }
    munit_assert_uint(bench->reply.data[0], ==, 0x08);
}

static uint32_t load_be32(const uint8_t* data) {
    return (uint32_t)data[0] << 24 | (uint32_t)data[1] << 16 | (uint32_t)data[2] << 8 | data[3];
}

// Runs the reader's half of a login. Returns the card's last reply.
static int login(Bench* bench, uint8_t code, uint8_t block, const uint8_t key[6]) {
    uint8_t request[2] = {code, block};
    transmit(bench, request, sizeof(request), true, false);
    if(bench->reply.bits != 32) return NO_REPLY;
    const DfcTypeAIdentity* identity = &bench->card.config.identity;
    uint32_t nonce = load_be32(bench->reply.data);
    dfc_crypto1_init(&bench->cipher, key);
    // Inside a session the challenge comes under the new key.
    uint32_t stream = dfc_crypto1_word(
        &bench->cipher,
        nonce ^ load_be32(identity->uid + identity->uid_length - 4),
        bench->encrypted);
    if(bench->encrypted) nonce ^= stream;
    static const uint8_t reader_nonce[4] = {0x12, 0x34, 0x56, 0x78};
    uint32_t answer = dfc_crypto1_successor(nonce, 64);
    DfcTypeAFrame frame = {.bits = 64, .parity_unknown = bench->parity_unknown};
    for(unsigned i = 0; i < 8; i++) {
        uint8_t plain = i < 4 ? reader_nonce[i] : (uint8_t)(answer >> (56 - 8 * i));
        frame.data[i] = plain ^ dfc_crypto1_byte(&bench->cipher, i < 4 ? plain : 0, false);
        dfc_type_a_set_parity_bit(
            &frame,
            i,
            dfc_type_a_odd_parity(plain) ^ dfc_crypto1_peek(&bench->cipher) ^
                (bench->wrong_parity == i + 1));
    }
    dfc_mfc_exchange(&bench->card, &frame, &bench->reply);
    if(bench->reply.bits == 4) return bench->reply.data[0];
    if(bench->reply.bits != 32) return NO_REPLY;
    munit_assert_uint32(
        load_be32(bench->reply.data) ^ dfc_crypto1_word(&bench->cipher, 0, false),
        ==,
        dfc_crypto1_successor(nonce, 96));
    bench->encrypted = true;
    return NOT_SHORT;
}

static void open_sector(Bench* bench, uint8_t code, uint8_t block) {
    new_field(bench);
    munit_assert_int(
        login(bench, code, block, code == 0x60 ? factory_key : other_key), ==, NOT_SHORT);
}

static void put_value(uint8_t* block, uint32_t value) {
    for(unsigned i = 0; i < 4; i++) {
        block[i] = block[8 + i] = (uint8_t)(value >> (8 * i));
        block[4 + i] = (uint8_t)~block[i];
    }
    block[12] = block[14] = 0x5A;
    block[13] = block[15] = 0xA5;
}

static MunitResult test_configuration(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    DfcMfc card;
    DfcMfcConfig config = bench_config(&bench, DfcMfc1K, 4, (DfcMfcBehavior){0});
    munit_assert_true(dfc_mfc_init(&card, &config));
    config.block_count = 72;
    munit_assert_true(dfc_mfc_init(&card, &config));
    // Hidden sectors are the two extra ones, so they need the room.
    config.hidden_sectors = true;
    munit_assert_true(dfc_mfc_init(&card, &config));
    config.block_count = 64;
    munit_assert_false(dfc_mfc_init(&card, &config));
    config.hidden_sectors = false;
    config.block_count = 63;
    munit_assert_false(dfc_mfc_init(&card, &config));
    config.block_count = 64;
    config.identity.uid_length = 5;
    munit_assert_false(dfc_mfc_init(&card, &config));
    config.identity.uid_length = 4;
    config.memory = NULL;
    munit_assert_false(dfc_mfc_init(&card, &config));
    munit_assert_false(dfc_mfc_init(&card, NULL));
    munit_assert_false(dfc_mfc_init(NULL, &config));
    munit_assert_size(dfc_mfc_block_count(DfcMfcMini), ==, 20);
    munit_assert_size(dfc_mfc_block_count(DfcMfc4K), ==, 256);
    munit_assert_size(dfc_mfc_block_count((DfcMfcType)99), ==, 0);
    return MUNIT_OK;
}

static MunitResult test_seven_byte_uid(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    DfcMfcConfig config = bench_config(&bench, DfcMfc1K, 7, (DfcMfcBehavior){0});
    munit_assert_true(dfc_mfc_init(&bench.card, &config));
    block_at(&bench, 4)[0] = 0x77;
    open_sector(&bench, 0x60, 4);
    munit_assert_int(command(&bench, 0x30, 4), ==, NOT_SHORT);
    munit_assert_uint(bench.reply.data[0], ==, 0x77);
    return MUNIT_OK;
}

// What NXP's EV1 does with a frame it cannot use, as recorded in batch 20261229-43.
static MunitResult test_damaged_frame(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t zero[4] = {0}, pattern[17] = {1, 2, 3};
    static const uint8_t read4[5] = {0x30, 4}, bad_crc[4] = {0x30, 4, 0, 0};
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){0});
    put_value(block_at(&bench, 4), 7);
    uint8_t before[16];
    memcpy(before, block_at(&bench, 5), sizeof(before));
    for(unsigned kind = 0; kind < 8; kind++) {
        open_sector(&bench, 0x60, 4);
        int answer = 0, expected = 5;
        switch(kind) {
        case 0: // Parity
            answer = exchange(&bench, read4, 2, true, true);
            break;
        case 1:
            answer = exchange(&bench, bad_crc, 4, false, false);
            break;
        case 2: // Length
            answer = exchange(&bench, read4, 3, true, false);
            expected = NO_REPLY;
            break;
        case 3: // With a value waiting for its transfer
            munit_assert_int(command(&bench, 0xC2, 4), ==, DFC_TYPE_A_ACK);
            munit_assert_int(exchange(&bench, zero, 4, true, false), ==, NO_REPLY);
            answer = exchange(&bench, bad_crc, 4, false, false);
            expected = 1;
            break;
        case 4:
            munit_assert_int(command(&bench, 0xC2, 4), ==, DFC_TYPE_A_ACK);
            answer = exchange(&bench, zero, 4, true, true);
            expected = 1;
            break;
        case 5:
            munit_assert_int(command(&bench, 0xA0, 5), ==, DFC_TYPE_A_ACK);
            answer = exchange(&bench, pattern, 16, true, true);
            break;
        case 6:
            munit_assert_int(command(&bench, 0xA0, 5), ==, DFC_TYPE_A_ACK);
            answer = exchange(&bench, pattern, 17, true, false);
            expected = NO_REPLY;
            break;
        default: // A login, still inside the cipher
            answer = exchange(&bench, (const uint8_t[]){0x60, 8}, 2, true, true);
        }
        munit_assert_int(answer, ==, expected);
        // Whatever it was, the session is over and the card not halted.
        munit_assert_int(command(&bench, 0x30, 4), ==, NO_REPLY);
        munit_assert_true(wake(&bench, 0x26));
        munit_assert_memory_equal(16, block_at(&bench, 5), before);
    }
    return MUNIT_OK;
}

// A frame too short to hold an octet ends the session in silence, whatever the card waits for.
static MunitResult test_frames_without_an_octet(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const DfcMfcBehavior behaviors[] = {
        {0},
#if DFC_ENABLE_MIFARE_CLASSIC_CLONES
        {.silent_on_damage = true},
        {.refuses_in_clear = true},
#endif
    };
    for(size_t kind = 0; kind < sizeof(behaviors) / sizeof(behaviors[0]); kind++) {
        bench_init(&bench, DfcMfc1K, behaviors[kind]);
        for(uint16_t bits = 1; bits < 7; bits++) {
            for(unsigned state = 0; state < 4; state++) {
                put_value(block_at(&bench, 5), 7);
                if(state == 0)
                    new_field(&bench);
                else
                    open_sector(&bench, 0x60, 4);
                if(state == 2) munit_assert_int(command(&bench, 0xA0, 5), ==, DFC_TYPE_A_ACK);
                if(state == 3) munit_assert_int(command(&bench, 0xC1, 5), ==, DFC_TYPE_A_ACK);
                DfcTypeAFrame frame = {.data = {0x05}, .bits = bits};
                dfc_mfc_exchange(&bench.card, &frame, &bench.reply);
                munit_assert_uint(bench.reply.bits, ==, 0);
                munit_assert_int(command(&bench, 0x30, 4), ==, NO_REPLY);
                munit_assert_true(wake(&bench, 0x26));
            }
        }
    }
    return MUNIT_OK;
}

static MunitResult test_halt_lengths(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){0});
    for(size_t length = 1; length <= 12; length++) {
        uint8_t halt[12] = {0x50, (uint8_t)length};
        bool halts = length >= 2 && length <= 10;
        for(unsigned session = 0; session < 2; session++) {
            if(session)
                open_sector(&bench, 0x60, 4);
            else
                new_field(&bench);
            munit_assert_int(exchange(&bench, halt, length, true, false), ==, NO_REPLY);
            munit_assert_int(wake(&bench, 0x26), ==, !halts);
            munit_assert_true(wake(&bench, 0x52) || !halts);
        }
    }
    return MUNIT_OK;
}

// Loaded from a dump as the Proxmark3 client writes it, which gives both the same bits.
static MunitResult test_originality_sectors(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t access[4] = {0x70, 0xF0, 0xF8, 0x69};
    DfcMfcConfig config = bench_config(&bench, DfcMfc1K, 4, (DfcMfcBehavior){0});
    config.block_count = 72;
    set_trailer(&bench, 67, access);
    set_trailer(&bench, 71, access);
    munit_assert_true(dfc_mfc_init(&bench.card, &config));
    for(uint8_t block = 64; block < 72; block++) {
        for(uint8_t code = 0x60; code <= 0x61; code++) {
            open_sector(&bench, code, block);
            bool shown = block == 71 || (block >= 68 && code == 0x61);
            munit_assert_int(command(&bench, 0x30, block), ==, shown ? NOT_SHORT : 4);
            open_sector(&bench, code, block);
            munit_assert_int(command(&bench, 0xA0, block), ==, 4);
        }
    }
    return MUNIT_OK;
}

static MunitResult test_login_past_the_end(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const DfcMfcBehavior silent = {.silent_on_damage = true};
    for(unsigned round = 0; round < 2; round++) {
        bench_init(&bench, DfcMfc1K, round ? silent : (DfcMfcBehavior){0});
        new_field(&bench);
        munit_assert_int(command(&bench, 0x60, 64), ==, round ? NO_REPLY : 4);
        open_sector(&bench, 0x60, 4);
        munit_assert_int(command(&bench, 0x61, 255), ==, round ? NO_REPLY : 4);
    }
    return MUNIT_OK;
}

// A radio that drops the parity bits costs the card that check and no other.
static MunitResult test_unknown_parity(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t read4[2] = {0x30, 4};
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){0});
    bench.parity_unknown = true;
    bench.wrong_parity = 3;
    open_sector(&bench, 0x60, 4);
    munit_assert_int(exchange(&bench, read4, 2, true, true), ==, NOT_SHORT);
    munit_assert_int(
        exchange(&bench, (const uint8_t[4]){0x30, 4, 0, 0}, 4, false, false), ==, 0x05);
    new_field(&bench);
    munit_assert_int(login(&bench, 0x60, 4, other_key), ==, NO_REPLY);
    return MUNIT_OK;
}

static MunitResult test_failed_login(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){0});
    new_field(&bench);
    munit_assert_int(login(&bench, 0x60, 4, other_key), ==, NO_REPLY);
    munit_assert_int(command(&bench, 0x30, 4), ==, NO_REPLY);
    munit_assert_true(wake(&bench, 0x26));

    // The right key with any one parity bit wrong.
    for(bench.wrong_parity = 1; bench.wrong_parity <= 8; bench.wrong_parity++) {
        new_field(&bench);
        munit_assert_int(login(&bench, 0x60, 4, factory_key), ==, NO_REPLY);
    }
    bench.wrong_parity = 0;

    // The refusing specimen's answer is encrypted under the card's own key.
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){.refuses_failed_login = true});
    new_field(&bench);
    int answer = login(&bench, 0x60, 4, other_key);
    munit_assert_int(answer, >=, 0);
    munit_assert_false(bench.card.encrypted);
    munit_assert_true(wake(&bench, 0x26));

    // A weak generator never starts from zero, where it would stick.
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){.nonce = DfcMfcNonceWeak});
    new_field(&bench);
    dfc_host_set_random_buffer((const uint8_t[2]){0, 0}, 2);
    munit_assert_int(login(&bench, 0x60, 4, factory_key), ==, NOT_SHORT);
    dfc_host_clear_random_buffer();
    munit_assert_uint32(bench.card.nonce, !=, 0);
    return MUNIT_OK;
}

// No random source: no challenge, rather than a predictable one.
static MunitResult
    test_random_failure_sends_no_challenge(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static uint8_t before[sizeof(bench.memory)];
    for(unsigned nonce = DfcMfcNonceRandom; nonce <= DfcMfcNonceWeak; nonce++) {
        bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){.nonce = (DfcMfcNonce)nonce});
        memcpy(before, bench.memory, sizeof(before));
        new_field(&bench);
        dfc_host_set_random_buffer((const uint8_t[1]){0}, 1);
        munit_assert_int(command(&bench, 0x60, 4), ==, NO_REPLY);
        dfc_host_clear_random_buffer();
        munit_assert_false(bench.card.encrypted);
        munit_assert_memory_equal(sizeof(before), bench.memory, before);
        open_sector(&bench, 0x60, 4);
    }
    return MUNIT_OK;
}

static MunitResult test_corrupt_access_bits(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    // Each stored bit has a complement. Any single flip must lock the sector.
    for(unsigned bit = 0; bit < 24; bit++) {
        bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){0});
        block_at(&bench, 7)[6 + bit / 8] ^= (uint8_t)(1u << (bit % 8));
        for(uint8_t block = 4; block < 8; block++) {
            open_sector(&bench, 0x60, 4);
            munit_assert_int(command(&bench, 0x30, block), ==, 0x04);
            open_sector(&bench, 0x60, 4);
            munit_assert_int(command(&bench, 0xA0, block), ==, 0x04);
        }
    }
    return MUNIT_OK;
}

static MunitResult test_large_sector_groups(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    // Group 1 never readable (111), the other data groups open, trailer 001.
    static const uint8_t access[4] = {0xDD, 0x25, 0xA2, 0x00};
    bench_init(&bench, DfcMfc4K, (DfcMfcBehavior){0});
    set_trailer(&bench, 255, access);
    for(unsigned block = 240; block < 256; block++) {
        open_sector(&bench, 0x60, 240);
        bool closed = block >= 245 && block < 250;
        munit_assert_int(command(&bench, 0x30, (uint8_t)block), ==, closed ? 0x04 : NOT_SHORT);
    }
    // The neighbouring sector needs its own login.
    open_sector(&bench, 0x60, 240);
    munit_assert_int(command(&bench, 0x30, 239), ==, 0x04);
    return MUNIT_OK;
}

static MunitResult test_mini(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfcMini, (DfcMfcBehavior){0});
    put_value(block_at(&bench, 16), 40);
    open_sector(&bench, 0x60, 16);
    munit_assert_int(command(&bench, 0xC1, 16), ==, 0x0A);
    munit_assert_int(exchange(&bench, (const uint8_t[4]){2}, 4, true, false), ==, NO_REPLY);
    munit_assert_int(command(&bench, 0xB0, 18), ==, 0x0A);
    munit_assert_uint(block_at(&bench, 18)[0], ==, 42);
    munit_assert_uint(block_at(&bench, 18)[12], ==, 0x5A);
    new_field(&bench);
    munit_assert_int(login(&bench, 0x60, 20, factory_key), ==, NO_REPLY);
    return MUNIT_OK;
}

static MunitResult test_readable_key_b(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){.readable_key_b_has_access = true});
    open_sector(&bench, 0x61, 4);
    munit_assert_int(command(&bench, 0x30, 4), ==, NOT_SHORT);
    munit_assert_int(command(&bench, 0xA0, 7), ==, DFC_TYPE_A_ACK);
    return MUNIT_OK;
}

// The access bits, as stored, that give a sector one trailer condition and
// leave its data blocks at 000.
static void trailer_condition(unsigned condition, uint8_t access[4]) {
    unsigned c1 = (condition >> 2 & 1) << 3, c2 = (condition >> 1 & 1) << 3;
    unsigned c3 = (condition & 1) << 3;
    access[0] = (uint8_t)((c2 ^ 15) << 4 | (c1 ^ 15));
    access[1] = (uint8_t)(c1 << 4 | (c3 ^ 15));
    access[2] = (uint8_t)(c3 << 4 | c2);
    access[3] = 0x69;
}

// The public MF1S50YYX data sheet grants the keys and the access bits
// separately. The captures rewrote trailers with the keys they already held,
// so they do not show which keys a card keeps.
static MunitResult test_trailer_writes(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    // For each condition: what Key A and then Key B may change.
    static const char* const allowed[8][2] = {
        {"keys", ""},
        {"keys access", ""},
        {"", ""},
        {"", "keys access"},
        {"", "keys"},
        {"", "access"},
        {"", ""},
        {"", ""},
    };
    static const uint8_t written[16] = {
        1, 2, 3, 4, 5, 6, 0xFF, 7, 0x80, 0x11, 7, 8, 9, 10, 11, 12};
    for(unsigned condition = 0; condition < 8; condition++) {
        for(unsigned key = 0; key < 2; key++) {
            const char* rights = allowed[condition][key];
            uint8_t access[4], expected[16];
            trailer_condition(condition, access);
            bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){0});
            set_trailer(&bench, 7, access);
            memcpy(expected, block_at(&bench, 7), sizeof(expected));
            if(strstr(rights, "keys")) {
                memcpy(expected, written, 6);
                memcpy(expected + 10, written + 10, 6);
            }
            if(strstr(rights, "access")) memcpy(expected + 6, written + 6, 4);
            open_sector(&bench, key ? 0x61 : 0x60, 4);
            munit_assert_int(command(&bench, 0xA0, 7), ==, rights[0] ? 0x0A : 0x04);
            if(rights[0]) munit_assert_int(exchange(&bench, written, 16, true, false), ==, 0x0A);
            munit_assert_memory_equal(16, block_at(&bench, 7), expected);
        }
    }
    return MUNIT_OK;
}

// Any frame at any time: no crash, no write to block 0, and always a way back.
static int knock(Bench* bench, uint8_t code, uint16_t bits) {
    DfcTypeAFrame frame = {.data = {code}, .bits = bits};
    if(bits == 8) dfc_type_a_set_parity_bit(&frame, 0, dfc_type_a_odd_parity(code));
    bench->encrypted = false;
    dfc_mfc_exchange(&bench->card, &frame, &bench->reply);
    return bench->reply.bits == 4 ? bench->reply.data[0] : NO_REPLY;
}

static MunitResult test_backdoor_key(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t backdoor[6] = {0xA3, 0x96, 0xEF, 0xA4, 0xE2, 0x4F};
    // An ordinary card refuses the login even with a key that opens the sector.
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){0});
    new_field(&bench);
    munit_assert_int(login(&bench, 0x64, 4, factory_key), ==, NO_REPLY);

    DfcMfcBehavior behavior = {.has_backdoor_key = true};
    memcpy(behavior.backdoor_key, backdoor, sizeof(backdoor));
    bench_init(&bench, DfcMfc1K, behavior);
    block_at(&bench, 9)[0] = 0x55;
    new_field(&bench);
    munit_assert_int(login(&bench, 0x64, 4, factory_key), ==, NO_REPLY);
    new_field(&bench);
    munit_assert_int(login(&bench, 0x60, 4, backdoor), ==, NO_REPLY);
    // It reads every sector from one login, with the keys blanked.
    new_field(&bench);
    munit_assert_int(login(&bench, 0x65, 4, backdoor), ==, NOT_SHORT);
    munit_assert_int(command(&bench, 0x30, 9), ==, NOT_SHORT);
    munit_assert_uint(bench.reply.data[0], ==, 0x55);
    munit_assert_int(command(&bench, 0x30, 7), ==, NOT_SHORT);
    static const uint8_t blank[6] = {0};
    munit_assert_memory_equal(6, bench.reply.data, blank);
    munit_assert_memory_equal(4, bench.reply.data + 6, factory_access);
    munit_assert_memory_equal(6, bench.reply.data + 10, blank);
    // It changes nothing.
    munit_assert_int(command(&bench, 0xA0, 9), !=, DFC_TYPE_A_ACK);
    munit_assert_uint(block_at(&bench, 9)[0], ==, 0x55);
    return MUNIT_OK;
}

static MunitResult test_loose_opcodes(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){0});
    open_sector(&bench, 0x60, 4);
    munit_assert_int(command(&bench, 0x31, 4), !=, NOT_SHORT);

    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){.loose_opcodes = true});
    open_sector(&bench, 0x60, 4);
    munit_assert_int(command(&bench, 0x31, 4), ==, NOT_SHORT);
    // Acknowledged as a write, and never stored.
    static const uint8_t payload[16] = {0x11};
    munit_assert_int(command(&bench, 0xA1, 4), ==, DFC_TYPE_A_ACK);
    munit_assert_int(exchange(&bench, payload, sizeof(payload), true, false), ==, NO_REPLY);
    munit_assert_uint(block_at(&bench, 4)[0], ==, 0);
    // A block that does not exist is refused, HALT's included.
    open_sector(&bench, 0x60, 4);
    munit_assert_int(command(&bench, 0x50, 0x40), ==, 4);
    open_sector(&bench, 0x60, 4);
    munit_assert_int(command(&bench, 0xFF, 4), ==, NO_REPLY);
    munit_assert_true(wake(&bench, 0x26));
    return MUNIT_OK;
}

// How a card that ends the session on damage answers each kind of it.
static MunitResult test_silent_on_damage(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t read[2] = {0x30, 4}, wrong_check[4] = {0x30, 4, 0, 0};
    static const uint8_t payload[16] = {0x11};
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){.silent_on_damage = true});

    // Wrong parity in the command itself, then only a wrong CRC
    open_sector(&bench, 0x60, 4);
    munit_assert_int(exchange(&bench, read, sizeof(read), true, true), ==, NO_REPLY);
    munit_assert_true(wake(&bench, 0x26));
    open_sector(&bench, 0x60, 4);
    munit_assert_int(exchange(&bench, wrong_check, sizeof(wrong_check), false, false), ==, 5);
    munit_assert_true(wake(&bench, 0x26));

    // The data of a write is refused for either
    open_sector(&bench, 0x60, 4);
    munit_assert_int(command(&bench, 0xA0, 4), ==, DFC_TYPE_A_ACK);
    munit_assert_int(exchange(&bench, payload, sizeof(payload), true, true), ==, 5);
    munit_assert_uint(block_at(&bench, 4)[0], ==, 0);

    // UID octet 0 is 04. The reader sends its first three bits, a one last. The card
    // sends five zeros, and parity as if that one had not been there.
    for(unsigned skips = 0; skips < 2; skips++) {
        bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){.silent_on_damage = skips});
        dfc_mfc_field_off(&bench.card);
        munit_assert_true(wake(&bench, 0x26));
        DfcTypeAFrame split = {.data = {0x93, 0x23, 0x04}, .bits = 19, .parity_unknown = true};
        dfc_mfc_exchange(&bench.card, &split, &bench.reply);
        munit_assert_uint(bench.reply.bits, ==, 37);
        munit_assert_uint(bench.reply.data[0], ==, 0);
        munit_assert_uint(dfc_type_a_parity_bit(&bench.reply, 0), ==, skips);
    }
    return MUNIT_OK;
}

// The SAK of the first cascade level, also before the field has ever been lost.
static MunitResult test_sak_in_cascade(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    for(unsigned marked = 0; marked < 2; marked++) {
        DfcMfcConfig config =
            bench_config(&bench, DfcMfc1K, 7, (DfcMfcBehavior){.sak_in_cascade = marked});
        munit_assert_true(dfc_mfc_init(&bench.card, &config));
        munit_assert_true(wake(&bench, 0x26));
        select_level(&bench, 0x93);
        munit_assert_uint(bench.reply.data[0], ==, marked ? 0x0C : 0x04);
        select_level(&bench, 0x95);
        munit_assert_uint(bench.reply.data[0], ==, 0x08);
    }
    return MUNIT_OK;
}

// How a card that refuses damage answers each kind of it. The captures cover the rest.
static MunitResult test_refuses_in_clear(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t read[2] = {0x30, 4}, payload[16] = {0x11};
    bench_init(
        &bench, DfcMfc1K, (DfcMfcBehavior){.refuses_in_clear = true, .refuses_with_5 = true});

    open_sector(&bench, 0x60, 4);
    munit_assert_int(exchange(&bench, read, sizeof(read), true, true), ==, 5);
    munit_assert_true(wake(&bench, 0x26));
    open_sector(&bench, 0x60, 4);
    munit_assert_int(exchange(&bench, read, 1, true, false), ==, NO_REPLY);
    munit_assert_true(wake(&bench, 0x26));

    open_sector(&bench, 0x60, 4);
    munit_assert_int(command(&bench, 0xA0, 4), ==, DFC_TYPE_A_ACK);
    munit_assert_int(exchange(&bench, payload, sizeof(payload), true, true), ==, 1);
    munit_assert_uint(block_at(&bench, 4)[0], ==, 0);

    // HALT with another second octet
    open_sector(&bench, 0x60, 4);
    munit_assert_int(command(&bench, 0x50, 4), ==, NO_REPLY);
    munit_assert_false(wake(&bench, 0x26));
    munit_assert_true(wake(&bench, 0x52));
    return MUNIT_OK;
}

// Value sums as measured on NXP's EV1 and the same on an FM11RF32N, and then the two
// rules of the latter that a plain Fudan card lacks.
static MunitResult test_fm11rf32n(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const struct {
        uint8_t code;
        uint32_t value, operand, result;
        bool refused;
    } sums[] = {
        {0xC1, 5, 0x80000005, 10, false},
        {0xC1, 5, 0xFFFFFFFF, 0, true},
        {0xC1, (uint32_t)-5, 0xFFFFFFFF, 0x7FFFFFFA, false},
        {0xC0, 5, 0x80000000, 5, false},
        {0xC0, 0, 0, 0, false},
        {0xC0, 5, 0xFFFFFFFF, 0x80000006, false},
        {0xC0, (uint32_t)-5, 0, 0, true},
        {0xC0, (uint32_t)-5, 0x80000000, 0, true},
        {0xC0, (uint32_t)-5, 0x80000001, (uint32_t)-6, false},
    };
    const DfcMfcBehavior plain = {.loose_opcodes = true, .silent_on_damage = true};
    DfcMfcBehavior behavior = plain;
    behavior.fm11rf32n = true;
    for(size_t i = 0; i < sizeof(sums) / sizeof(sums[0]); i++) {
        bench_init(&bench, DfcMfc1K, behavior);
        put_value(block_at(&bench, 4), sums[i].value);
        open_sector(&bench, 0x60, 4);
        munit_assert_int(command(&bench, sums[i].code, 4), ==, DFC_TYPE_A_ACK);
        uint8_t operand[4];
        for(unsigned j = 0; j < 4; j++)
            operand[j] = (uint8_t)(sums[i].operand >> (8 * j));
        int answer = exchange(&bench, operand, sizeof(operand), true, false);
        munit_assert_int(answer, ==, sums[i].refused ? 4 : NO_REPLY);
        if(sums[i].refused) continue;
        uint8_t expected[DFC_MFC_BLOCK_LENGTH];
        put_value(expected, sums[i].result);
        munit_assert_int(command(&bench, 0xB0, 5), ==, DFC_TYPE_A_ACK);
        munit_assert_memory_equal(12, block_at(&bench, 5), expected);
        munit_assert_int(command(&bench, 0xB0, 6), ==, DFC_TYPE_A_ACK);
        munit_assert_memory_equal(12, block_at(&bench, 6), expected);
    }

    // Code 62 opens the sector of the latest plain login to nothing, any other to all.
    // Without the profile it is a login like 60.
    for(unsigned round = 0; round < 2; round++) {
        bench_init(&bench, DfcMfc1K, round ? plain : behavior);
        const uint8_t codes[] = {0x62, 0x60, 0x62, 0x62, 0x60, 0x62};
        const uint8_t blocks[] = {4, 4, 4, 8, 8, 4};
        new_field(&bench);
        for(size_t i = 0; i < sizeof(codes); i++) {
            munit_assert_int(login(&bench, codes[i], blocks[i], factory_key), ==, NOT_SHORT);
            int answer = command(&bench, 0x30, blocks[i]);
            munit_assert_int(answer, ==, i == 2 && !round ? 4 : NOT_SHORT);
            munit_assert_int(command(&bench, 0x50, 0), ==, NO_REPLY);
            munit_assert_true(wake(&bench, 0x52));
            select_level(&bench, 0x93);
        }
    }

    // A login with a wrong CRC is refused in the clear.
    static const uint8_t bad_login[4] = {0x60, 0x04, 0x12, 0x34};
    for(unsigned round = 0; round < 2; round++) {
        bench_init(&bench, DfcMfc1K, round ? plain : behavior);
        new_field(&bench);
        munit_assert_int(
            exchange(&bench, bad_login, sizeof(bad_login), false, false),
            ==,
            round ? NO_REPLY : 5);
    }
    return MUNIT_OK;
}

// A value cannot leave through block 0, and every octet of its format counts.
static MunitResult test_value_limits(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t operand[4] = {0};
    uint8_t before[DFC_MFC_BLOCK_LENGTH];
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){0});
    put_value(block_at(&bench, 0), 9);
    memcpy(before, block_at(&bench, 0), sizeof(before));
    put_value(block_at(&bench, 1), 7);
    open_sector(&bench, 0x60, 1);
    munit_assert_int(command(&bench, 0xC2, 1), ==, DFC_TYPE_A_ACK);
    munit_assert_int(exchange(&bench, operand, sizeof(operand), true, false), ==, NO_REPLY);
    munit_assert_int(command(&bench, 0xB0, 0), ==, 0);
    munit_assert_memory_equal(sizeof(before), block_at(&bench, 0), before);
    open_sector(&bench, 0x60, 0);
    munit_assert_int(command(&bench, 0xC2, 0), ==, 4);
    // A transfer empties the buffer.
    open_sector(&bench, 0x60, 4);
    put_value(block_at(&bench, 4), 7);
    munit_assert_int(command(&bench, 0xC2, 4), ==, DFC_TYPE_A_ACK);
    munit_assert_int(exchange(&bench, operand, sizeof(operand), true, false), ==, NO_REPLY);
    munit_assert_int(command(&bench, 0xB0, 5), ==, DFC_TYPE_A_ACK);
    munit_assert_int(command(&bench, 0xB0, 6), ==, 4);

    for(unsigned i = 0; i <= DFC_MFC_BLOCK_LENGTH; i++) {
        put_value(block_at(&bench, 1), 7);
        if(i < DFC_MFC_BLOCK_LENGTH) block_at(&bench, 1)[i] ^= 1;
        open_sector(&bench, 0x60, 1);
        munit_assert_int(
            command(&bench, 0xC1, 1), ==, i < DFC_MFC_BLOCK_LENGTH ? 4 : DFC_TYPE_A_ACK);
    }
    return MUNIT_OK;
}

// The captures cover an open backdoor. These are the ways it stays shut.
static MunitResult test_backdoor_closed(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){0});
    munit_assert_int(knock(&bench, 0x40, 7), ==, NO_REPLY);
    munit_assert_int(knock(&bench, 0x43, 8), ==, NO_REPLY);
    munit_assert_int(command(&bench, 0x30, 0), ==, NO_REPLY);

    bench_init(&bench, DfcMfc1K, (DfcMfcBehavior){.gen1a_backdoor = true});
    munit_assert_int(knock(&bench, 0x40, 7), ==, DFC_TYPE_A_ACK);
    munit_assert_int(knock(&bench, 0x43, 8), ==, DFC_TYPE_A_ACK);
    munit_assert_int(command(&bench, 0x30, 3), ==, NOT_SHORT);
    munit_assert_memory_equal(6, bench.reply.data, factory_key);
    // HALT, loss of field and an ordinary wake-up each close it again.
    munit_assert_int(command(&bench, 0x50, 0), ==, NO_REPLY);
    munit_assert_int(command(&bench, 0x30, 3), ==, NO_REPLY);
    knock(&bench, 0x40, 7);
    knock(&bench, 0x43, 8);
    dfc_mfc_field_off(&bench.card);
    munit_assert_int(command(&bench, 0x30, 3), ==, NO_REPLY);
    knock(&bench, 0x40, 7);
    knock(&bench, 0x43, 8);
    munit_assert_true(wake(&bench, 0x52));
    munit_assert_int(command(&bench, 0x30, 3), ==, NO_REPLY);
    return MUNIT_OK;
}

static MunitResult test_arbitrary_frames(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t codes[] = {
        0x30, 0xA0, 0xB0, 0xC0, 0xC1, 0xC2, 0x43, 0x50, 0x60, 0x61, 0x93, 0x95};
    for(unsigned round = 0; round < 3000; round++) {
        bench_init(
            &bench, (DfcMfcType)(round % 3), (DfcMfcBehavior){.challenge_past_end = round & 1});
        size_t end = bench.card.config.block_count * DFC_MFC_BLOCK_LENGTH;
        memset(bench.memory + end, 0xEE, sizeof(bench.memory) - end);
        uint8_t block0[16];
        memcpy(block0, bench.memory, sizeof(block0));
        open_sector(&bench, 0x60, (uint8_t)munit_rand_int_range(0, 19));
        for(unsigned i = 0; i < 12; i++) {
            uint8_t octets[DFC_TYPE_A_FRAME_MAX];
            munit_rand_memory(sizeof(octets), octets);
            octets[0] = codes[munit_rand_int_range(0, (int)sizeof(codes) - 1)];
            size_t length = (size_t)munit_rand_int_range(0, 3) ? 2 : octets[1] % 17;
            // Stay in step with the card, whatever the last frame did to it.
            bench.encrypted = bench.card.encrypted;
            bench.cipher = bench.card.cipher;
            transmit(&bench, octets, length, true, munit_rand_int_range(0, 9) == 0);
            munit_assert_uint(bench.reply.bits, <=, DFC_TYPE_A_FRAME_MAX * 8);
        }
        // Frames of any bit count, including ones longer than the buffer.
        DfcTypeAFrame raw;
        munit_rand_memory(sizeof(raw), (uint8_t*)&raw);
        dfc_mfc_exchange(&bench.card, &raw, &bench.reply);
        munit_assert_memory_equal(sizeof(block0), bench.memory, block0);
        for(size_t i = end; i < sizeof(bench.memory); i++)
            munit_assert_uint(bench.memory[i], ==, 0xEE);
        new_field(&bench);
    }
    return MUNIT_OK;
}

#define COMMANDS_ROOT "vectors/classic/commands/"

static size_t parse_octets(const char* text, uint8_t* out, size_t capacity) {
    size_t length = strlen(text);
    munit_assert_size(length % 2, ==, 0);
    munit_assert_size(length / 2, <=, capacity);
    for(size_t i = 0; i < length / 2; i++) {
        unsigned value;
        munit_assert_int(sscanf(text + 2 * i, "%2x", &value), ==, 1);
        out[i] = (uint8_t)value;
    }
    return length / 2;
}

// `result` is what exchange() made of the reply. An answer with a CRC is recorded without it.
static void check_answer(const char* where, Bench* bench, int result, const char* want, bool crc) {
    if(strcmp(want, "silent") == 0) {
        if(result != NO_REPLY) munit_errorf("%s: answered", where);
    } else if(strcmp(want, "ack") == 0) {
        if(result != DFC_TYPE_A_ACK) munit_errorf("%s: %d", where, result);
    } else if(strcmp(want, "nak") == 0) {
        if(result != 4) munit_errorf("%s: %d", where, result); // What the log has throughout
    } else {
        uint8_t octets[32];
        size_t length = parse_octets(want, octets, sizeof(octets));
        if(bench->reply.bits != 8 * (length + (crc ? 2 : 0)) ||
           memcmp(bench->reply.data, octets, length) != 0)
            munit_errorf("%s: wrong answer", where);
    }
}

// One capture. README.md beside it explains the lines. The card starts blank.
static void replay_commands(const char* name) {
    static Bench bench;
    char path[512], line[256];
    snprintf(path, sizeof(path), COMMANDS_ROOT "%s", name);
    FILE* file = fopen(path, "r");
    if(!file) munit_errorf("cannot open %s", path);
    DfcMfcConfig config = bench_config(&bench, DfcMfc1K, 4, (DfcMfcBehavior){0});
    for(unsigned block = 3; block < 64; block += 4)
        memcpy(block_at(&bench, block) + 10, factory_key, 6);
    bool ready = false, selected = false;
    for(unsigned number = 1; fgets(line, sizeof(line), file); number++) {
        char where[600], a[80], b[80], c[80], want[80];
        unsigned bits, block;
        snprintf(where, sizeof(where), "%s:%u", name, number);
        line[strcspn(line, "\n")] = '\0';
        if(sscanf(line, "block%u: %79s", &block, a) == 2) {
            munit_assert_uint(block, <, 64);
            munit_assert_size(parse_octets(a, block_at(&bench, block), 16), ==, 16);
            if(block == 0) memcpy(config.identity.uid, bench.memory, 4);
            continue;
        }
        if(line[0] == '\0' || line[0] == '#' || strstr(line, ": ")) continue;
        if(!ready) munit_assert_true(dfc_mfc_init(&bench.card, &config));
        ready = true;
        uint8_t data[32];
        if(strcmp(line, "field-off") == 0) {
            dfc_mfc_field_off(&bench.card);
            bench.encrypted = selected = false;
        } else if(sscanf(line, "auth %79s %79s %79s => %79s", a, b, c, want) == 4) {
            uint8_t key[6];
            munit_assert_size(parse_octets(b, data, 1), ==, 1);
            munit_assert_size(parse_octets(c, key, sizeof(key)), ==, sizeof(key));
            if(!selected) new_field(&bench);
            selected = true;
            bool open = login(&bench, a[0] == 'A' ? 0x60 : 0x61, data[0], key) == NOT_SHORT;
            // A readable Key B logs in and then gets nothing done. That counts as refused.
            if(open && strcmp(want, "refused") == 0)
                open = command(&bench, 0x30, data[0]) == NOT_SHORT;
            if(open != (strcmp(want, "open") == 0)) munit_errorf("%s: login", where);
        } else if(
            sscanf(line, "send %79s => %79s", a, want) == 2 ||
            sscanf(line, "raw crc %79s => %79s", a, want) == 2) {
            size_t length = parse_octets(a, data, sizeof(data));
            check_answer(where, &bench, exchange(&bench, data, length, true, false), want, true);
        } else if(sscanf(line, "raw %2s/%u => %79s", a, &bits, want) == 3) {
            DfcTypeAFrame frame = {.bits = (uint16_t)bits};
            parse_octets(a, frame.data, 1);
            dfc_mfc_exchange(&bench.card, &frame, &bench.reply);
            check_answer(where, &bench, bench.reply.bits ? NOT_SHORT : NO_REPLY, want, false);
        } else if(sscanf(line, "raw %79s => %79s", a, want) == 2) {
            // The log goes straight from an ignored REQA to anticollision. ISO/IEC 14443-3
            // sends the card back to IDLE there, and no trace shows this order.
            if(number == 15 && strstr(name, "_activation")) munit_assert_true(wake(&bench, 0x26));
            size_t length = parse_octets(a, data, sizeof(data));
            check_answer(where, &bench, exchange(&bench, data, length, false, false), want, false);
        } else if(sscanf(line, "assert image.block[%u] = %79s", &block, want) == 2) {
            munit_assert_size(parse_octets(want, data, 16), ==, 16);
            if(memcmp(block_at(&bench, block), data, 16) != 0) munit_errorf("%s: memory", where);
        } else if(sscanf(line, "assert activation.%79s = %79s", a, want) == 2) {
            const DfcTypeAIdentity* identity = &bench.card.config.identity;
            bool uid = strcmp(a, "uid") == 0, atqa = strcmp(a, "atqa") == 0;
            size_t length = parse_octets(want, data, sizeof(data));
            munit_assert_size(length, ==, uid ? 4 : atqa ? 2 : 1);
            munit_assert_memory_equal(
                length,
                data,
                uid  ? identity->uid :
                atqa ? identity->atqa :
                       &identity->sak);
        } else {
            munit_errorf("%s: cannot read this line", where);
        }
    }
    munit_assert_true(ready);
    fclose(file);
}

static MunitResult test_genuine_ev1(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DIR* directory = opendir(COMMANDS_ROOT);
    munit_assert_ptr_not_null(directory);
    unsigned count = 0;
    for(struct dirent* entry; (entry = readdir(directory));) {
        const char* ending = strrchr(entry->d_name, '.');
        if(!ending || strcmp(ending, ".vec") != 0) continue;
        replay_commands(entry->d_name);
        count++;
    }
    closedir(directory);
    munit_assert_uint(count, ==, 15);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/genuine-ev1", test_genuine_ev1, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/configuration", test_configuration, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/seven-byte-uid", test_seven_byte_uid, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/damaged-frame", test_damaged_frame, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/unknown-parity", test_unknown_parity, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/failed-login", test_failed_login, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/random-failure",
     test_random_failure_sends_no_challenge,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/corrupt-access-bits", test_corrupt_access_bits, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/large-sector-groups", test_large_sector_groups, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/mini", test_mini, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/readable-key-b", test_readable_key_b, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/trailer-writes", test_trailer_writes, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/backdoor-key", test_backdoor_key, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/loose-opcodes", test_loose_opcodes, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/silent-on-damage", test_silent_on_damage, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/refuses-in-clear", test_refuses_in_clear, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/sak-in-cascade", test_sak_in_cascade, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/frames-without-an-octet",
     test_frames_without_an_octet,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/halt-lengths", test_halt_lengths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/originality-sectors", test_originality_sectors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/login-past-the-end", test_login_past_the_end, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/value-limits", test_value_limits, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/fm11rf32n", test_fm11rf32n, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/backdoor-closed", test_backdoor_closed, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/arbitrary-frames", test_arbitrary_frames, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/mfc", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
