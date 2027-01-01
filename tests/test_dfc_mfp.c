// Original MIFARE Plus. No card has been captured, so nothing here shows what
// silicon does beyond NXP's published AN12706 examples, which are transcribed in
// tests/vectors/plus/official. Everything else is synthetic.
#include <stdio.h>
#include <string.h>

#include "dfc_aes_session.h"
#include "dfc_base.h"
#include "dfc_challenge.h"
#include "dfc_mfp.h"
#include "dfc_port_host.h"
#include "munit.h"

typedef struct {
    DfcMfp card;
    uint8_t memory[256 * DFC_MFC_BLOCK_LENGTH];
    DfcMfpRecord record;
    DfcTypeAFrame reply;
    uint8_t sequence;
} Bench;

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

static DfcMfpConfig bench_config(Bench* bench, uint8_t level, size_t block_count) {
    memset(bench, 0, sizeof(*bench));
    dfc_host_clear_random_buffer();
    DfcMfpConfig config = {
        .identity =
            {.uid = {4, 0x45, 0x55, 0xA9, 0x61, 0x28, 0x80}, .uid_length = 7, .atqa = {0x44}},
        .memory = bench->memory,
        .block_count = block_count,
        .record = &bench->record,
    };
    bench->record.level = level;
    memset(bench->record.card_keys, 0xFF, sizeof(bench->record.card_keys));
    memset(bench->record.sector_keys, 0xFF, sizeof(bench->record.sector_keys));
    // Transport access conditions, with plain data allowed.
    for(size_t block = 3; block < block_count; block += block < 128 ? 4 : 1) {
        if(block >= 128 && block % 16 != 15) continue;
        uint8_t* trailer = bench->memory + block * DFC_MFC_BLOCK_LENGTH;
        memset(trailer, 0xFF, 16);
        if(level == 3) trailer[5] = 0x0F;
        unhex("FF078069", trailer + 6);
    }
    return config;
}

static void bench_init(Bench* bench, uint8_t level) {
    DfcMfpConfig config = bench_config(bench, level, 128);
    munit_assert_true(dfc_mfp_init(&bench->card, &config));
}

static size_t raw(Bench* bench, const uint8_t* data, size_t length, bool crc) {
    DfcTypeAFrame request;
    dfc_type_a_reply(&request, data, length, crc);
    munit_assert_uint(request.bits, !=, 0);
    dfc_mfp_exchange(&bench->card, &request, &bench->reply);
    size_t octets = dfc_type_a_octets(&bench->reply);
    if(octets) munit_assert_true(dfc_type_a_parity_ok(&bench->reply));
    return octets;
}

// A frame with CRC both ways. Zero is silence.
static size_t frame(Bench* bench, const uint8_t* data, size_t length) {
    size_t octets = raw(bench, data, length, true);
    if(octets == 0) return 0;
    munit_assert_true(dfc_type_a_crc_ok(bench->reply.data, octets));
    return octets - 2;
}

static bool wake(Bench* bench) {
    DfcTypeAFrame request = {.data = {0x52}, .bits = 7};
    dfc_mfp_exchange(&bench->card, &request, &bench->reply);
    return bench->reply.bits != 0;
}

static uint8_t select_card(Bench* bench) {
    munit_assert_true(wake(bench));
    for(uint8_t level = 0x93;; level += 2) {
        uint8_t select[7] = {level, 0x20};
        munit_assert_size(raw(bench, select, 2, false), ==, 5);
        select[1] = 0x70;
        memcpy(select + 2, bench->reply.data, 5);
        munit_assert_size(frame(bench, select, 7), ==, 1);
        if(bench->reply.data[0] != 0x04) return bench->reply.data[0];
    }
}

static void activate(Bench* bench) {
    static const uint8_t rats[] = {0xE0, 0x80};
    static const uint8_t ats[] = {
        0x0C, 0x75, 0x77, 0x80, 0x02, 0xC1, 0x05, 0x2F, 0x2F, 0x00, 0x35, 0xC7};
    dfc_mfp_field_off(&bench->card);
    select_card(bench);
    munit_assert_size(frame(bench, rats, 2), ==, sizeof(ats));
    munit_assert_memory_equal(sizeof(ats), bench->reply.data, ats);
    bench->sequence = 0;
}

// One command over ISO-DEP, chained both ways. Returns the reply's length.
static size_t transceive(Bench* bench, const uint8_t* command, size_t length, uint8_t* output) {
    size_t sent = 0, received = 0;
    for(;;) {
        uint8_t block[61];
        size_t part = length - sent > 60 ? 60 : length - sent;
        bool more = sent + part < length;
        block[0] = (uint8_t)(0x02 | bench->sequence | (more ? 0x10 : 0));
        memcpy(block + 1, command + sent, part);
        sent += part;
        size_t got = frame(bench, block, part + 1);
        munit_assert_size(got, !=, 0);
        munit_assert_uint8(bench->reply.data[0] & 1, ==, bench->sequence);
        bench->sequence ^= 1;
        if(!more) break;
        munit_assert_size(got, ==, 1);
        munit_assert_uint8(bench->reply.data[0] & 0xFE, ==, 0xA2);
    }
    for(;;) {
        size_t got = dfc_type_a_octets(&bench->reply) - 3;
        memcpy(output + received, bench->reply.data + 1, got);
        received += got;
        if(!(bench->reply.data[0] & 0x10)) return received;
        uint8_t acknowledge = (uint8_t)(0xA2 | bench->sequence);
        munit_assert_size(frame(bench, &acknowledge, 1), !=, 0);
        munit_assert_uint8(bench->reply.data[0] & 1, ==, bench->sequence);
        bench->sequence ^= 1;
    }
}

static void expect(Bench* bench, const char* command, const char* reply) {
    uint8_t sent[256], wanted[256], got[256];
    size_t length = unhex(reply, wanted);
    munit_assert_size(transceive(bench, sent, unhex(command, sent), got), ==, length);
    munit_assert_memory_equal(length, got, wanted);
}

// The same exchange in a frame without a block prologue.
static void expect_raw(Bench* bench, const char* command, const char* reply) {
    uint8_t sent[64], wanted[64];
    size_t length = unhex(reply, wanted);
    munit_assert_size(frame(bench, sent, unhex(command, sent)), ==, length);
    munit_assert_memory_equal(length, bench->reply.data, wanted);
}

#define PUBLISHED_KEY "52EE0408D0C3270B4FE91B73235736C5"
#define PUBLISHED_READ                                                                         \
    "310800033D23D7C1D54980CF",                                                                \
        "9001B4C5DFF1EF0EFD845AB40DC28FF77E30327D1492712D7DB37AAC666EDB30E00637DAA81A051D4E84" \
        "3DAA4CB18B5FE668D31A68AA3D8361"
#define PUBLISHED_WRITE                                                                       \
    "A108009DFC4D442D3DC57E71DABC211337C8CC768CB8CFE37E0A8F47641C3F8D7E4DB3B2DB04AD9D3B3BD0", \
        "907C32C3FD70E45B2E"

static void published_login(Bench* bench) {
    unhex(PUBLISHED_KEY, bench->record.sector_keys[4]);
    activate(bench);
    queue("5B07D2084EC3A8497198B9994691320F3908B69C");
    expect(bench, "70044000", "909F3087182F94778DEB437FBF8D8AE8DC");
    expect(
        bench,
        "72E867F59E464796779760B9084D616C826B028E99DD7A4A37C042C56413962BDE",
        "90377272162B849E9734781E6E8C5B66A517D8F660D6F0CD66D91ED5F9490F7131");
}

static MunitResult test_published_level1_login(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, 1);
    munit_assert_uint8(select_card(&bench), ==, 0x08);
    queue("B02AD5D2A66AAAECCE203A5EB39EF5D9");
    expect_raw(&bench, "760490", "9009FEAAF9A70AFFAA2C2E1004E84CCD21");
    expect_raw(
        &bench,
        "7210876FFD4F87030A2966F8EC235AAA30747DE0B870C523C25D4A53A5A3B71CCA",
        "904D4C03DFB3C5B4129B846D635CDF922C");
    munit_assert_uint8(bench.record.level, ==, 1);
    // Classic commands still work: this is a key A login challenge.
    dfc_host_clear_random_buffer();
    static const uint8_t classic_login[] = {0x60, 0x04};
    munit_assert_size(raw(&bench, classic_login, 2, true), ==, 4);
    // Now the cipher runs, so a clear AES login is no longer one.
    expect_raw(&bench, "760490", "");
    return MUNIT_OK;
}

static MunitResult test_published_level_switch(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, 1);
    activate(&bench);
    queue("6D50565A887ADEE16BBFC17F4B4633EE");
    expect(&bench, "760390", "90301A48F04A433BFD6ECD07F5D5ADA33B");
    expect(
        &bench,
        "7256B865122809158E61E408A90B6FDF37698F32640C822F0FA28023412162C2C0",
        "90D4CD9501C4BC8A92AD148F4E31C6A0CE");
    munit_assert_uint8(bench.record.level, ==, 3);
    munit_assert_uint8(bench.memory[3 * 16 + 5], ==, 0x0F);
    munit_assert_uint8(bench.memory[127 * 16 + 5], ==, 0x0F);
    munit_assert_uint8(bench.memory[4 * 16 + 5], ==, 0);
    expect(&bench, "70004000", "09"); // Still level 1 until the next wake-up
    dfc_mfp_field_off(&bench.card);
    munit_assert_uint8(select_card(&bench), ==, 0x20);
    return MUNIT_OK;
}

static MunitResult test_published_session(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, 3);
    published_login(&bench);
    expect(&bench, PUBLISHED_READ);
    expect(&bench, PUBLISHED_WRITE);
    for(unsigned i = 0; i < 32; i++)
        munit_assert_uint8(bench.memory[8 * 16 + i], ==, i);
    return MUNIT_OK;
}

// Published frame layout, synthetic keys.
static MunitResult test_personalization(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, 0);
    activate(&bench);
    expect(&bench, "A800907299CE10F5DCD7B994A59E17B5753372", "90");
    munit_assert_uint8(bench.record.card_keys[0][0], ==, 0x72);
    expect(&bench, "AA", "0B"); // Keys missing
    munit_assert_uint8(bench.record.level, ==, 0);
    expect(&bench, "A8019000000000000000000000000000000001", "90");
    expect(&bench, "A8039000000000000000000000000000000003", "90");
    // Every one of the three card keys counts.
    munit_assert_uint8(bench.record.personalized, ==, 0x0B);
    for(unsigned bit = 0; bit < 4; bit++) {
        if(bit == 2) continue;
        bench.record.personalized = (uint8_t)(0x0B & ~(1u << bit));
        expect(&bench, "AA", "0B");
        munit_assert_uint8(bench.record.level, ==, 0);
    }
    bench.record.personalized = 0x0B;
    expect(&bench, "A8044000000000000000000000000000000004", "90");
    munit_assert_uint8(bench.record.sector_keys[4][15], ==, 4);
    expect(&bench, "A803B000000000000000000000000000000005", "90");
    munit_assert_uint8(bench.record.settings[3][15], ==, 5);
    expect(&bench, "A8050000000000000000000000000000000006", "90");
    munit_assert_uint8(bench.memory[5 * 16 + 15], ==, 6);
    expect(&bench, "A8000000000000000000000000000000000007", "09"); // Manufacturer block
    expect(&bench, "A8800000000000000000000000000000000007", "09"); // Past the end
    expect(&bench, "A8059000000000000000000000000000000007", "09");
    expect(&bench, "A8404000000000000000000000000000000007", "09");
    expect(&bench, "A804B000000000000000000000000000000007", "09");
    expect(&bench, "A80090", "0C");
    expect(&bench, "70004000", "0B");
    expect(&bench, "AA", "90");
    munit_assert_uint8(bench.record.level, ==, 1);
    // The new level starts with the next wake-up.
    expect(&bench, "A8050000000000000000000000000000000008", "90");
    dfc_mfp_field_off(&bench.card);
    munit_assert_uint8(select_card(&bench), ==, 0x08);

    // Plus X also needs its level 2 key, and cannot skip that level.
    DfcMfpConfig config = bench_config(&bench, 0, 256);
    config.has_level2 = true;
    bench.record.personalized = 0x0B;
    munit_assert_true(dfc_mfp_init(&bench.card, &config));
    activate(&bench);
    expect(&bench, "AA", "0B");
    expect(&bench, "A8029000000000000000000000000000000002", "90");
    expect(&bench, "AA", "90");
    dfc_mfp_field_off(&bench.card);
    munit_assert_uint8(select_card(&bench), ==, 0x18);
    activate(&bench);
    expect(&bench, "760390", "0B");
    return MUNIT_OK;
}

// The whole handshake from the reader's side, with its session keys.
typedef struct {
    uint8_t cipher_key[16], mac_key[16], id[4];
    uint16_t reads, writes;
} Session;

static void login(Bench* bench, uint16_t number, const uint8_t key[16], Session* session) {
    uint8_t command[33] = {0x70, (uint8_t)number, (uint8_t)(number >> 8), 0}, reply[33];
    uint8_t iv[16] = {0}, clear[32], b[16], answer[32];
    munit_assert_size(transceive(bench, command, 4, reply), ==, 17);
    munit_assert_true(dfc_cipher_cbc(DfcCipherAes, false, key, 16, iv, reply + 1, b, 16));
    for(unsigned i = 0; i < 16; i++)
        clear[i] = (uint8_t)(0x50 + 3 * i);
    memcpy(clear + 16, b, 16);
    dfc_rotate_left(clear + 16, 16);
    command[0] = 0x72;
    memset(iv, 0, 16);
    munit_assert_true(dfc_cipher_cbc(DfcCipherAes, true, key, 16, iv, clear, command + 1, 32));
    munit_assert_size(transceive(bench, command, 33, reply), ==, 33);
    memset(iv, 0, 16);
    munit_assert_true(dfc_cipher_cbc(DfcCipherAes, false, key, 16, iv, reply + 1, answer, 32));
    memset(session, 0, sizeof(*session));
    memcpy(session->id, answer, 4);
    uint8_t seed[2][16] = {{0}, {0}};
    for(unsigned i = 0; i < 5; i++) {
        seed[0][i] = clear[11 + i], seed[1][i] = clear[7 + i];
        seed[0][5 + i] = b[11 + i], seed[1][5 + i] = b[7 + i];
        seed[0][10 + i] = clear[4 + i] ^ b[4 + i], seed[1][10 + i] = clear[i] ^ b[i];
    }
    seed[0][15] = 0x11, seed[1][15] = 0x22;
    memset(iv, 0, 16);
    dfc_cipher_cbc(DfcCipherAes, true, key, 16, iv, seed[0], session->cipher_key, 16);
    memset(iv, 0, 16);
    dfc_cipher_cbc(DfcCipherAes, true, key, 16, iv, seed[1], session->mac_key, 16);
}

// A read with its MAC. Returns the status, having checked the reply's MAC.
static uint8_t
    read(Bench* bench, Session* session, uint8_t code, uint8_t block, uint8_t count, uint8_t* data) {
    uint8_t command[12] = {code, block, 0, count}, reply[256], mac[8];
    dfc_aes_session_mac(
        session->mac_key, code, session->reads, session->id, command + 1, 3, NULL, 0, command + 4);
    size_t length = transceive(bench, command, 12, reply);
    if(reply[0] != 0x90) {
        munit_assert_size(length, ==, 1);
        return reply[0];
    }
    munit_assert_size(length, ==, 9 + 16u * count);
    session->reads++;
    dfc_aes_session_mac(
        session->mac_key,
        0x90,
        session->reads,
        session->id,
        command + 1,
        3,
        reply + 1,
        length - 9,
        mac);
    munit_assert_memory_equal(8, reply + length - 8, mac);
    memcpy(data, reply + 1, length - 9);
    return 0x90;
}

static MunitResult test_level3_reads(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    Session session;
    uint8_t got[240], key[16];
    DfcMfpConfig config = bench_config(&bench, 3, 256);
    munit_assert_true(dfc_mfp_init(&bench.card, &config));
    memset(key, 0xFF, 16);
    for(size_t i = 0; i < 240; i++)
        bench.memory[240 * 16 + i] = (uint8_t)(i * 7);
    memset(bench.record.sector_keys[6], 0x33, 16); // Sector 3 has its own key

    activate(&bench);
    login(&bench, 0x4000 + 2 * 39, key, &session);
    // The largest sector fills a chained reply.
    munit_assert_uint8(read(&bench, &session, 0x33, 240, 15, got), ==, 0x90);
    munit_assert_memory_equal(240, got, bench.memory + 240 * 16);
    // One login covers every sector with the same key, but not another key.
    munit_assert_uint8(read(&bench, &session, 0x33, 4, 3, got), ==, 0x90);
    munit_assert_uint8(read(&bench, &session, 0x33, 12, 1, got), ==, 0x06);
    // The refusal ended the session.
    munit_assert_uint8(read(&bench, &session, 0x33, 4, 1, got), ==, 0x0B);

    // Keys are hidden in the trailer. The plain access octet and access bits show.
    login(&bench, 0x4000, key, &session);
    munit_assert_uint8(read(&bench, &session, 0x33, 3, 1, got), ==, 0x90);
    static const uint8_t trailer[16] = {
        0, 0, 0, 0, 0, 0x0F, 0xFF, 0x07, 0x80, 0x69, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    munit_assert_memory_equal(16, got, trailer);

    static const struct {
        uint8_t block, count, status;
    } refused[] = {{2, 2, 0x09}, {0, 0, 0x09}, {4, 4, 0x09}, {255, 2, 0x09}};
    for(size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        login(&bench, 0x4000, key, &session);
        munit_assert_uint8(
            read(&bench, &session, 0x33, refused[i].block, refused[i].count, got),
            ==,
            refused[i].status);
    }
    // Data only key B may read: C1 C2 C3 = 011 for block 4.
    unhex("EF0691", bench.memory + 7 * 16 + 6);
    login(&bench, 0x4001, key, &session);
    munit_assert_uint8(read(&bench, &session, 0x33, 4, 1, got), ==, 0x90);
    login(&bench, 0x4000, key, &session);
    munit_assert_uint8(read(&bench, &session, 0x33, 4, 1, got), ==, 0x06);
    // Plain reads need the sector's permission; encrypted ones do not.
    bench.memory[3 * 16 + 5] = 0xF0;
    login(&bench, 0x4000, key, &session);
    munit_assert_uint8(read(&bench, &session, 0x31, 0, 1, got), ==, 0x90);
    munit_assert_uint8(read(&bench, &session, 0x33, 0, 1, got), ==, 0x06);
    return MUNIT_OK;
}

static uint8_t
    write(Bench* bench, Session* session, uint8_t block, const uint8_t* data, size_t length) {
    uint8_t command[80] = {0xA1, block, 0}, reply[64], mac[8], iv[16];
    memcpy(iv, session->id, 4);
    for(unsigned i = 0; i < 3; i++) {
        uint8_t counters[4] = {
            (uint8_t)session->reads,
            (uint8_t)(session->reads >> 8),
            (uint8_t)session->writes,
            (uint8_t)(session->writes >> 8)};
        memcpy(iv + 4 + 4 * i, counters, 4);
    }
    dfc_cipher_cbc(DfcCipherAes, true, session->cipher_key, 16, iv, data, command + 3, length);
    dfc_aes_session_mac(
        session->mac_key,
        0xA1,
        session->writes,
        session->id,
        command + 1,
        2,
        command + 3,
        length,
        command + 3 + length);
    size_t got = transceive(bench, command, 11 + length, reply);
    if(reply[0] != 0x90) return reply[0];
    munit_assert_size(got, ==, 9);
    session->writes++;
    dfc_aes_session_mac(
        session->mac_key, 0x90, session->writes, session->id, NULL, 0, NULL, 0, mac);
    munit_assert_memory_equal(8, reply + 1, mac);
    return 0x90;
}

static MunitResult test_level3_writes(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    Session session;
    uint8_t key[16], blocks[48], got[48];
    bench_init(&bench, 3);
    memset(key, 0xFF, 16);
    for(size_t i = 0; i < sizeof(blocks); i++)
        blocks[i] = (uint8_t)(200 - i);
    activate(&bench);
    login(&bench, 0x4003, key, &session);
    munit_assert_uint8(write(&bench, &session, 4, blocks, 48), ==, 0x90);
    munit_assert_uint8(write(&bench, &session, 5, blocks, 16), ==, 0x90);
    munit_assert_uint8(read(&bench, &session, 0x33, 4, 3, got), ==, 0x90);
    munit_assert_memory_equal(16, got, blocks);
    munit_assert_memory_equal(16, got + 16, blocks);
    munit_assert_memory_equal(16, got + 32, blocks + 32);

    // Nothing is stored when any part is refused.
    static const struct {
        uint8_t block, status;
        size_t length;
    } refused[] = {{0, 0x06, 16}, {6, 0x09, 32}, {7, 0x09, 16}, {127, 0x09, 16}, {128, 0x09, 16}};
    static uint8_t before[sizeof(bench.memory)];
    memcpy(before, bench.memory, sizeof(before));
    for(size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        login(&bench, 0x4002, key, &session);
        munit_assert_uint8(
            write(&bench, &session, refused[i].block, blocks, refused[i].length),
            ==,
            refused[i].status);
    }
    // Four blocks are too many even where the sector has room.
    static Bench large;
    uint8_t four[64] = {0};
    DfcMfpConfig config = bench_config(&large, 3, 256);
    munit_assert_true(dfc_mfp_init(&large.card, &config));
    activate(&large);
    login(&large, 0x4000, key, &session);
    munit_assert_uint8(write(&large, &session, 128, four, 64), ==, 0x0C);
    // Read only: C1 C2 C3 = 010 for block 5.
    unhex("DF0782", bench.memory + 7 * 16 + 6);
    memcpy(before, bench.memory, sizeof(before));
    login(&bench, 0x4002, key, &session);
    munit_assert_uint8(write(&bench, &session, 4, blocks, 48), ==, 0x06);
    munit_assert_memory_equal(sizeof(before), bench.memory, before);
    return MUNIT_OK;
}

static MunitResult test_level3_refusals(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static uint8_t before[sizeof(bench.memory)];
    static const struct {
        const char *command, *status;
    } cases[] = {
        {"310800033D23D7C1D54980CE", "08"}, // One bit wrong in the MAC
        {"310800033D23D7C1D54980", "0C"},
        {"3108", "0C"},
        {"A108009DFC4D442D3DC57E71", "0C"},
        {"A108009DFC4D442D3DC57E71DABC211337C8CC768CB8CFE37E0A8F47641C3F8D7E4DB3B2DB04AD9D3B3BD1",
         "08"},
        // Known to exist, never seen on the wire
        {"30080001", "0B"},
        {"32080001", "0B"},
        {"34080001", "0B"},
        {"37080001", "0B"},
        {"A0080000", "0B"},
        {"A3080000", "0B"},
        {"B1080000", "0B"},
        {"78", "0B"},
        {"760440", "0B"},
        {"A800900000000000000000000000000000000000", "0B"},
        {"AA", "0B"},
    };
    bench_init(&bench, 3);
    memcpy(before, bench.memory, sizeof(before));
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        published_login(&bench);
        expect(&bench, cases[i].command, cases[i].status);
        expect(&bench, "310800033D23D7C1D54980CF", "0B");
    }
    munit_assert_memory_equal(sizeof(before), bench.memory, before);

    // A command is good once: the counter in its MAC has moved on.
    published_login(&bench);
    expect(&bench, PUBLISHED_READ);
    expect(&bench, "310800033D23D7C1D54980CF", "08");

    // Login
    activate(&bench);
    expect(&bench, "70044001", "0C");
    expect(&bench, "7004400701020304050607", "0C");
    expect(&bench, "70404000", "09"); // Sector 32 of a 2K card
    expect(&bench, "70039000", "09");
    expect(&bench, "72E867F59E464796779760B9084D616C826B028E99DD7A4A37C042C56413962BDE", "0B");
    queue("5B07D2084EC3A8497198B9994691320F");
    expect(&bench, "70044000", "909F3087182F94778DEB437FBF8D8AE8DC");
    expect(&bench, "72E867F59E464796779760B9084D616C826B028E99DD7A4A37C042C56413962BDF", "06");
    queue("5B07D2084EC3A8497198B9994691320F");
    expect(&bench, "70044000", "909F3087182F94778DEB437FBF8D8AE8DC");
    expect(&bench, "72E867", "0C");
    // The reader's capabilities come back at the end of the answer.
    uint8_t reply[33], command[40], iv[16] = {0}, clear[32], key[16];
    unhex(PUBLISHED_KEY, key);
    queue("5B07D2084EC3A8497198B9994691320F3908B69C");
    munit_assert_size(transceive(&bench, command, unhex("70044002AABB", command), reply), ==, 17);
    unhex("72E867F59E464796779760B9084D616C826B028E99DD7A4A37C042C56413962BDE", command);
    munit_assert_size(transceive(&bench, command, 33, reply), ==, 33);
    dfc_cipher_cbc(DfcCipherAes, false, key, 16, iv, reply + 1, clear, 32);
    static const uint8_t tail[12] = {0, 0, 0, 0, 0, 0, 0xAA, 0xBB, 0, 0, 0, 0};
    munit_assert_memory_equal(12, clear + 20, tail);
    return MUNIT_OK;
}

static MunitResult test_counter_limit(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    Session session;
    uint8_t key[16], got[16];
    bench_init(&bench, 3);
    memset(key, 0xFF, 16);
    activate(&bench);
    login(&bench, 0x4000, key, &session);
    bench.card.reads = session.reads = 0xFFFE;
    munit_assert_uint8(read(&bench, &session, 0x33, 1, 1, got), ==, 0x90);
    munit_assert_uint8(read(&bench, &session, 0x33, 1, 1, got), ==, 0x07);
    login(&bench, 0x4000, key, &session);
    bench.card.writes = session.writes = 0xFFFF;
    munit_assert_uint8(write(&bench, &session, 1, got, 16), ==, 0x07);
    return MUNIT_OK;
}

// The block rules, as measured on DESFire EV3.
static MunitResult test_blocks(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, 3);
    activate(&bench);
    expect_raw(&bench, "B3", "03"); // Before any block, as after an empty one
    expect_raw(&bench, "02", "02"); // Empty
    expect_raw(&bench, "027003", "030C");
    expect_raw(&bench, "B3", "030C"); // Repeats the last block
    expect_raw(&bench, "B2", "A3"); // Nothing new to send
    expect_raw(&bench, "A2", "");
    expect_raw(&bench, "027003", "020C"); // The reader's number is not checked
    expect_raw(&bench, "067003", ""); // NAD is not offered
    expect_raw(&bench, "0A0170", ""); // Another card's CID
    expect_raw(&bench, "0A0070", "0B000C"); // CID in, CID out
    expect_raw(&bench, "E080", ""); // Already active
    expect_raw(&bench, "F201", "");
    // A frame the card did not receive cleanly
    DfcTypeAFrame damaged;
    uint8_t block[] = {0x02, 0x70};
    dfc_type_a_reply(&damaged, block, 2, true);
    damaged.data[1] ^= 1;
    dfc_mfp_exchange(&bench.card, &damaged, &bench.reply);
    munit_assert_uint(bench.reply.bits, ==, 0);
    expect_raw(&bench, "0270", "020C");
    // A command longer than any buffer
    uint8_t part[61] = {0x12};
    unsigned accepted = 0;
    while(frame(&bench, part, sizeof(part)) != 0)
        munit_assert_uint(++accepted, <, 10);
    munit_assert_uint(accepted, ==, 4);
    expect_raw(&bench, "C2", "C2");
    // Deselected: halted until WUPA
    DfcTypeAFrame request = {.data = {0x26}, .bits = 7};
    dfc_mfp_exchange(&bench.card, &request, &bench.reply);
    munit_assert_uint(bench.reply.bits, ==, 0);
    munit_assert_uint8(select_card(&bench), ==, 0x20);

    // PPS is only good straight after RATS, and only for this card.
    activate(&bench);
    expect_raw(&bench, "D01100", "D0");
    expect_raw(&bench, "0270", "020C");
    expect_raw(&bench, "D01100", "");
    activate(&bench);
    expect_raw(&bench, "D11100", "");
    // A small reader frame splits the reply, and the CID takes one more octet.
    static const uint8_t rats[] = {0xE0, 0x03};
    dfc_mfp_field_off(&bench.card);
    select_card(&bench);
    munit_assert_size(frame(&bench, rats, 2), ==, 12);
    queue("5B07D2084EC3A8497198B9994691320F");
    unhex(PUBLISHED_KEY, bench.record.sector_keys[4]);
    expect_raw(&bench, "0A0370044000", "1A03909F3087182F94778DEB437F");
    expect_raw(&bench, "AA03", "1A03909F3087182F94778DEB437F"); // Asked for again
    expect_raw(&bench, "0A03", "");
    expect_raw(&bench, "AB03", "0B03BF8D8AE8DC");
    return MUNIT_OK;
}

static MunitResult test_levels_and_layers(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t login_commands[][3] = {{0x76, 0x03, 0x90}, {0x76, 0x04, 0x90}};
    // Level 3 has no raw commands, and anything but RATS ends the selection.
    bench_init(&bench, 3);
    munit_assert_uint8(select_card(&bench), ==, 0x20);
    munit_assert_size(frame(&bench, login_commands[1], 3), ==, 0);
    munit_assert_true(wake(&bench));
    // HALT
    static const uint8_t halt[] = {0x50, 0x00};
    dfc_mfp_field_off(&bench.card);
    select_card(&bench);
    munit_assert_size(frame(&bench, halt, 2), ==, 0);
    DfcTypeAFrame request = {.data = {0x26}, .bits = 7};
    dfc_mfp_exchange(&bench.card, &request, &bench.reply);
    munit_assert_uint(bench.reply.bits, ==, 0);

    // Level 1 offers its login key on one layer and the switch key on the other.
    bench_init(&bench, 1);
    select_card(&bench);
    expect_raw(&bench, "760390", "09");
    activate(&bench);
    expect(&bench, "760490", "09");
    expect(&bench, "31080001", "0B");
    // An interrupted login leaves nothing behind.
    dfc_mfp_field_off(&bench.card);
    select_card(&bench);
    munit_assert_size(frame(&bench, login_commands[1], 3), ==, 17);
    static const uint8_t classic_login[] = {0x60, 0x04};
    munit_assert_size(raw(&bench, classic_login, 2, true), ==, 4);
    munit_assert_false(bench.card.challenged);

    // Level 0 answers personalization on both layers.
    bench_init(&bench, 0);
    munit_assert_uint8(select_card(&bench), ==, 0x20);
    expect_raw(&bench, "A8050000000000000000000000000000000006", "90");
    munit_assert_uint8(bench.memory[5 * 16 + 15], ==, 6);
    return MUNIT_OK;
}

static MunitResult test_configuration(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    DfcMfpConfig config = bench_config(&bench, 3, 128);
    munit_assert_true(dfc_mfp_init(&bench.card, &config));
    munit_assert_false(dfc_mfp_init(&bench.card, NULL));
    munit_assert_false(dfc_mfp_init(NULL, &config));
    config.block_count = 64;
    munit_assert_false(dfc_mfp_init(&bench.card, &config));
    config = bench_config(&bench, 2, 128);
    munit_assert_false(dfc_mfp_init(&bench.card, &config));
    config = bench_config(&bench, 3, 128);
    config.record = NULL;
    munit_assert_false(dfc_mfp_init(&bench.card, &config));
    config = bench_config(&bench, 3, 128);
    config.memory = NULL;
    munit_assert_false(dfc_mfp_init(&bench.card, &config));
    config = bench_config(&bench, 3, 128);
    config.ats[0] = 21;
    munit_assert_false(dfc_mfp_init(&bench.card, &config));
    config.ats[0] = 5;
    unhex("75778002", config.ats + 1);
    munit_assert_true(dfc_mfp_init(&bench.card, &config));
    select_card(&bench);
    expect_raw(&bench, "E080", "0575778002");
    return MUNIT_OK;
}

static MunitResult test_plus_random_failure_is_silent(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    uint8_t command[34] = {0x02};
    bench_init(&bench, 3);
    activate(&bench);
    unhex("70044000", command + 1);
    queue("00"); // Too short to draw from
    munit_assert_size(frame(&bench, command, 5), ==, 0);
    munit_assert_true(wake(&bench)); // Dropped out

    dfc_host_clear_random_buffer();

    // The second draw, for the transaction identifier
    unhex(PUBLISHED_KEY, bench.record.sector_keys[4]);
    activate(&bench);
    queue("5B07D2084EC3A8497198B9994691320F");
    munit_assert_size(frame(&bench, command, 5), ==, 18);
    unhex("72E867F59E464796779760B9084D616C826B028E99DD7A4A37C042C56413962BDE", command + 1);
    queue("00"); // Too short to draw from
    munit_assert_size(frame(&bench, command, 34), ==, 0);
    munit_assert_false(bench.card.authenticated);
    return MUNIT_OK;
}

// Nothing a reader sends may read or write outside the card.
static MunitResult test_arbitrary_frames(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t first[] = {
        0x02,
        0x03,
        0x0A,
        0x12,
        0x70,
        0x76,
        0x72,
        0xA8,
        0xAA,
        0xE0,
        0xD0,
        0xA2,
        0xB3,
        0xC2,
        0x31,
        0x60};
    static const uint8_t second[] = {0x70, 0x72, 0x76, 0x31, 0x33, 0xA1, 0xA8, 0xAA};
    for(unsigned level = 0; level <= 3; level++) {
        if(level == 2) continue;
        bench_init(&bench, (uint8_t)level);
        for(unsigned i = 0; i < 20000; i++) {
            if(i % 8 == 0) {
                dfc_mfp_field_off(&bench.card);
                select_card(&bench);
                static const uint8_t rats[] = {0xE0, 0x80};
                if(i % 16 == 0) frame(&bench, rats, 2);
            }
            uint8_t request[62];
            size_t length = (size_t)munit_rand_int_range(1, 62);
            munit_rand_memory(length, request);
            request[0] = first[munit_rand_int_range(0, sizeof(first) - 1)];
            if(length > 1 && i % 4)
                request[1] = second[munit_rand_int_range(0, sizeof(second) - 1)];
            raw(&bench, request, length, i % 32 != 0);
        }
    }
    return MUNIT_OK;
}

#define TEST(path, function) {path, function, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}

static MunitTest tests[] = {
    TEST("/configuration", test_configuration),
    TEST("/published-level1-login", test_published_level1_login),
    TEST("/published-level-switch", test_published_level_switch),
    TEST("/published-session", test_published_session),
    TEST("/personalization", test_personalization),
    TEST("/level3-reads", test_level3_reads),
    TEST("/level3-writes", test_level3_writes),
    TEST("/level3-refusals", test_level3_refusals),
    TEST("/counter-limit", test_counter_limit),
    TEST("/blocks", test_blocks),
    TEST("/levels-and-layers", test_levels_and_layers),
    TEST("/random-failure", test_plus_random_failure_is_silent),
    TEST("/arbitrary-frames", test_arbitrary_frames),
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/mfp", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
