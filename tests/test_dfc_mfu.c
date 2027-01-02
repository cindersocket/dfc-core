// MIFARE Ultralight behaviour that no capture covers. The AES login and secure
// messaging frames are NXP's published AN13452 examples, and the 3DES login is
// the one printed in the MF0ICU2 datasheet. Everything else is synthetic. What
// the captured cards did is tested by test_dfc_mifare_replay.
#include <stdio.h>
#include <string.h>

#include "dfc_base.h"
#include "dfc_challenge.h"
#include "dfc_mfu.h"
#include "dfc_port_host.h"
#include "munit.h"

#define ACK      0x0A
#define NO_REPLY (-1)
#define DATA     (-2)

typedef struct {
    DfcMfu card;
    uint8_t memory[DFC_MFU_PAGES_MAX * DFC_MFU_PAGE_LENGTH];
    DfcMfuRecord record;
    DfcTypeAFrame reply;
} Bench;

static const uint8_t uid[7] = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

static size_t unhex(const char* text, uint8_t* output) {
    size_t length = strlen(text) / 2;
    for(size_t i = 0; i < length; i++) {
        unsigned value = 0;
        munit_assert_int(sscanf(text + 2 * i, "%2x", &value), ==, 1);
        output[i] = (uint8_t)value;
    }
    return length;
}

static uint8_t* page(Bench* bench, unsigned number) {
    return bench->memory + number * DFC_MFU_PAGE_LENGTH;
}

static void set_page(Bench* bench, unsigned number, const char* octets) {
    unhex(octets, page(bench, number));
}

static DfcMfuConfig bench_config(Bench* bench, DfcMfuType type, size_t page_count) {
    memset(bench, 0, sizeof(*bench));
    DfcMfuConfig config = {
        .identity = {.uid_length = 7, .atqa = {0x44, 0x00}, .sak = 0x00},
        .type = type,
        .memory = bench->memory,
        .page_count = page_count,
        .record = &bench->record,
    };
    memcpy(config.identity.uid, uid, sizeof(uid));
    memcpy(page(bench, 0), uid, 3);
    memcpy(page(bench, 1), uid + 3, 4);
    // Protection off, as delivered.
    if(type == DfcMfuC) page(bench, 0x2A)[0] = 0x30;
    if(type == DfcMfuEv1) page(bench, (unsigned)page_count - 4)[3] = 0xFF;
    if(type == DfcMfuAes) {
        page(bench, 0x29)[3] = 0x3C;
        set_page(bench, 0x2A, "8C050000");
    }
    return config;
}

static void bench_init(Bench* bench, DfcMfuType type, size_t page_count) {
    dfc_host_clear_random_buffer();
    DfcMfuConfig config = bench_config(bench, type, page_count);
    munit_assert_true(dfc_mfu_init(&bench->card, &config));
}

static int raw(Bench* bench, const uint8_t* data, size_t length, bool crc) {
    DfcTypeAFrame request;
    dfc_type_a_reply(&request, data, length, crc);
    munit_assert_uint(request.bits, !=, 0);
    dfc_mfu_exchange(&bench->card, &request, &bench->reply);
    if(bench->reply.bits == 0) return NO_REPLY;
    if(bench->reply.bits == 4) return bench->reply.data[0];
    munit_assert_true(dfc_type_a_parity_ok(&bench->reply));
    return DATA;
}

static int send(Bench* bench, const char* octets) {
    uint8_t data[DFC_TYPE_A_FRAME_MAX];
    return raw(bench, data, unhex(octets, data), true);
}

// Checks the data of a reply, whose CRC must be right.
static void expect(Bench* bench, const char* command, const char* reply) {
    uint8_t data[DFC_TYPE_A_FRAME_MAX];
    size_t length = unhex(reply, data);
    munit_assert_int(send(bench, command), ==, DATA);
    munit_assert_uint(bench->reply.bits, ==, (length + 2) * 8);
    munit_assert_true(dfc_type_a_crc_ok(bench->reply.data, length + 2));
    munit_assert_memory_equal(length, bench->reply.data, data);
}

static int wake(Bench* bench, uint8_t command) {
    DfcTypeAFrame request = {.data = {command}, .bits = 7};
    dfc_mfu_exchange(&bench->card, &request, &bench->reply);
    return bench->reply.bits ? DATA : NO_REPLY;
}

static void select_card(Bench* bench) {
    munit_assert_int(wake(bench, 0x52), ==, DATA);
    munit_assert_uint(bench->reply.bits, ==, 16);
    for(uint8_t level = 0x93;; level += 2) {
        uint8_t frame[7] = {level, 0x20};
        munit_assert_int(raw(bench, frame, 2, false), ==, DATA);
        frame[1] = 0x70;
        memcpy(frame + 2, bench->reply.data, 5);
        munit_assert_int(raw(bench, frame, 7, true), ==, DATA);
        if(bench->reply.data[0] != 0x04) break;
    }
}

static void new_field(Bench* bench) {
    dfc_mfu_field_off(&bench->card);
    select_card(bench);
}

// A command to a freshly selected card, so an earlier refusal does not matter.
static int fresh(Bench* bench, const char* octets) {
    new_field(bench);
    return send(bench, octets);
}

static void queue(const char* octets) {
    uint8_t data[DFC_HOST_RANDOM_BUFFER_MAX];
    dfc_host_set_random_buffer(data, unhex(octets, data));
}

// The whole handshake, from the reader's side.
static int login(Bench* bench, uint8_t number, const uint8_t key[16]) {
    bool aes = bench->card.config.type == DfcMfuAes;
    DfcCipher cipher = aes ? DfcCipherAes : DfcCipherDes;
    size_t length = aes ? 16 : 8;
    uint8_t begin[2] = {0x1A, number}, iv[16] = {0}, clear[32] = {0}, token[33] = {0xAF};
    int result = raw(bench, begin, sizeof(begin), true);
    if(result != DATA) return result;
    munit_assert_uint(bench->reply.bits, ==, (length + 3) * 8);
    munit_assert_uint8(bench->reply.data[0], ==, 0xAF);
    munit_assert_true(
        dfc_cipher_cbc(cipher, false, key, 16, iv, bench->reply.data + 1, clear + length, length));
    dfc_rotate_left(clear + length, length);
    memset(clear, 0x5A, length);
    if(aes) memset(iv, 0, sizeof(iv));
    munit_assert_true(dfc_cipher_cbc(cipher, true, key, 16, iv, clear, token + 1, 2 * length));
    result = raw(bench, token, 2 * length + 1, true);
    if(result == DATA) munit_assert_uint8(bench->reply.data[0], ==, 0x00);
    return result;
}

static MunitResult test_configuration(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const struct {
        DfcMfuType type;
        size_t pages;
        bool valid;
    } cases[] = {
        {DfcMfuOriginal, 16, true},
        {DfcMfuOriginal, 48, false},
        {DfcMfuC, 48, true},
        {DfcMfuC, 47, false},
        {DfcMfuEv1, 20, true},
        {DfcMfuEv1, 41, true},
        {DfcMfuEv1, 40, false},
        {DfcMfuAes, 60, true},
        {DfcMfuAes, 0, false},
        {(DfcMfuType)4, 16, false},
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        DfcMfuConfig config =
            bench_config(&bench, cases[i].type, cases[i].pages ? cases[i].pages : 4);
        config.page_count = cases[i].pages;
        munit_assert(dfc_mfu_init(&bench.card, &config) == cases[i].valid);
    }
    DfcMfuConfig config = bench_config(&bench, DfcMfuEv1, 20);
    config.record = NULL;
    munit_assert_false(dfc_mfu_init(&bench.card, &config));
    config = bench_config(&bench, DfcMfuC, 48);
    config.record = NULL;
    munit_assert_true(dfc_mfu_init(&bench.card, &config));
    config.identity.uid_length = 4;
    munit_assert_false(dfc_mfu_init(&bench.card, &config));
    config.identity.uid_length = 7;
    config.memory = NULL;
    munit_assert_false(dfc_mfu_init(&bench.card, &config));
    return MUNIT_OK;
}

// The original card's writes were never captured.
static MunitResult test_original_writes(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfuOriginal, 16);
    munit_assert_int(fresh(&bench, "A20411223344"), ==, ACK);
    expect(&bench, "3004", "11223344000000000000000000000000");
    munit_assert_int(fresh(&bench, "A00F"), ==, ACK);
    munit_assert_int(send(&bench, "00112233445566778899AABBCCDDEEFF"), ==, ACK);
    munit_assert_memory_equal(4, page(&bench, 15), "\x00\x11\x22\x33");
    // The UID is fixed, and nothing follows page 0F.
    munit_assert_int(fresh(&bench, "A20011223344"), ==, 0);
    munit_assert_int(fresh(&bench, "A20111223344"), ==, 0);
    munit_assert_int(fresh(&bench, "A21011223344"), ==, 0);
    munit_assert_memory_equal(3, page(&bench, 0), uid);
    // One-time bits, from the datasheet's example.
    munit_assert_int(fresh(&bench, "A203FFFC0507"), ==, ACK);
    munit_assert_int(send(&bench, "A203FF003980"), ==, ACK);
    munit_assert_memory_equal(4, page(&bench, 3), "\xFF\xFC\x3D\x87");
    return MUNIT_OK;
}

static MunitResult test_static_locks(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    char command[16];
    for(unsigned number = 3; number < 16; number++) {
        unsigned bits = 1u << number; // Byte 0 is the low octet
        unsigned block = number == 3 ? 1 : number < 10 ? 2 : 4;
        bench_init(&bench, DfcMfuOriginal, 16);
        snprintf(command, sizeof(command), "A202FFFF%02X%02X", bits & 0xFF, bits >> 8);
        munit_assert_int(fresh(&bench, command), ==, ACK);
        for(unsigned other = 3; other < 16; other++) {
            snprintf(command, sizeof(command), "A2%02X01020304", other);
            munit_assert_int(fresh(&bench, command), ==, other == number ? 0 : ACK);
        }
        // With the block bit set first, the lock bit can no longer be added.
        bench_init(&bench, DfcMfuOriginal, 16);
        snprintf(command, sizeof(command), "A2020000%02X00", block);
        munit_assert_int(fresh(&bench, command), ==, ACK);
        munit_assert_int(fresh(&bench, "A2020000F8FF"), ==, ACK);
        snprintf(command, sizeof(command), "A2%02X01020304", number);
        munit_assert_int(fresh(&bench, command), ==, ACK);
        munit_assert_uint8(page(&bench, 2)[0], ==, 0);
    }
    return MUNIT_OK;
}

// Which pages each lock bit of the second lock page covers.
static MunitResult test_dynamic_locks(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const struct {
        DfcMfuType type;
        uint8_t pages, lock_page, first, last, bit, block;
    } cases[] = {
        {DfcMfuC, 48, 0x28, 16, 19, 1, 0},
        {DfcMfuC, 48, 0x28, 24, 27, 3, 0},
        {DfcMfuC, 48, 0x28, 28, 31, 5, 4},
        {DfcMfuC, 48, 0x28, 36, 39, 7, 4},
        {DfcMfuC, 48, 0x28, 0x29, 0x29, 12, 8},
        {DfcMfuC, 48, 0x28, 0x2A, 0x2A, 13, 9},
        {DfcMfuC, 48, 0x28, 0x2B, 0x2B, 14, 10},
        {DfcMfuC, 48, 0x28, 0x2C, 0x2F, 15, 11},
        {DfcMfuEv1, 41, 0x24, 16, 17, 0, 16},
        {DfcMfuEv1, 41, 0x24, 18, 19, 1, 16},
        {DfcMfuEv1, 41, 0x24, 30, 31, 7, 19},
        {DfcMfuEv1, 41, 0x24, 34, 35, 9, 20},
        {DfcMfuAes, 60, 0x28, 16, 17, 0, 16},
        {DfcMfuAes, 60, 0x28, 32, 33, 8, 20},
        {DfcMfuAes, 60, 0x28, 38, 39, 11, 21},
    };
    char command[24];
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        for(unsigned blocked = 0; blocked < 2; blocked++) {
            bench_init(&bench, cases[i].type, cases[i].pages);
            unsigned bits = 1u << (blocked ? cases[i].block : cases[i].bit);
            for(unsigned step = 0; step <= blocked; step++) {
                snprintf(
                    command,
                    sizeof(command),
                    "A2%02X%02X%02X%02X00",
                    cases[i].lock_page,
                    bits & 0xFF,
                    (bits >> 8) & 0xFF,
                    bits >> 16);
                munit_assert_int(fresh(&bench, command), ==, ACK);
                bits = 1u << cases[i].bit;
            }
            for(unsigned number = 16; number < cases[i].pages; number++) {
                if(number == cases[i].lock_page) continue;
                bool covered = number >= cases[i].first && number <= cases[i].last;
                snprintf(command, sizeof(command), "A2%02X00000000", number);
                uint8_t before[4];
                memcpy(before, page(&bench, number), 4);
                munit_assert_int(fresh(&bench, command), ==, covered && !blocked ? 0 : ACK);
                memcpy(page(&bench, number), before, 4);
            }
        }
    }
    // A 20-page EV1 has no such page: its own configuration starts there.
    bench_init(&bench, DfcMfuEv1, 20);
    munit_assert_int(fresh(&bench, "A20F01020304"), ==, ACK);
    return MUNIT_OK;
}

static MunitResult test_c_datasheet_login(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfuC, 48);
    // The delivered key, as the datasheet lists its pages.
    set_page(&bench, 0x2C, "425245414B4D454946594F5543414E21");
    new_field(&bench);
    queue("51E764602678DF2B");
    expect(&bench, "1A00", "AF577293FD2F34CA51");
    expect(&bench, "AF0A638559FC7737F9F15D7862EBBE967A", "003B884FA07C137CE1");
    dfc_host_clear_random_buffer();
    munit_assert_int(send(&bench, "A22C00000000"), ==, ACK);
    uint8_t delivered[16];
    unhex("49454D4B41455242214E4143554F5946", delivered);
    new_field(&bench);
    munit_assert_int(login(&bench, 0, delivered), ==, 0);
    return MUNIT_OK;
}

static MunitResult test_c_counter(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfuC, 48);
    // The datasheet's worked example.
    static const char* const steps[][2] = {
        {"A22900000000", "00000000"},
        {"A229F0000000", "F0000000"},
        {"A22901000000", "F1000000"},
        {"A2290F000000", "00010000"},
        {"A2290F000000", "0F010000"},
        {"A22907000000", "16010000"},
        // Only the low four bits count once it has started.
        {"A229F1FFFFFF", "17010000"},
        {"A22900000000", "17010000"},
    };
    for(size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        uint8_t value[4];
        unhex(steps[i][1], value);
        munit_assert_int(fresh(&bench, steps[i][0]), ==, ACK);
        munit_assert_memory_equal(4, page(&bench, 0x29), value);
    }
    set_page(&bench, 0x29, "FAFF0000");
    munit_assert_int(fresh(&bench, "A22906000000"), ==, 0);
    munit_assert_memory_equal(2, page(&bench, 0x29), "\xFA\xFF");
    munit_assert_int(fresh(&bench, "A22905000000"), ==, ACK);
    munit_assert_int(fresh(&bench, "A22900000000"), ==, 0);
    return MUNIT_OK;
}

// Ultralight C reads written settings when it is next woken, without needing the
// field to drop. EV1 follows new limits and locks at once.
static MunitResult test_when_settings_apply(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfuC, 48);
    new_field(&bench);
    munit_assert_int(send(&bench, "A22A04000000"), ==, ACK);
    munit_assert_int(send(&bench, "A20200001000"), ==, ACK);
    munit_assert_int(send(&bench, "A20411223344"), ==, ACK);
    munit_assert_int(send(&bench, "3004"), ==, DATA);
    munit_assert_int(send(&bench, "5000"), ==, NO_REPLY);
    select_card(&bench);
    munit_assert_int(send(&bench, "3004"), ==, 0);
    select_card(&bench);
    munit_assert_int(send(&bench, "A20411223344"), ==, 0);

    bench_init(&bench, DfcMfuEv1, 20);
    munit_assert_int(fresh(&bench, "A21180050000"), ==, ACK);
    munit_assert_int(send(&bench, "A20200001000"), ==, ACK);
    munit_assert_int(send(&bench, "A20411223344"), ==, 0);
    munit_assert_int(fresh(&bench, "A21000000004"), ==, ACK);
    munit_assert_int(send(&bench, "3004"), ==, 0);
    return MUNIT_OK;
}

// A refusal or a dropped frame ends the session, and only a wake-up starts one.
static MunitResult test_session_ends(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const char* const errors[] = {"3030", "60", "A204", "1AFF", "A23000000000"};
    static const uint8_t zero[16] = {0};
    bench_init(&bench, DfcMfuC, 48);
    page(&bench, 0x2A)[0] = 0x04;
    for(size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
        new_field(&bench);
        munit_assert_int(login(&bench, 0, zero), ==, DATA);
        munit_assert_int(send(&bench, "3004"), ==, DATA);
        munit_assert_int(send(&bench, errors[i]), !=, DATA);
        munit_assert_int(send(&bench, "3000"), ==, NO_REPLY);
        select_card(&bench);
        munit_assert_int(send(&bench, "3004"), ==, 0);
    }
    // A second login is refused, and ends the first.
    new_field(&bench);
    munit_assert_int(login(&bench, 0, zero), ==, DATA);
    munit_assert_int(send(&bench, "1A00"), ==, 0);
    munit_assert_int(bench.card.access, ==, DfcMfuAccessNone);
    // Halt keeps the card quiet to REQA.
    new_field(&bench);
    munit_assert_int(send(&bench, "5000"), ==, NO_REPLY);
    munit_assert_int(wake(&bench, 0x26), ==, NO_REPLY);
    munit_assert_int(wake(&bench, 0x52), ==, DATA);
    // Damaged parity is reported like a damaged CRC.
    new_field(&bench);
    DfcTypeAFrame request;
    dfc_type_a_reply(&request, (const uint8_t[]){0x30, 0x00}, 2, true);
    dfc_type_a_set_parity_bit(&request, 1, !dfc_type_a_parity_bit(&request, 1));
    dfc_mfu_exchange(&bench.card, &request, &bench.reply);
    munit_assert_uint(bench.reply.bits, ==, 4);
    munit_assert_uint8(bench.reply.data[0], ==, 1);
    return MUNIT_OK;
}

// READ of page 0 selects a card from either cascade level.
static MunitResult test_read_skips_selection(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfuEv1, 20);
    munit_assert_int(wake(&bench, 0x26), ==, DATA);
    munit_assert_int(send(&bench, "3000"), ==, DATA);
    munit_assert_int(send(&bench, "3004"), ==, DATA);
    dfc_mfu_field_off(&bench.card);
    munit_assert_int(wake(&bench, 0x26), ==, DATA);
    munit_assert_int(send(&bench, "3004"), ==, NO_REPLY);
    munit_assert_int(send(&bench, "3000"), ==, NO_REPLY);
    return MUNIT_OK;
}

static MunitResult test_ev1_password(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfuEv1, 41);
    set_page(&bench, 0x25, "00000008800500000102030455660000");
    set_page(&bench, 0x08, "A1A2A3A4");
    munit_assert_int(fresh(&bench, "3008"), ==, 0);
    munit_assert_int(fresh(&bench, "A20800000000"), ==, 0);
    munit_assert_int(fresh(&bench, "3A0708"), ==, 0);
    new_field(&bench);
    expect(&bench, "1B01020304", "5566");
    expect(&bench, "3A0808", "A1A2A3A4");
    // The password and its answer read as zero.
    expect(&bench, "3025", "00000008800500000000000000000000");
    munit_assert_int(send(&bench, "3A0908"), ==, 0);
    // Without PROT only writes are restricted.
    page(&bench, 0x26)[0] = 0;
    munit_assert_int(fresh(&bench, "3008"), ==, DATA);
    munit_assert_int(send(&bench, "A20800000000"), ==, 0);
    // CFGLCK freezes the two settings pages from the next power-up, and leaves
    // the password and its answer writable.
    page(&bench, 0x25)[3] = 0xFF;
    munit_assert_int(fresh(&bench, "A22640050000"), ==, ACK);
    munit_assert_int(send(&bench, "A22640060000"), ==, ACK);
    munit_assert_int(fresh(&bench, "A22600050000"), ==, 0);
    munit_assert_int(fresh(&bench, "A225000000FF"), ==, 0);
    munit_assert_int(fresh(&bench, "A22711223344"), ==, ACK);
    munit_assert_int(send(&bench, "A22899AA0000"), ==, ACK);
    expect(&bench, "1B11223344", "99AA");
    return MUNIT_OK;
}

static MunitResult test_ev1_failure_limit(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfuEv1, 20);
    set_page(&bench, 0x10, "00000004030500000102030455660000");
    for(unsigned round = 0; round < 3; round++) {
        munit_assert_int(fresh(&bench, "1B00000000"), ==, NO_REPLY);
        munit_assert_int(fresh(&bench, "1B00000000"), ==, NO_REPLY);
        munit_assert_uint(bench.record.failed_logins[0], ==, 2);
        // Success clears the count while the limit has not been reached.
        munit_assert_int(fresh(&bench, "1B01020304"), ==, DATA);
        munit_assert_uint(bench.record.failed_logins[0], ==, 0);
    }
    for(unsigned attempt = 0; attempt < 3; attempt++)
        munit_assert_int(fresh(&bench, "1B00000000"), ==, NO_REPLY);
    munit_assert_int(fresh(&bench, "1B01020304"), ==, NO_REPLY);
    munit_assert_int(fresh(&bench, "A20400000000"), ==, 0);

    // Without a limit nothing is counted, and the password goes on to work.
    bench_init(&bench, DfcMfuEv1, 20);
    set_page(&bench, 0x10, "00000004000500000102030455660000");
    for(unsigned attempt = 0; attempt < 9; attempt++)
        munit_assert_int(fresh(&bench, "1B00000000"), ==, NO_REPLY);
    munit_assert_uint(bench.record.failed_logins[0], ==, 0);
    munit_assert_int(fresh(&bench, "1B01020304"), ==, DATA);
    return MUNIT_OK;
}

static MunitResult test_counters(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const struct {
        DfcMfuType type;
        size_t pages;
    } cards[] = {{DfcMfuEv1, 20}, {DfcMfuAes, 60}};
    for(size_t i = 0; i < 2; i++) {
        bench_init(&bench, cards[i].type, cards[i].pages);
        new_field(&bench);
        munit_assert_int(send(&bench, "A50101000000"), ==, ACK);
        // The fourth octet of the value is ignored.
        munit_assert_int(send(&bench, "A501FF0203EE"), ==, ACK);
        expect(&bench, "3901", "000303");
        expect(&bench, "3900", "000000");
        munit_assert_int(send(&bench, "A501FFFCFC00"), ==, ACK);
        munit_assert_int(send(&bench, "A50101000000"), ==, 4);
        munit_assert_uint32(bench.record.counters[1], ==, DFC_MFU_COUNTER_MAX);
        munit_assert_int(fresh(&bench, "A50100000000"), ==, ACK);
        munit_assert_int(send(&bench, "A50301000000"), ==, 0);
        munit_assert_int(fresh(&bench, "3903"), ==, 0);
    }
    bench_init(&bench, DfcMfuEv1, 20);
    new_field(&bench);
    expect(&bench, "3E02", "BD");
    bench.record.counter_torn[2] = true;
    expect(&bench, "3E02", "00");
    munit_assert_int(send(&bench, "3E03"), ==, 0);
    return MUNIT_OK;
}

static MunitResult test_virtual_card_select(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const char command[] = "4B000102030405060708090A0B0C0D0E0F00000000";
    static const uint8_t zero[16] = {0};
    bench_init(&bench, DfcMfuEv1, 20);
    set_page(&bench, 0x11, "00070000");
    new_field(&bench);
    expect(&bench, command, "07");
    munit_assert_int(send(&bench, "4B0001"), ==, NO_REPLY);
    bench_init(&bench, DfcMfuAes, 60);
    new_field(&bench);
    expect(&bench, command, "05");
    // The AES card answers it only before a login.
    munit_assert_int(login(&bench, 1, zero), ==, DATA);
    munit_assert_int(send(&bench, command), ==, NO_REPLY);
    return MUNIT_OK;
}

static MunitResult test_aes_published_example(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfuAes, 60);
    unhex("0004030104000F03", bench.record.version);
    munit_assert_int(fresh(&bench, "A22902000012"), ==, ACK);
    munit_assert_int(send(&bench, "A22A80050000"), ==, ACK);
    new_field(&bench);
    queue("0D2BBA17011098E9864C8AA5192AF796");
    expect(&bench, "1A00", "AF374142DAFB0AB97183D846EB7ED379E0");
    expect(
        &bench,
        "AF794693B2A31E7F10964A2BD834590AC485F84E9F8B13197AB32433346F60B821",
        "00A17673DCC20D27EE80584ACCFC39E0A3");
    uint8_t key[16];
    unhex("D6B4F8AC7A66CFA041DC179A154543BF", key);
    munit_assert_memory_equal(16, bench.card.mac_key, key);
    expect(&bench, "601D5DE802D6751670", "0004030104000F03235C940315BE9A12");
    set_page(&bench, 4, "AABBCCDD");
    expect(&bench, "3004FD9FC13ECFD0FDF2", "AABBCCDD00000000000000000000000076172B2C9F4B123C");
    expect(&bench, "A204AABBCCDD876BA2ACF99B33A8", "EA81F87A65A80B91");
    // The same command again has a used counter in its MAC.
    munit_assert_int(send(&bench, "A204AABBCCDD876BA2ACF99B33A8"), ==, 0);
    munit_assert_int(send(&bench, "3004"), ==, NO_REPLY);

    // A counter that has run out takes nothing more, however good the MAC.
    for(unsigned full = 0; full < 2; full++) {
        new_field(&bench);
        queue("0D2BBA17011098E9864C8AA5192AF796");
        munit_assert_int(send(&bench, "1A00"), ==, DATA);
        munit_assert_int(
            send(&bench, "AF794693B2A31E7F10964A2BD834590AC485F84E9F8B13197AB32433346F60B821"),
            ==,
            DATA);
        bench.card.message_counter = full ? UINT16_MAX : UINT16_MAX - 1;
        uint8_t read[2 + DFC_WIRE_MAC_LENGTH] = {0x30, 0x04};
        munit_assert_true(dfc_aes_counter_mac(
            bench.card.mac_key, bench.card.message_counter, read, 2, read + 2));
        munit_assert_int(raw(&bench, read, sizeof(read), true), ==, full ? 0 : DATA);
        // The answer had the last count. It must not start again at zero.
        if(!full) munit_assert_uint16(bench.card.message_counter, ==, UINT16_MAX);
    }
    return MUNIT_OK;
}

// Batch 20261228-28 (USCUID-UL) against the NXP card of the other batches.
static MunitResult test_c_clone(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    for(int clone = 0; clone < 2; clone++) {
        bench_init(&bench, DfcMfuC, 48);
        bench.card.config.behavior.ignores_unknown_commands = clone;
        bench.card.config.behavior.refuses_read_signature = clone;
        bench.card.config.behavior.full_counter_takes_zero = clone;
        munit_assert_int(fresh(&bench, "3C00"), ==, 0);
        munit_assert_int(fresh(&bench, "60"), ==, clone ? NO_REPLY : 0);
        munit_assert_int(fresh(&bench, "A229FFFF0000"), ==, ACK);
        munit_assert_int(send(&bench, "A22900000000"), ==, clone ? ACK : 0);
        munit_assert_int(fresh(&bench, "A22901000000"), ==, 0);
        munit_assert_memory_equal(2, page(&bench, 0x29), "\xFF\xFF");
    }
    return MUNIT_OK;
}

// Batch 20261228-37. A frame the card cannot use ends the session. These differ in
// what it says first.
static int damaged(Bench* bench, const char* octets, size_t bad_parity_at, uint8_t crc_error) {
    uint8_t data[DFC_TYPE_A_FRAME_MAX];
    DfcTypeAFrame request;
    dfc_type_a_reply(&request, data, unhex(octets, data), true);
    size_t length = request.bits / 8u;
    if(crc_error) {
        request.data[length - 2] ^= crc_error;
        request.parity_unknown = true;
    }
    if(bad_parity_at < length)
        dfc_type_a_set_parity_bit(
            &request, bad_parity_at, !dfc_type_a_parity_bit(&request, bad_parity_at));
    dfc_mfu_exchange(&bench->card, &request, &bench->reply);
    if(bench->reply.bits == 0) return NO_REPLY;
    return bench->reply.bits == 4 ? bench->reply.data[0] : DATA;
}

#define PARITY_GOOD SIZE_MAX

static int bare(Bench* bench, const char* octets) {
    uint8_t data[DFC_TYPE_A_FRAME_MAX];
    return raw(bench, data, unhex(octets, data), false);
}

static MunitResult test_c_refusals(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const struct {
        const char* command;
        int reply, damaged_reply, clone_reply;
    } cases[] = {
        // Not a command, whatever its length
        {"60", 0, 1, NO_REPLY},
        {"3C00", 0, 1, NO_REPLY},
        {"AF", 0, 1, NO_REPLY},
        {"FF000000000000000000", 0, 1, NO_REPLY},
        // AUTHENTICATE goes by both its octets
        {"1A", 0, 1, NO_REPLY},
        {"1A01", 0, 1, NO_REPLY},
        {"1A0000", NO_REPLY, NO_REPLY, NO_REPLY},
        // The wrong length for a command
        {"30", NO_REPLY, NO_REPLY, NO_REPLY},
        {"300000", NO_REPLY, NO_REPLY, NO_REPLY},
        {"A204", NO_REPLY, NO_REPLY, NO_REPLY},
        {"500000", NO_REPLY, NO_REPLY, NO_REPLY},
        // HLTA with another argument
        {"5001", 0, 1, NO_REPLY},
    };
    for(int clone = 0; clone < 2; clone++) {
        bench_init(&bench, DfcMfuC, 48);
        bench.card.config.behavior.ignores_unknown_commands = clone;
        for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            munit_assert_int(
                fresh(&bench, cases[i].command),
                ==,
                clone ? cases[i].clone_reply : cases[i].reply);
            munit_assert_int(send(&bench, "3000"), ==, NO_REPLY);
            new_field(&bench);
            munit_assert_int(
                damaged(&bench, cases[i].command, PARITY_GOOD, 1),
                ==,
                clone ? NO_REPLY : cases[i].damaged_reply);
        }
        // Without a CRC. The last is the CRC of nothing.
        new_field(&bench);
        munit_assert_int(bare(&bench, "60"), ==, NO_REPLY);
        new_field(&bench);
        munit_assert_int(bare(&bench, "1A00"), ==, NO_REPLY);
        new_field(&bench);
        munit_assert_int(bare(&bench, "1234"), ==, clone ? NO_REPLY : 1);
        new_field(&bench);
        munit_assert_int(bare(&bench, "6363"), ==, clone ? NO_REPLY : 0);
        // A command it does have is refused on either.
        new_field(&bench);
        munit_assert_int(damaged(&bench, "3000", 1, 0), ==, 1);
    }
    return MUNIT_OK;
}

// HLTA works in spite of its parity, but not of its CRC.
static MunitResult test_c_halt(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfuC, 48);
    for(size_t i = 0; i < 4; i++) {
        new_field(&bench);
        munit_assert_int(damaged(&bench, "5000", i, 0), ==, NO_REPLY);
        munit_assert_int(wake(&bench, 0x26), ==, NO_REPLY);
        munit_assert_int(wake(&bench, 0x52), ==, DATA);
    }
    new_field(&bench);
    munit_assert_int(damaged(&bench, "5000", PARITY_GOOD, 1), ==, 1);
    munit_assert_int(wake(&bench, 0x26), ==, DATA);
    // An error sends a card that was halted before back there.
    new_field(&bench);
    munit_assert_int(send(&bench, "5000"), ==, NO_REPLY);
    select_card(&bench);
    munit_assert_int(send(&bench, "60"), ==, 0);
    munit_assert_int(wake(&bench, 0x26), ==, NO_REPLY);
    munit_assert_int(wake(&bench, 0x52), ==, DATA);
    return MUNIT_OK;
}

// Batches 20261228-29 and -37: what may follow the challenge.
static MunitResult test_c_login_interrupted(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const struct {
        const char* command;
        int reply;
    } cases[] = {
        {"1A00", 0},
        {"60", 0},
        {"3000", NO_REPLY},
        {"302C", NO_REPLY},
        {"A20400000000", NO_REPLY},
        {"A004", NO_REPLY},
        {"5000", NO_REPLY},
        {"AF", NO_REPLY},
        {"AF22222222222222222222222222222222", 0},
        {"0022222222222222222222222222222222", 0},
    };
    for(int clone = 0; clone < 2; clone++) {
        bench_init(&bench, DfcMfuC, 48);
        bench.card.config.behavior.ignores_unknown_commands = clone;
        for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            bool unknown = cases[i].reply == 0 && cases[i].command[0] != 'A';
            munit_assert_int(fresh(&bench, "1A00"), ==, DATA);
            munit_assert_int(
                send(&bench, cases[i].command), ==, clone && unknown ? NO_REPLY : cases[i].reply);
            munit_assert_int(send(&bench, "3000"), ==, NO_REPLY);
            // None of them halts it.
            munit_assert_int(wake(&bench, 0x26), ==, DATA);
        }
        munit_assert_int(fresh(&bench, "1A00"), ==, DATA);
        munit_assert_int(damaged(&bench, "3004", PARITY_GOOD, 1), ==, 1);
    }
    return MUNIT_OK;
}

// A page that cannot be written is refused before its data is sent.
static MunitResult test_compatible_write(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const char* const refused[] = {"A000", "A001", "A030", "A0FF"};
    bench_init(&bench, DfcMfuC, 48);
    for(size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++)
        munit_assert_int(fresh(&bench, refused[i]), ==, 0);
    munit_assert_int(fresh(&bench, "A004"), ==, ACK);
    munit_assert_int(damaged(&bench, "11223344000000000000000000000000", 0, 0), ==, 1);
    munit_assert_int(fresh(&bench, "A004"), ==, ACK);
    munit_assert_int(send(&bench, "3000"), ==, NO_REPLY);
    munit_assert_memory_equal(4, page(&bench, 4), "\0\0\0\0");
    return MUNIT_OK;
}

static int early(Bench* bench, const char* octets, size_t bad_parity_at, uint8_t crc_error) {
    dfc_mfu_field_off(&bench->card);
    munit_assert_int(wake(bench, 0x52), ==, DATA);
    return damaged(bench, octets, bad_parity_at, crc_error);
}

// Until it is selected an Ultralight C does not look at a CRC.
static MunitResult test_c_selection_crc(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const DfcMfuType types[] = {DfcMfuC, DfcMfuEv1};
    for(size_t i = 0; i < 2; i++) {
        bool c = types[i] == DfcMfuC;
        bench_init(&bench, types[i], c ? 48 : 20);
        char select[] = "93708800000000";
        const uint8_t* id = bench.card.config.identity.uid;
        snprintf(
            select + 6,
            sizeof(select) - 6,
            "%02X%02X%02X%02X",
            id[0],
            id[1],
            id[2],
            0x88 ^ id[0] ^ id[1] ^ id[2]);
        munit_assert_int(early(&bench, select, PARITY_GOOD, 0), ==, DATA);
        munit_assert_int(early(&bench, select, PARITY_GOOD, 1), ==, c ? DATA : NO_REPLY);
        munit_assert_int(early(&bench, select, 8, 0), ==, c ? DATA : NO_REPLY);
        munit_assert_int(early(&bench, select, 6, 0), ==, NO_REPLY);
        munit_assert_int(early(&bench, "3000", PARITY_GOOD, 1), ==, c ? DATA : NO_REPLY);
        munit_assert_int(early(&bench, "3000", 3, 0), ==, c ? DATA : NO_REPLY);
        munit_assert_int(early(&bench, "3000", 1, 0), ==, NO_REPLY);
        munit_assert_int(early(&bench, "3004", PARITY_GOOD, 0), ==, NO_REPLY);
    }
    return MUNIT_OK;
}

// Batch 20261228-38: where NXP's AES card parts from its Ultralight C.
static MunitResult test_aes_frames(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfuAes, 60);
    // It ignores what it does not know.
    munit_assert_int(fresh(&bench, "FF"), ==, NO_REPLY);
    munit_assert_int(fresh(&bench, "A004"), ==, NO_REPLY);
    new_field(&bench);
    munit_assert_int(bare(&bench, "6363"), ==, NO_REPLY);
    // HLTA has to be intact.
    for(size_t i = 0; i < 4; i++) {
        new_field(&bench);
        munit_assert_int(damaged(&bench, "5000", i, 0), ==, 1);
        munit_assert_int(wake(&bench, 0x26), ==, DATA);
    }
    munit_assert_int(fresh(&bench, "5001"), ==, 0);
    munit_assert_int(fresh(&bench, "500000"), ==, NO_REPLY);
    // Any of the first sixteen pages selects it early, with a good CRC only.
    munit_assert_int(early(&bench, "300F", PARITY_GOOD, 0), ==, DATA);
    munit_assert_memory_equal(3, bench.reply.data + 4, page(&bench, 0)); // Wraps early
    munit_assert_int(send(&bench, "3010"), ==, DATA);
    munit_assert_int(early(&bench, "3010", PARITY_GOOD, 0), ==, NO_REPLY);
    munit_assert_int(early(&bench, "300F", PARITY_GOOD, 1), ==, NO_REPLY);
    munit_assert_int(early(&bench, "300F", 3, 0), ==, NO_REPLY);
    // Once both its own keys are locked out, so is the third.
    set_page(&bench, 0x2A, "8C050200");
    bench.record.failed_logins[0] = 3;
    munit_assert_int(fresh(&bench, "1A00"), ==, 4);
    munit_assert_int(fresh(&bench, "1A02"), ==, DATA);
    bench.record.failed_logins[1] = 3;
    munit_assert_int(fresh(&bench, "1A02"), ==, 4);
    return MUNIT_OK;
}

// Anticollision may stop at any bit, and the card goes on from there.
static MunitResult test_split_anticollision(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    for(size_t round = 0; round < 80; round++) {
        // The AES card does not answer inside its check octet.
        size_t known = round % 40;
        bool aes = round >= 40, silent = aes && known > 32;
        bench_init(&bench, aes ? DfcMfuAes : DfcMfuC, aes ? 60 : 48);
        const uint8_t* id = bench.card.config.identity.uid;
        const uint8_t level[5] = {0x88, id[0], id[1], id[2], 0x88 ^ id[0] ^ id[1] ^ id[2]};
        for(int wrong = 0; wrong < 2; wrong++) {
            size_t octets = known / 8, split = known % 8;
            if(wrong && known == 0) continue;
            DfcTypeAFrame request = {.bits = (uint16_t)(16 + known), .parity_unknown = true};
            request.data[0] = 0x93;
            request.data[1] = (uint8_t)((octets + 2) << 4 | split);
            memcpy(request.data + 2, level, octets + 1);
            request.data[2 + octets] &= (uint8_t)((1u << split) - 1);
            if(wrong) request.data[2 + (known - 1) / 8] ^= (uint8_t)(1u << ((known - 1) % 8));
            dfc_mfu_field_off(&bench.card);
            munit_assert_int(wake(&bench, 0x52), ==, DATA);
            dfc_mfu_exchange(&bench.card, &request, &bench.reply);
            munit_assert_uint(bench.reply.bits, ==, wrong || silent ? 0 : 40 - known);
            if(wrong || silent) continue;
            munit_assert_uint8(bench.reply.data[0], ==, level[octets] >> split);
            munit_assert_memory_equal(4 - octets, bench.reply.data + 1, level + octets + 1);
            for(size_t i = octets; i < 5; i++)
                munit_assert_int(
                    dfc_type_a_parity_bit(&bench.reply, i - octets),
                    ==,
                    dfc_type_a_odd_parity(level[i]));
        }
    }
    return MUNIT_OK;
}

// The key pages hold a key from its last octet, as the datasheet's example does.
static MunitResult test_aes_keys(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t key[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    static const uint8_t zero[16] = {0};
    static const uint8_t blank[4] = {0};
    bench_init(&bench, DfcMfuAes, 60);
    new_field(&bench);
    munit_assert_int(send(&bench, "A2300F0E0D0C"), ==, ACK);
    munit_assert_int(send(&bench, "A2310B0A0908"), ==, ACK);
    munit_assert_int(send(&bench, "A23207060504"), ==, ACK);
    munit_assert_int(send(&bench, "A23303020100"), ==, ACK);
    // It works at once, and reads as zero even after the login.
    munit_assert_int(login(&bench, 0, key), ==, DATA);
    munit_assert_int(bench.card.access, ==, DfcMfuAccessFull);
    expect(&bench, "3030", "00000000000000000000000000000000");
    munit_assert_int(login(&bench, 1, zero), ==, DATA);
    munit_assert_int(bench.card.access, ==, DfcMfuAccessIdentity);
    // The originality key is NXP's: it gets a challenge, but no login succeeds.
    munit_assert_int(fresh(&bench, "1A02"), ==, DATA);
    munit_assert_uint(bench.reply.bits, ==, 19 * 8);
    new_field(&bench);
    munit_assert_int(login(&bench, 2, zero), ==, 0);
    munit_assert_int(bench.card.access, ==, DfcMfuAccessNone);
    munit_assert_int(fresh(&bench, "1A03"), ==, 0);
    new_field(&bench);
    // Key locks can be set but not cleared, until they are frozen.
    munit_assert_int(fresh(&bench, "A22D40000000"), ==, ACK);
    munit_assert_int(send(&bench, "A22D00000000"), ==, ACK);
    munit_assert_uint8(page(&bench, 0x2D)[0], ==, 0x40);
    munit_assert_int(send(&bench, "A23000000000"), ==, 0);
    munit_assert_int(fresh(&bench, "A23400000000"), ==, ACK);
    munit_assert_int(send(&bench, "A22D20000000"), ==, ACK);
    munit_assert_int(send(&bench, "A22D80000000"), ==, 0);
    munit_assert_int(fresh(&bench, "A23400000000"), ==, ACK);
    // LOCK_USR_CFG closes both settings pages.
    munit_assert_int(send(&bench, "A22ACC050000"), ==, ACK);
    munit_assert_int(send(&bench, "A22A8C050000"), ==, 0);
    munit_assert_int(fresh(&bench, "A2290000003C"), ==, 0);
    munit_assert_memory_equal(4, page(&bench, 0x2B), blank);
    return MUNIT_OK;
}

static MunitResult test_aes_protection(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t zero[16] = {0}, wrong[16] = {1};
    bench_init(&bench, DfcMfuAes, 60);
    // New limits wait for the next power-up.
    munit_assert_int(fresh(&bench, "A22900000004"), ==, ACK);
    munit_assert_int(send(&bench, "3004"), ==, DATA);
    munit_assert_int(fresh(&bench, "3004"), ==, 0);
    new_field(&bench);
    munit_assert_int(login(&bench, 1, zero), ==, DATA);
    munit_assert_int(send(&bench, "3004"), ==, 0);
    new_field(&bench);
    munit_assert_int(login(&bench, 0, zero), ==, DATA);
    munit_assert_int(send(&bench, "3004"), ==, DATA);
    munit_assert_int(send(&bench, "3A003B"), ==, DATA);
    munit_assert_uint(bench.reply.bits, ==, (60 * 4 + 2) * 8);
    // Counter 2 can need the data key, for reading and counting separately.
    set_page(&bench, 0x2A, "88050000");
    munit_assert_int(fresh(&bench, "A50201000000"), ==, ACK);
    munit_assert_int(send(&bench, "3902"), ==, 0);
    set_page(&bench, 0x2A, "84050000");
    munit_assert_int(fresh(&bench, "3902"), ==, DATA);
    munit_assert_int(send(&bench, "A50201000000"), ==, 0);
    new_field(&bench);
    munit_assert_int(login(&bench, 0, zero), ==, DATA);
    munit_assert_int(send(&bench, "A50201000000"), ==, ACK);
    // The failure limit has ten bits. A success takes sixteen off the count.
    set_page(&bench, 0x2A, "8C051400");
    for(unsigned i = 0; i < 18; i++) {
        new_field(&bench);
        munit_assert_int(login(&bench, 0, wrong), ==, 0);
    }
    new_field(&bench);
    munit_assert_int(login(&bench, 0, zero), ==, DATA);
    munit_assert_uint(bench.record.failed_logins[0], ==, 2);
    munit_assert_int(login(&bench, 0, zero), ==, DATA);
    munit_assert_uint(bench.record.failed_logins[0], ==, 0);
    set_page(&bench, 0x2A, "8C050001");
    bench.record.failed_logins[0] = 0x101;
    new_field(&bench);
    munit_assert_int(send(&bench, "1A00"), ==, 4);
    return MUNIT_OK;
}

// Batch 20261228-01, sessions 1057 to 1090. The captured card was not asked for a
// correct login at the limit: that one follows the datasheet, section 8.6.5.
static MunitResult test_aes_failure_limit(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t zero[16] = {0}, wrong[16] = {1};
    bench_init(&bench, DfcMfuAes, 60);
    set_page(&bench, 0x2A, "8C050200");
    for(unsigned i = 0; i < 2; i++) {
        new_field(&bench);
        munit_assert_int(login(&bench, 0, wrong), ==, 0);
    }
    new_field(&bench);
    munit_assert_int(login(&bench, 0, zero), ==, DATA);
    munit_assert_uint(bench.record.failed_logins[0], ==, 0);
    // The failure past the limit is answered like the others. After it the key is
    // refused as soon as it is named, and the other key still works.
    for(uint8_t key = 0; key < 2; key++) {
        new_field(&bench);
        munit_assert_int(login(&bench, 1, zero), ==, DATA);
        for(unsigned i = 0; i < 3; i++) {
            new_field(&bench);
            munit_assert_int(login(&bench, key, wrong), ==, 0);
        }
        for(uint8_t locked = 0; locked <= key; locked++) {
            munit_assert_int(fresh(&bench, locked ? "1A01" : "1A00"), ==, 4);
            munit_assert_int(send(&bench, "3000"), ==, NO_REPLY);
        }
    }
    munit_assert_int(fresh(&bench, "3000"), ==, DATA);
    // Without a limit nothing is refused or counted.
    set_page(&bench, 0x2A, "8C050000");
    new_field(&bench);
    munit_assert_int(login(&bench, 0, wrong), ==, 0);
    munit_assert_uint(bench.record.failed_logins[0], ==, 3);
    new_field(&bench);
    munit_assert_int(login(&bench, 0, zero), ==, DATA);
    return MUNIT_OK;
}

static MunitResult test_aes_signature(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    bench_init(&bench, DfcMfuAes, 60);
    munit_assert_int(fresh(&bench, "A90B01020304"), ==, ACK);
    munit_assert_memory_equal(4, bench.record.signature + 44, "\x01\x02\x03\x04");
    munit_assert_int(send(&bench, "A90C01020304"), ==, 0);
    munit_assert_int(fresh(&bench, "AC01"), ==, ACK);
    munit_assert_int(send(&bench, "A90001020304"), ==, 0);
    munit_assert_int(fresh(&bench, "AC00"), ==, ACK);
    munit_assert_int(send(&bench, "A90001020304"), ==, ACK);
    munit_assert_int(send(&bench, "AC02"), ==, ACK);
    munit_assert_int(send(&bench, "AC00"), ==, 0);
    munit_assert_int(fresh(&bench, "A90001020304"), ==, 0);
    munit_assert_int(fresh(&bench, "AC03"), ==, 0);
    munit_assert_int(fresh(&bench, "3C01"), ==, 0);
    munit_assert_int(fresh(&bench, "3C00"), ==, DATA);
    munit_assert_uint(bench.reply.bits, ==, 50 * 8);
    return MUNIT_OK;
}

static MunitResult test_aes_random_id(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t zero[16] = {0};
    bench_init(&bench, DfcMfuAes, 60);
    memset(bench.record.signature, 0xEE, sizeof(bench.record.signature));
    munit_assert_int(fresh(&bench, "A2290100003C"), ==, ACK);
    dfc_mfu_field_off(&bench.card);
    queue("A1B2C3");
    munit_assert_int(wake(&bench, 0x52), ==, DATA);
    munit_assert_memory_equal(2, bench.reply.data, "\x04\x00");
    munit_assert_int(raw(&bench, (const uint8_t[]){0x93, 0x20}, 2, false), ==, DATA);
    munit_assert_memory_equal(4, bench.reply.data, "\x08\xA1\xB2\xC3");
    // It stays the same until the field goes, and hides the real UID.
    dfc_host_clear_random_buffer();
    munit_assert_int(wake(&bench, 0x52), ==, NO_REPLY);
    select_card(&bench);
    munit_assert_memory_equal(4, bench.card.random_id.uid, "\x08\xA1\xB2\xC3");
    expect(&bench, "3000", "00000000000000000000000000000000");
    munit_assert_int(send(&bench, "3C00"), ==, DATA);
    munit_assert_uint8(bench.reply.data[0], ==, 0);
    munit_assert_int(login(&bench, 1, zero), ==, DATA);
    munit_assert_int(send(&bench, "3000"), ==, DATA);
    munit_assert_memory_equal(3, bench.reply.data, uid);
    munit_assert_int(send(&bench, "3C00"), ==, DATA);
    munit_assert_uint8(bench.reply.data[0], ==, 0xEE);
    return MUNIT_OK;
}

static MunitResult
    test_ultralight_random_failure_is_silent(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const uint8_t zero[16] = {0};
    for(DfcMfuType type = DfcMfuC; type <= DfcMfuAes; type += DfcMfuAes - DfcMfuC) {
        bench_init(&bench, type, type == DfcMfuC ? 48 : 60);
        new_field(&bench);
        queue("00");
        munit_assert_int(send(&bench, "1A00"), ==, NO_REPLY);
        dfc_host_clear_random_buffer();
        munit_assert_int(bench.card.phase, ==, DfcMfuPhaseCommand);
        new_field(&bench);
        munit_assert_int(login(&bench, 0, zero), ==, DATA);
    }
    page(&bench, 0x29)[0] = 1;
    dfc_mfu_field_off(&bench.card);
    queue("00");
    munit_assert_int(wake(&bench, 0x52), ==, NO_REPLY);
    dfc_host_clear_random_buffer();
    select_card(&bench);
    return MUNIT_OK;
}

// Whatever arrives, the card must stay inside its memory and keep its UID.
static MunitResult test_arbitrary_frames(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static Bench bench;
    static const struct {
        DfcMfuType type;
        size_t pages;
    } cards[] = {
        {DfcMfuOriginal, 16}, {DfcMfuC, 48}, {DfcMfuEv1, 20}, {DfcMfuEv1, 41}, {DfcMfuAes, 60}};
    static const uint8_t opcodes[] = {
        0x30,
        0x3A,
        0xA2,
        0xA0,
        0x1A,
        0xAF,
        0x1B,
        0x39,
        0xA5,
        0x3E,
        0x3C,
        0xA9,
        0xAC,
        0x4B,
        0x60,
        0x50};
    static const uint8_t lengths[] = {0, 1, 2, 3, 5, 6, 9, 14, 16, 17, 21, 33};
    for(size_t c = 0; c < sizeof(cards) / sizeof(cards[0]); c++) {
        bench_init(&bench, cards[c].type, cards[c].pages);
        size_t end = cards[c].pages * DFC_MFU_PAGE_LENGTH;
        memset(bench.memory + end, 0xC5, sizeof(bench.memory) - end);
        for(unsigned round = 0; round < 20000; round++) {
            if(bench.card.selection.state != DfcTypeASelected) {
                bench.card.selection.state = DfcTypeASelected;
            }
            uint8_t frame[40];
            munit_rand_memory(sizeof(frame), frame);
            if(round % 8) frame[0] = opcodes[frame[0] % sizeof(opcodes)];
            size_t length = lengths[(size_t)munit_rand_int_range(0, sizeof(lengths) - 1)];
            DfcTypeAFrame request = {0};
            dfc_type_a_reply(&request, frame, length, round % 16 != 0);
            if(round % 32 == 1) request.bits = (uint16_t)munit_rand_int_range(0, 65535);
            dfc_mfu_exchange(&bench.card, &request, &bench.reply);
            munit_assert_uint(bench.reply.bits, <=, DFC_TYPE_A_FRAME_MAX * 8);
        }
        munit_assert_memory_equal(3, bench.memory, uid);
        munit_assert_memory_equal(4, bench.memory + 4, uid + 3);
        for(size_t i = end; i < sizeof(bench.memory); i++)
            munit_assert_uint8(bench.memory[i], ==, 0xC5);
    }
    return MUNIT_OK;
}

#define TEST(name, function) {name, function, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}

static MunitTest tests[] = {
    TEST("/configuration", test_configuration),
    TEST("/original-writes", test_original_writes),
    TEST("/static-locks", test_static_locks),
    TEST("/dynamic-locks", test_dynamic_locks),
    TEST("/c-datasheet-login", test_c_datasheet_login),
    TEST("/c-counter", test_c_counter),
    TEST("/when-settings-apply", test_when_settings_apply),
    TEST("/session-ends", test_session_ends),
    TEST("/read-skips-selection", test_read_skips_selection),
    TEST("/ev1-password", test_ev1_password),
    TEST("/ev1-failure-limit", test_ev1_failure_limit),
    TEST("/counters", test_counters),
    TEST("/virtual-card-select", test_virtual_card_select),
    TEST("/aes-published-example", test_aes_published_example),
    TEST("/aes-keys", test_aes_keys),
    TEST("/aes-protection", test_aes_protection),
    TEST("/aes-signature", test_aes_signature),
    TEST("/c-clone", test_c_clone),
    TEST("/c-refusals", test_c_refusals),
    TEST("/c-halt", test_c_halt),
    TEST("/c-login-interrupted", test_c_login_interrupted),
    TEST("/compatible-write", test_compatible_write),
    TEST("/c-selection-crc", test_c_selection_crc),
    TEST("/aes-frames", test_aes_frames),
    TEST("/split-anticollision", test_split_anticollision),
    TEST("/aes-failure-limit", test_aes_failure_limit),
    TEST("/aes-random-id", test_aes_random_id),
    TEST("/random-failure", test_ultralight_random_failure_is_silent),
    TEST("/arbitrary-frames", test_arbitrary_frames),
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/mfu", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
