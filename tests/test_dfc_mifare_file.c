// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
//
// Credential files of MIFARE cards, in both encodings.

#include "munit/munit.h"

#include "dfc_der.h"
#include "dfc_mifare_text.h"
#include "dfc_text.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    uint8_t card_type;
    uint16_t memory_length;
    uint8_t uid_length;
    uint32_t behavior; // Every bit the card can have together
} Shape;

static const Shape shapes[] = {
    {DfcCardMini, 320, 4, 0x4BC3E},
    {DfcCardClassic1K, 1024, 7, 0x4BC3D},
    {DfcCardClassic1K, 1152, 4, 0x4FC3E},
    {DfcCardClassic4K, 4096, 7, 0x5AC3E},
    {DfcCardUltralight, 64, 7, 0x20},
    {DfcCardUltralightC, 192, 7, 0x360},
    {DfcCardUltralightEv1, 80, 7, 0x20},
    {DfcCardUltralightEv1, 164, 7, 0x20},
    {DfcCardUltralightAes, 240, 7, 0x20},
    {DfcCardPlus, 2048, 7, 0xBE},
    {DfcCardPlus, 4096, 4, 0xBD},
    {DfcCardGen4, 4096, 10, 0}, // As a Classic
    {DfcCardGen4, 4096, 7, 0}, // As an Ultralight
};
#define SHAPES (sizeof(shapes) / sizeof(shapes[0]))

#define BINARY_MAX 12288
#define TEXT_MAX   32768

static uint8_t memory[DFC_MIFARE_MEMORY_MAX];
static uint8_t store[DFC_MIFARE_MEMORY_MAX];
static DfcMfpRecord plus;
static uint8_t binary[BINARY_MAX], again[BINARY_MAX];
static char text[TEXT_MAX], text_again[TEXT_MAX];
static uint8_t storage[DFC_MIFARE_STORAGE_MAX];
static const uint8_t extensions[] = {0xC1, 0x02, 0xAA, 0xBB, 0xE4, 0x00};

static void fill(void* out, size_t length, uint8_t seed) {
    for(size_t i = 0; i < length; i++)
        ((uint8_t*)out)[i] = (uint8_t)(i * 31 + i / 256 + seed);
}

// Its settings and memory decide the identity of an Ultimate Magic Card.
static void identify_gen4(DfcMifareFile* file, uint8_t uid_length) {
    if(file->card_type != DfcCardGen4) return;
    fill(file->settings, sizeof(file->settings), 0x20);
    file->settings[DfcGen4Ultralight] = uid_length == 7;
    file->settings[DfcGen4UidLength] = (uint8_t)((uid_length - 4) / 3);
    file->settings[DfcGen4AtsLength] = DFC_GEN4_ATS_MAX;
    munit_assert_true(dfc_gen4_identity(file->settings, file->memory, &file->identity));
}

// A card with something in every field it has, or in none but the required ones.
static DfcMifareFile card_for(const Shape* shape, bool full) {
    DfcMifareFile file = {
        .card_type = shape->card_type,
        .identity = {.uid_length = shape->uid_length, .atqa = {0x44, 0x03}, .sak = 0x18},
        .memory = memory,
        .memory_length = shape->memory_length,
    };
    fill(memory, sizeof(memory), 1);
    fill(file.identity.uid, shape->uid_length, 4);
    bool ev1 = shape->card_type == DfcCardUltralightEv1;
    bool aes = shape->card_type == DfcCardUltralightAes;
    if(shape->card_type == DfcCardPlus) {
        file.identity.sak = 0;
        file.plus = &plus;
        fill(&plus, sizeof(plus), 9);
        plus.level = 3;
        plus.personalized = 0x1F;
        if(shape->memory_length == 2048) memset(plus.sector_keys[64], 0, 16 * 16);
    }
    identify_gen4(&file, shape->uid_length);
    if(!full) return file;
    file.uid_provenance = DfcUidProvenanceUnknown;
    file.behavior = shape->behavior;
    if(file.behavior & DFC_MIFARE_STATIC_NONCE) {
        file.static_nonce = 0x01200145;
        file.static_nonce_b = 0x81200145;
    }
    if(file.behavior & DFC_MIFARE_HAS_BACKDOOR_KEY) {
        fill(file.backdoor_key, 6, 0xA0);
        file.nested_seed_count = (uint8_t)dfc_mifare_classic_sectors(shape->memory_length / 16);
        for(size_t i = 0; i < file.nested_seed_count; i++)
            file.nested_seeds[i] = (uint16_t)(i * 259 + 7);
    }
    if(file.plus) {
        static const uint8_t ats[] = {0x05, 0x75, 0x77, 0x84, 0x02};
        memcpy(file.ats, ats, sizeof(ats));
    }
    if(ev1 || aes) {
        fill(file.ultralight.version, 8, 0);
        fill(file.ultralight.signature, ev1 ? 32 : 48, 3);
        file.ultralight.counters[1] = 0x010203;
        file.ultralight.counters[2] = DFC_MFU_COUNTER_MAX;
        file.ultralight.counter_torn[2] = ev1;
        file.ultralight.signature_lock = aes ? DfcMfuSignatureFrozen : 0;
        file.ultralight.failed_logins[0] = 0x1234;
        file.ultralight.failed_logins[1] = aes ? 0x5678 : 0;
    }
    // A partial dump, without its second unit and its last.
    size_t unit = dfc_mifare_unit_length(shape->card_type), units = shape->memory_length / unit;
    file.partial = true;
    for(size_t i = 0; i < units; i++) {
        if(i == 1 || i == units - 1)
            memset(memory + i * unit, 0, unit);
        else
            file.known[i / 8] |= (uint8_t)(0x80 >> i % 8);
    }
    if(shape->card_type == DfcCardGen4) {
        memcpy(store, memory, sizeof(store));
        fill(store + 16, 16, 9);
        fill(store + 4080, 16, 9);
        file.store = store;
        identify_gen4(&file, shape->uid_length);
    }
    file.extensions = extensions;
    file.extensions_length = sizeof(extensions);
    return file;
}

// Compares what the pointers lead to, then everything else.
static void assert_same(const DfcMifareFile* a, const DfcMifareFile* b) {
    munit_assert_size(a->memory_length, ==, b->memory_length);
    if(a->memory_length) munit_assert_memory_equal(a->memory_length, a->memory, b->memory);
    munit_assert_size(a->extensions_length, ==, b->extensions_length);
    if(a->extensions_length)
        munit_assert_memory_equal(a->extensions_length, a->extensions, b->extensions);
    munit_assert(!a->plus == !b->plus);
    if(a->plus) munit_assert_memory_equal(sizeof(*a->plus), a->plus, b->plus);
    munit_assert(!a->store == !b->store);
    if(a->store) munit_assert_memory_equal(a->memory_length, a->store, b->store);
    munit_assert_memory_equal(sizeof(a->settings), a->settings, b->settings);
    munit_assert_uint8(a->card_type, ==, b->card_type);
    munit_assert_int(a->uid_provenance, ==, b->uid_provenance);
    munit_assert_memory_equal(sizeof(a->identity), &a->identity, &b->identity);
    munit_assert_uint32(a->behavior, ==, b->behavior);
    munit_assert_uint32(a->static_nonce, ==, b->static_nonce);
    munit_assert_uint32(a->static_nonce_b, ==, b->static_nonce_b);
    munit_assert_memory_equal(6, a->backdoor_key, b->backdoor_key);
    munit_assert_memory_equal(sizeof(a->ats), a->ats, b->ats);
    munit_assert_uint8(a->nested_seed_count, ==, b->nested_seed_count);
    munit_assert_memory_equal(sizeof(a->nested_seeds), a->nested_seeds, b->nested_seeds);
    munit_assert(a->partial == b->partial);
    munit_assert_memory_equal(sizeof(a->known), a->known, b->known);
    uint8_t state[2][DFC_MIFARE_ULTRALIGHT_STATE_LENGTH];
    dfc_mifare_ultralight_state_store(&a->ultralight, state[0]);
    dfc_mifare_ultralight_state_store(&b->ultralight, state[1]);
    munit_assert_memory_equal(sizeof(state[0]), state[0], state[1]);
    munit_assert_memory_equal(48, a->ultralight.signature, b->ultralight.signature);
}

typedef struct {
    const char* text;
    size_t left;
    size_t piece;
} Pieces;

static bool next_piece(void* context, char* out, size_t capacity, size_t* length) {
    Pieces* pieces = context;
    *length = pieces->piece < capacity ? pieces->piece : capacity;
    if(*length > pieces->left) *length = pieces->left;
    memcpy(out, pieces->text, *length);
    pieces->text += *length;
    pieces->left -= *length;
    return true;
}

static bool collect(void* context, const char* data, size_t length) {
    size_t* used = context;
    memcpy(text_again + *used, data, length);
    *used += length;
    return true;
}

static MunitResult test_round_trips(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    for(size_t i = 0; i < 2 * SHAPES; i++) {
        const Shape* shape = &shapes[i / 2];
        DfcMifareFile file = card_for(shape, i % 2), decoded;
        size_t length = 0, needed = 0, text_length = 0;
        munit_assert_int(dfc_mifare_der_encode(&file, NULL, 0, &needed), ==, DfcModelOk);
        munit_assert_int(dfc_mifare_der_encode(&file, binary, needed, &length), ==, DfcModelOk);
        munit_assert_size(length, ==, needed);
        munit_assert_int(
            dfc_mifare_der_encode(&file, again, needed - 1, &length), ==, DfcModelCapacity);
        munit_assert_int(dfc_mifare_der_decode(&decoded, binary, needed), ==, DfcModelOk);
        assert_same(&file, &decoded);

        // A loader sees the type at once, and the other codecs turn the card away.
        DfcFileInfo info;
        munit_assert_int(
            dfc_file_probe(binary, DFC_FILE_PROBE_BINARY_SIZE, &info), ==, DfcModelOk);
        munit_assert_uint8(info.card_type, ==, shape->card_type);
        static DfcCredential credential;
        munit_assert_int(dfc_der_decode(&credential, binary, needed), ==, DfcDerUnsupported);

        munit_assert_int(
            dfc_mifare_text_write(&file, text, sizeof(text), &text_length), ==, DfcTextOk);
        munit_assert_int(
            dfc_text_parse(&credential, text, text_length, NULL), ==, DfcTextUnsupported);
        munit_assert_int(dfc_file_probe((const uint8_t*)text, text_length, &info), ==, DfcModelOk);
        munit_assert_uint8(info.card_type, ==, shape->card_type);
        size_t used = 0;
        munit_assert_int(dfc_mifare_text_write_stream(&file, collect, &used), ==, DfcTextOk);
        munit_assert_size(used, ==, text_length);
        munit_assert_memory_equal(used, text, text_again);

        DfcTextError error;
        munit_assert_int(
            dfc_mifare_text_parse(&decoded, text, text_length, storage, sizeof(storage), &error),
            ==,
            DfcTextOk);
        assert_same(&file, &decoded);
        // From text to the same binary, however the text arrives.
        static const size_t pieces[] = {1, 7, 512, 100000};
        for(size_t j = 0; j < 4; j++) {
            Pieces source = {text, text_length, pieces[j]};
            munit_assert_int(
                dfc_mifare_text_parse_stream(
                    &decoded, next_piece, &source, storage, sizeof(storage), &error),
                ==,
                DfcTextOk);
            munit_assert_int(
                dfc_mifare_der_encode(&decoded, again, sizeof(again), &length), ==, DfcModelOk);
            munit_assert_size(length, ==, needed);
            munit_assert_memory_equal(length, again, binary);
        }
    }
    return MUNIT_OK;
}

// Whatever a changed file decodes to, it writes back as the same octets.
static MunitResult test_only_canonical_binary(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    for(size_t i = 0; i < 2 * SHAPES; i++) {
        DfcMifareFile file = card_for(&shapes[i / 2], i % 2), decoded;
        size_t length = 0, written = 0;
        munit_assert_int(
            dfc_mifare_der_encode(&file, binary, sizeof(binary), &length), ==, DfcModelOk);
        for(size_t cut = 0; cut < length; cut++)
            munit_assert_int(dfc_mifare_der_decode(&decoded, binary, cut), !=, DfcModelOk);
        // The memory and the Plus record take any value, so their middle is skipped.
        for(size_t at = 0; at < length; at++) {
            if(at > 200 && at + 200 < length && at % 37) continue;
            for(unsigned bit = 0; bit < 8; bit++) {
                binary[at] ^= (uint8_t)(1u << bit);
                if(dfc_mifare_der_decode(&decoded, binary, length) == DfcModelOk) {
                    munit_assert_int(
                        dfc_mifare_der_encode(&decoded, again, sizeof(again), &written),
                        ==,
                        DfcModelOk);
                    munit_assert_size(written, ==, length);
                    munit_assert_memory_equal(length, again, binary);
                } else {
                    static const DfcMifareFile empty;
                    munit_assert_memory_equal(sizeof(empty), &decoded, &empty);
                }
                binary[at] ^= (uint8_t)(1u << bit);
            }
        }
        munit_assert_int(dfc_mifare_der_decode(&decoded, binary, length + 1), !=, DfcModelOk);
    }
    return MUNIT_OK;
}

static MunitResult test_rules(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    for(size_t i = 0; i < SHAPES; i++) {
        const Shape* shape = &shapes[i];
        const DfcMifareFile good = card_for(shape, false);
        munit_assert_int(dfc_mifare_file_validate(&good), ==, DfcModelOk);
        DfcMifareFile bad = good;
        bad.behavior = 1u << DFC_MIFARE_BEHAVIOR_COUNT;
        munit_assert_int(dfc_mifare_file_validate(&bad), ==, DfcModelUnsupported);
        bad = good;
        bad.card_type = 0x31;
        munit_assert_int(dfc_mifare_file_validate(&bad), ==, DfcModelUnsupported);

#define REFUSES(change)                                                          \
    do {                                                                         \
        bad = good;                                                              \
        change;                                                                  \
        munit_assert_int(dfc_mifare_file_validate(&bad), ==, DfcModelMalformed); \
    } while(0)
        bool classic = shape->card_type <= DfcCardClassic4K;
        bool is_plus = shape->card_type == DfcCardPlus;
        REFUSES(bad.memory = NULL);
        REFUSES(bad.memory_length -= 1);
        REFUSES(bad.memory_length = 0);
        bool is_gen4 = shape->card_type == DfcCardGen4;
        REFUSES(bad.identity.uid_length = shape->uid_length == 10 ? 7 : 10);
        REFUSES(bad.uid_provenance = 3);
        REFUSES(bad.static_nonce = 1);
        REFUSES(bad.backdoor_key[5] = 1);
        REFUSES(bad.nested_seed_count = 3);
        REFUSES(bad.partial = true; memset(bad.known, 0xFF, sizeof(bad.known)));
        REFUSES(bad.partial = true); // Unknown, yet not zero
        REFUSES(bad.known[0] = 1);
        REFUSES(bad.extensions_length = 1);
        if(shape->uid_length == 4) REFUSES(bad.identity.uid[4] = 1);
        if(classic) REFUSES(bad.behavior = 3);
        if(!is_plus) REFUSES(bad.plus = &plus);
        if(!is_plus) REFUSES(bad.ats[0] = 5);
        if(!is_gen4) REFUSES(bad.settings[29] = 1);
        if(!is_gen4) REFUSES(bad.store = store);
        if(is_gen4) {
            REFUSES(bad.identity.uid[6] ^= 1);
            REFUSES(bad.identity.atqa[0] ^= 1);
            REFUSES(bad.identity.sak ^= 1);
            REFUSES(bad.settings[DfcGen4UidLength] = 3);
            REFUSES(bad.settings[DfcGen4AtsLength] = DFC_GEN4_ATS_MAX + 1);
        }
        if(is_plus) REFUSES(bad.ats[0] = 1);
        if(is_plus) REFUSES(bad.ats[0] = 21);
        if(is_plus) REFUSES(bad.identity.sak = 0x20);
        if(shape->card_type != DfcCardUltralightAes) REFUSES(bad.ultralight.signature_lock = 1);
        if(shape->card_type != DfcCardUltralightAes) REFUSES(bad.ultralight.failed_logins[1] = 1);
        if(shape->card_type != DfcCardUltralightEv1)
            REFUSES(bad.ultralight.counter_torn[0] = true);
        if(shape->card_type == DfcCardUltralightEv1) REFUSES(bad.ultralight.signature[32] = 1);
        REFUSES(bad.ultralight.counters[0] = DFC_MFU_COUNTER_MAX + 1);
        for(uint32_t bit = 0; bit < DFC_MIFARE_BEHAVIOR_COUNT; bit++) {
            if(shape->behavior >> bit & 1 || (bit < 2 && (classic || is_plus))) continue;
            // A Classic may have either of these, but not both.
            const uint32_t damage = DFC_MIFARE_SILENT_ON_DAMAGE | DFC_MIFARE_REFUSES_IN_CLEAR;
            if(classic && (1u << bit & damage)) {
                REFUSES(bad.behavior |= damage);
                continue;
            }
            REFUSES(bad.behavior = 1u << bit);
        }
        // An FM11RF32N builds on both other Fudan marks, and cannot do without either.
        if(classic) {
            const uint32_t fudan = DFC_MIFARE_LOOSE_OPCODES | DFC_MIFARE_SILENT_ON_DAMAGE;
            const uint32_t others = shape->behavior & ~(fudan | DFC_MIFARE_REFUSES_IN_CLEAR);
            REFUSES(bad.behavior = others | DFC_MIFARE_FM11RF32N | DFC_MIFARE_LOOSE_OPCODES);
            REFUSES(bad.behavior = others | DFC_MIFARE_FM11RF32N | DFC_MIFARE_SILENT_ON_DAMAGE);
        }
        if(is_plus) {
            plus.level = 2;
            REFUSES((void)0);
            plus.level = 3;
            plus.personalized = 0x20;
            REFUSES((void)0);
        }
    }
    return MUNIT_OK;
}

#define EV1_SHAPE  (&shapes[6])
#define C_SHAPE    (&shapes[5])
#define GEN4_SHAPE (&shapes[11])

// Replaces the first `from` in the text of a small card and reads it.
static DfcTextStatus
    parse_with(const Shape* shape, const char* from, const char* to, DfcTextError* error) {
    static char changed[TEXT_MAX];
    DfcMifareFile file = card_for(shape, true);
    size_t length = 0;
    munit_assert_int(dfc_mifare_text_write(&file, text, sizeof(text), &length), ==, DfcTextOk);
    char* at = strstr(text, from);
    munit_assert_not_null(at);
    int made = snprintf(
        changed, sizeof(changed), "%.*s%s%s", (int)(at - text), text, to, at + strlen(from));
    Pieces source = {changed, (size_t)made, 64};
    DfcTextError streamed;
    DfcTextStatus status =
        dfc_mifare_text_parse(&file, changed, (size_t)made, storage, sizeof(storage), error);
    munit_assert_int(
        dfc_mifare_text_parse_stream(
            &file, next_piece, &source, storage, sizeof(storage), &streamed),
        ==,
        status);
    return status;
}

static MunitResult test_text_errors(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        const char* from;
        const char* to;
        DfcTextStatus status;
        size_t line; // Zero to leave it out
    } cases[] = {
        {"Version: 8", "Version: 9", DfcTextUnsupported, 2},
        {"Version: 8", "Version: 7", DfcTextUnsupported, 3},
        {"MIFARE Ultralight EV1", "MIFARE Ultralight EV2", DfcTextUnsupported, 3},
        {"Card Type: MIFARE Ultralight EV1", "Card Generation: EV1", DfcTextUnsupported, 3},
        {"RefusesFailedLogin", "ExplodesOnTouch", DfcTextUnsupported, 0},
        {"Page 00: ", "Page 00: 00 ", DfcTextMalformed, 0},
        {"Page 01: ??", "Page 01: ?? ??", DfcTextMalformed, 0},
        {"Page 01: ??\n", "", DfcTextMalformed, 0},
        {"Page 02", "Page 01", DfcTextMalformed, 0},
        {"Counter 1: 66051", "Counter 1: 16777216", DfcTextMalformed, 0},
        {"UID: ", "SAK: 00\nUID: ", DfcTextMalformed, 4},
        {"Extension Data 00: C1 02", "Extension Data 00: C1 03", DfcTextMalformed, 0},
    };
    DfcTextError error;
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        munit_assert_int(
            parse_with(EV1_SHAPE, cases[i].from, cases[i].to, &error), ==, cases[i].status);
        munit_assert_char(error.message[0], !=, '\0');
        if(cases[i].line) munit_assert_size(error.line, ==, cases[i].line);
    }
    // Only some cards can have two behaviours.
    munit_assert_int(
        parse_with(
            C_SHAPE,
            "RefusesFailedLogin, IgnoresUnknownCommands",
            "IgnoresUnknownCommands, RefusesFailedLogin",
            &error),
        ==,
        DfcTextMalformed);
    munit_assert_int(
        parse_with(C_SHAPE, "RefusesFailedLogin, ", "RefusesFailedLogin,", &error),
        ==,
        DfcTextMalformed);
    // What is in store is listed only where it differs from what is shown.
    munit_assert_int(parse_with(GEN4_SHAPE, "Store 01", "Store 02", &error), ==, DfcTextOk);
    munit_assert_int(parse_with(GEN4_SHAPE, "Store 01", "Store FF", &error), ==, DfcTextMalformed);
    munit_assert_int(
        parse_with(
            GEN4_SHAPE,
            "Store 01: 09 28 47 66 85 A4 C3 E2 01 20 3F 5E 7D 9C BB DA",
            "Store 01: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
            &error),
        ==,
        DfcTextMalformed);
    // Comments may be longer than the streaming window. Other lines may not.
    static char longer[2000];
    memset(longer, 'x', sizeof(longer) - 1);
    longer[0] = '#';
    strcpy(longer + sizeof(longer) - 12, "\nPage 00: ");
    munit_assert_int(parse_with(EV1_SHAPE, "Page 00: ", longer, &error), ==, DfcTextOk);
    longer[0] = 'x';
    munit_assert_int(parse_with(EV1_SHAPE, "Page 00: ", longer, &error), ==, DfcTextMalformed);
    return MUNIT_OK;
}

static MunitResult test_small_storage(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    for(size_t i = 0; i < SHAPES; i++) {
        DfcMifareFile file = card_for(&shapes[i], true), decoded;
        size_t needed = file.memory_length + (file.plus ? sizeof(plus) : 0) +
                        (file.store ? sizeof(store) : 0) + sizeof(extensions);
        size_t length = 0;
        munit_assert_int(dfc_mifare_text_write(&file, text, sizeof(text), &length), ==, DfcTextOk);
        munit_assert_int(
            dfc_mifare_text_parse(&decoded, text, length, storage, needed, NULL), ==, DfcTextOk);
        munit_assert_int(
            dfc_mifare_text_parse(&decoded, text, length, storage, needed - 1, NULL),
            ==,
            DfcTextCapacity);
    }
    return MUNIT_OK;
}

// A DESFire card is not malformed, only not for this reader. Neither is an older file.
static MunitResult test_text_for_others(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const char* const heads[] = {
        "Filetype: DFC Credential\nVersion: 8\nCard Generation: EV3\n",
        "Filetype: DFC Credential\nVersion: 7\nCard Type: MIFARE Classic 1K\n",
    };
    DfcMifareFile decoded;
    for(size_t i = 0; i < sizeof(heads) / sizeof(heads[0]); i++) {
        const size_t length = strlen(heads[i]);
        munit_assert_int(
            dfc_mifare_text_parse(&decoded, heads[i], length, storage, sizeof(storage), NULL),
            ==,
            DfcTextUnsupported);
        munit_assert_int(
            dfc_mifare_text_parse(&decoded, heads[i], length, NULL, 0, NULL),
            ==,
            DfcTextMalformed);
    }
    munit_assert_int(
        dfc_mifare_text_parse(&decoded, NULL, 0, storage, sizeof(storage), NULL),
        ==,
        DfcTextMalformed);
    return MUNIT_OK;
}

// A card from a file runs, and what it changes reaches the next save.
static MunitResult test_open_and_sync(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    for(size_t i = 0; i < 2 * SHAPES; i++) {
        DfcMifareFile file = card_for(&shapes[i / 2], i % 2);
        static DfcMifare card;
        munit_assert_int(dfc_mifare_file_open(&file, &card), ==, DfcModelOk);
        munit_assert_uint8(dfc_mifare_card_type(card.type), ==, file.card_type);
        static const uint8_t wake[] = {0x52};
        DfcTypeAFrame request, reply;
        dfc_type_a_reply(&request, wake, 1, false);
        request.bits = 7;
        dfc_mifare_exchange(&card, &request, &reply);
        munit_assert_uint16(reply.bits, ==, 16);
        // This memory turns on the random UID of an Ultralight AES.
        if(file.card_type != DfcCardUltralightAes)
            munit_assert_memory_equal(2, reply.data, file.identity.atqa);
    }

    DfcMifareFile file = card_for(&shapes[1], true);
    static DfcMifare card;
    munit_assert_int(dfc_mifare_file_open(&file, &card), ==, DfcModelOk);
    memory[16] = 0x55; // Block 01, unknown so far
    card.card.classic.config.identity.uid[0] ^= 0xFF;
    dfc_mifare_file_sync(&file, &card);
    munit_assert_uint8(file.identity.uid[0], ==, (uint8_t)(4 ^ 0xFF));
    munit_assert_true(file.partial);
    munit_assert_uint8(file.known[0], ==, 0xFF);
    munit_assert_int(dfc_mifare_file_validate(&file), ==, DfcModelOk);
    memory[1023] = 0x55; // And the last one
    dfc_mifare_file_sync(&file, &card);
    munit_assert_false(file.partial);
    munit_assert_int(dfc_mifare_file_validate(&file), ==, DfcModelOk);

    // A command can change the settings of an Ultimate Magic Card, and so what it is.
    file = card_for(GEN4_SHAPE, false);
    munit_assert_int(dfc_mifare_file_open(&file, &card), ==, DfcModelOk);
    file.settings[DfcGen4UidLength] = 0;
    file.settings[DfcGen4Sak] = 0x28;
    dfc_mifare_file_sync(&file, &card);
    munit_assert_uint8(file.identity.uid_length, ==, 4);
    munit_assert_uint8(file.identity.sak, ==, 0x28);
    munit_assert_int(dfc_mifare_file_validate(&file), ==, DfcModelOk);
    return MUNIT_OK;
}

static size_t read_example(const char* name, const char* extension, void* out, size_t capacity) {
    char path[128];
    snprintf(path, sizeof(path), "../examples/credentials/v8-%s.%s", name, extension);
    FILE* f = fopen(path, "rb");
    munit_assert_not_null(f);
    size_t length = fread(out, 1, capacity, f);
    fclose(f);
    munit_assert_size(length, >, 0);
    munit_assert_size(length, <, capacity);
    return length;
}

// Each pair is one card, in the canonical form of both encodings.
static MunitResult test_examples(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const char* const names[] = {
        "mini",
        "classic-1k",
        "classic-1k-clone",
        "classic-4k-partial",
        "ultralight",
        "ultralight-c",
        "ultralight-ev1",
        "ultralight-aes",
        "plus",
        "ultimate-magic"};
    for(size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        DfcMifareFile file;
        static DfcMifare card;
        size_t length = 0;
        size_t text_length = read_example(names[i], "dfc", text, sizeof(text));
        size_t binary_length = read_example(names[i], "dfcb", binary, sizeof(binary));
        munit_assert_int(
            dfc_mifare_text_parse(&file, text, text_length, storage, sizeof(storage), NULL),
            ==,
            DfcTextOk);
        munit_assert_int(
            dfc_mifare_der_encode(&file, again, sizeof(again), &length), ==, DfcModelOk);
        munit_assert_size(length, ==, binary_length);
        munit_assert_memory_equal(length, again, binary);
        munit_assert_int(
            dfc_mifare_text_write(&file, text_again, sizeof(text_again), &length), ==, DfcTextOk);
        munit_assert_size(length, ==, text_length);
        munit_assert_memory_equal(length, text_again, text);
        munit_assert_int(dfc_mifare_file_open(&file, &card), ==, DfcModelOk);
    }
    return MUNIT_OK;
}

// The shortcut for a radio that selects by itself, from every state of a card.
static MunitResult test_select(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const char* const names[] = {
        "mini",
        "classic-1k-clone",
        "classic-4k-partial",
        "ultralight-c",
        "ultralight-aes",
        "plus",
        "ultimate-magic"};
    static const uint8_t halt[] = {0x50, 0x00};
    static const uint8_t read[] = {0x30, 0x00};
    for(size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        DfcMifareFile file;
        static DfcMifare card;
        DfcTypeAIdentity identity;
        DfcTypeAFrame request, reply;
        size_t length = read_example(names[i], "dfcb", binary, sizeof(binary));
        munit_assert_int(dfc_mifare_der_decode(&file, binary, length), ==, DfcModelOk);
        munit_assert_int(dfc_mifare_file_open(&file, &card), ==, DfcModelOk);
        munit_assert_false(dfc_mifare_is_selected(&card));
        dfc_type_a_reply(&request, halt, sizeof(halt), true);
        for(int round = 0; round < 3; round++) {
            munit_assert_true(dfc_mifare_select(&card, &identity));
            munit_assert_true(dfc_mifare_is_selected(&card));
            munit_assert_uint8(identity.uid_length, ==, file.identity.uid_length);
            munit_assert_memory_equal(identity.uid_length, identity.uid, file.identity.uid);
            munit_assert_memory_equal(2, identity.atqa, file.identity.atqa);
            munit_assert_uint8(
                identity.sak, ==, file.card_type == DfcCardPlus ? 0x20 : file.identity.sak);
            if(round == 1 && !(file.behavior & DFC_MIFARE_LOOSE_OPCODES)) {
                dfc_mifare_exchange(&card, &request, &reply);
                munit_assert_uint16(reply.bits, ==, 0);
                munit_assert_false(dfc_mifare_is_selected(&card));
            }
        }
        if(file.card_type == DfcCardUltralightC) {
            dfc_type_a_reply(&request, read, sizeof(read), true);
            dfc_mifare_exchange(&card, &request, &reply);
            munit_assert_uint16(reply.bits, ==, 18 * 8);
        }
        if(file.card_type != DfcCardUltralightAes) continue;
        // Bit 0 of the first settings octet turns on the random UID.
        file.memory[41 * 4] |= 0x01;
        munit_assert_int(dfc_mifare_file_open(&file, &card), ==, DfcModelOk);
        munit_assert_true(dfc_mifare_select(&card, &identity));
        munit_assert_uint8(identity.uid_length, ==, 4);
        munit_assert_uint8(identity.uid[0], ==, 0x08);
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/select", test_select, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/examples", test_examples, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/round-trips", test_round_trips, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/only-canonical-binary", test_only_canonical_binary, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/rules", test_rules, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/text-errors", test_text_errors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/text-for-others", test_text_for_others, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/small-storage", test_small_storage, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/open-and-sync", test_open_and_sync, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

static const MunitSuite suite = {"/mifare-file", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
