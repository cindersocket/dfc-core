// The flat MIFARE interface, and through it the interface shared by the families.
// Card behaviour has its own suites. This covers what the wrapper adds.
#include <stdio.h>
#include <string.h>

#include "dfc_ffi_mifare.h"
#include "dfc_file.h"
#include "dfc_mifare.h"
#include "munit.h"

#define CAPACITY 264 // Of the longest reply, in whole parity octets

static uint8_t reply[CAPACITY], reply_parity[CAPACITY / 8];

typedef struct {
    uint32_t type;
    size_t image_length, record_length;
    uint8_t uid_length;
} Shape;

// The suite also runs in a build of NXP's cards alone, which must say so when it is given
// a clone, and not that the card is malformed.
#define CLONES DFC_ENABLE_MIFARE_CLASSIC_CLONES

static const Shape shapes[] = {
    {DFC_FFI_MIFARE_MINI, 320, 0, 4},
    {DFC_FFI_MIFARE_CLASSIC_1K, 1024, 0, 4},
    {DFC_FFI_MIFARE_CLASSIC_1K, 1152, 0, 7},
    {DFC_FFI_MIFARE_CLASSIC_4K, 4096, 0, 7},
    {DFC_FFI_MIFARE_ULTRALIGHT, 64, 0, 7},
    {DFC_FFI_MIFARE_ULTRALIGHT_C, 192, 0, 7},
    {DFC_FFI_MIFARE_ULTRALIGHT_EV1, 80, DFC_FFI_MIFARE_ULTRALIGHT_RECORD_LENGTH, 7},
    {DFC_FFI_MIFARE_ULTRALIGHT_EV1, 164, DFC_FFI_MIFARE_ULTRALIGHT_RECORD_LENGTH, 7},
    {DFC_FFI_MIFARE_ULTRALIGHT_AES, 240, DFC_FFI_MIFARE_ULTRALIGHT_RECORD_LENGTH, 7},
    {DFC_FFI_MIFARE_PLUS, 2048, DFC_FFI_MIFARE_PLUS_RECORD_LENGTH, 7},
    {DFC_FFI_MIFARE_PLUS, 4096, DFC_FFI_MIFARE_PLUS_RECORD_LENGTH, 4},
#if CLONES
    {DFC_FFI_MIFARE_GEN4, 4096, DFC_FFI_MIFARE_GEN4_RECORD_LENGTH, 7},
#endif
};
#define SHAPES (sizeof(shapes) / sizeof(shapes[0]))

static uint8_t image[4096], record[DFC_FFI_MIFARE_PLUS_RECORD_LENGTH];

static DfcFfiMifareOptions options_for(const Shape* shape) {
    for(size_t i = 0; i < sizeof(image); i++)
        image[i] = (uint8_t)(i * 31 + i / 256);
    for(size_t i = 0; i < sizeof(record); i++)
        record[i] = (uint8_t)(i * 7);
    // What a card does not have must be zero.
    if(shape->type == DFC_FFI_MIFARE_PLUS) {
        record[0] = 3;
        record[1] = 0x1F;
        if(shape->image_length == 2048) memset(record + 2 + (5 + 64) * 16, 0, 16 * 16);
    } else if(shape->type == DFC_FFI_MIFARE_ULTRALIGHT_EV1) {
        memset(record + 8 + 32, 0, 16 + 1);
        memset(record + 66, 1, 3);
        memset(record + 71, 0, 2);
    } else if(shape->type == DFC_FFI_MIFARE_ULTRALIGHT_AES) {
        record[56] = 1;
        memset(record + 66, 0, 3);
    } else if(shape->type == DFC_FFI_MIFARE_GEN4) {
        record[1] = 1;
        record[7] = 0;
        record[24] = 0x44;
        record[25] = 0;
        image[0] = 4; // The UID comes from here
    }
    return (DfcFfiMifareOptions){
        .type = shape->type,
        .uid = {0x04, 1, 2, 3, 4, 5, 6},
        .uid_length = shape->uid_length,
        .atqa = {0x44, 0x00},
        .image = image,
        .image_length = shape->image_length,
        .record = shape->record_length ? record : NULL,
        .record_length = shape->record_length,
    };
}

static size_t exchange(DfcFfiMifare* card, const uint8_t* data, size_t bits) {
    DfcTypeAFrame frame;
    dfc_type_a_reply(&frame, data, bits / 8, false);
    size_t got = 99;
    munit_assert_int32(
        dfc_ffi_mifare_exchange(
            card, data, frame.parity, bits, reply, reply_parity, CAPACITY, &got),
        ==,
        DFC_FFI_OK);
    return got;
}

static MunitResult test_types(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    munit_assert_uint32(dfc_ffi_mifare_abi_version(), ==, 1);
    munit_assert_uint32(dfc_ffi_mifare_types(), ==, CLONES ? 0x1FF : 0xFF);
    munit_assert_size(dfc_ffi_mifare_frame_capacity(), ==, DFC_TYPE_A_FRAME_MAX);
    return MUNIT_OK;
}

static MunitResult test_every_shape(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    for(size_t i = 0; i < SHAPES; i++) {
        DfcFfiMifareOptions options = options_for(&shapes[i]);
        DfcFfiMifare* card = NULL;
        munit_assert_int32(dfc_ffi_mifare_create(&options, &card), ==, DFC_FFI_OK);
        // The image and record come back as they went in, whatever became of ours.
        static uint8_t given[4096], out[4096];
        size_t length = 0;
        memcpy(given, image, sizeof(given));
        memset(image, 0xEE, sizeof(image));
        munit_assert_int32(
            dfc_ffi_mifare_export_image(card, NULL, 0, &length), ==, DFC_FFI_BUFFER_TOO_SMALL);
        munit_assert_size(length, ==, shapes[i].image_length);
        munit_assert_int32(
            dfc_ffi_mifare_export_image(card, out, sizeof(out), &length), ==, DFC_FFI_OK);
        munit_assert_memory_equal(length, out, given);
        munit_assert_int32(
            dfc_ffi_mifare_export_record(card, out, sizeof(out), &length), ==, DFC_FFI_OK);
        munit_assert_size(length, ==, shapes[i].record_length);
        munit_assert_memory_equal(length, out, record);
        if(length) {
            munit_assert_int32(
                dfc_ffi_mifare_export_record(card, out, length - 1, &length),
                ==,
                DFC_FFI_BUFFER_TOO_SMALL);
            munit_assert_size(length, ==, shapes[i].record_length);
        }

        static const uint8_t wake[] = {0x52}, find[] = {0x93, 0x20};
        munit_assert_size(exchange(card, wake, 7), ==, 16);
        munit_assert_memory_equal(2, reply, options.atqa);
        munit_assert_size(exchange(card, find, 16), ==, 40);
        munit_assert_uint8(reply[0], ==, shapes[i].uid_length == 7 ? 0x88 : 0x04);
        munit_assert_int32(dfc_ffi_mifare_field_off(card), ==, DFC_FFI_OK);
        munit_assert_size(exchange(card, find, 16), ==, 0);
        // Longer than any card reads: heard, and it ends the selection.
        static const uint8_t endless[1000] = {0x93};
        munit_assert_size(exchange(card, wake, 7), ==, 16);
        size_t got = 99;
        munit_assert_int32(
            dfc_ffi_mifare_exchange(
                card, endless, endless, 8000, reply, reply_parity, CAPACITY, &got),
            ==,
            DFC_FFI_OK);
        munit_assert_size(got, ==, 0);
        munit_assert_size(exchange(card, find, 16), ==, 0);
        dfc_ffi_mifare_free(card);
    }
    return MUNIT_OK;
}

static void refused(const DfcFfiMifareOptions* options) {
    DfcFfiMifare* card = (DfcFfiMifare*)1;
    munit_assert_int32(dfc_ffi_mifare_create(options, &card), ==, DFC_FFI_INVALID_ARGUMENT);
    munit_assert_null(card);
}

static MunitResult test_bad_options(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    refused(NULL);
    DfcFfiMifareOptions options = options_for(&shapes[1]);
    munit_assert_int32(dfc_ffi_mifare_create(&options, NULL), ==, DFC_FFI_INVALID_ARGUMENT);
    options.type = 9;
    refused(&options);
    options = options_for(&shapes[1]);
    options.behavior = DFC_FFI_MIFARE_WEAK_NONCE | DFC_FFI_MIFARE_STATIC_NONCE;
    refused(&options);
    for(size_t i = 0; i < SHAPES; i++) {
        options = options_for(&shapes[i]);
        options.image_length++;
        refused(&options);
        options = options_for(&shapes[i]);
        options.image = NULL;
        refused(&options);
        options = options_for(&shapes[i]);
        options.uid_length = 5;
        if(shapes[i].type != DFC_FFI_MIFARE_GEN4) refused(&options);
        options = options_for(&shapes[i]);
        options.record_length++;
        refused(&options);
        options = options_for(&shapes[i]);
        options.record = options.record ? NULL : record;
        refused(&options);
        // Each bit is good for some cards only.
        unsigned accepted = 0, left_out = 0;
        for(unsigned bit = 0; bit < 32; bit++) {
            options = options_for(&shapes[i]);
            options.behavior = 1u << bit;
            DfcFfiMifare* card = NULL;
            const int32_t status = dfc_ffi_mifare_create(&options, &card);
            if(status == DFC_FFI_OK) accepted |= 1u << bit;
            if(status == DFC_FFI_UNSUPPORTED) left_out |= 1u << bit;
            munit_assert_int(status == DFC_FFI_OK, ==, card != NULL);
            dfc_ffi_mifare_free(card);
        }
        bool ultralight = shapes[i].type >= DFC_FFI_MIFARE_ULTRALIGHT &&
                          shapes[i].type <= DFC_FFI_MIFARE_ULTRALIGHT_AES;
        const unsigned known = shapes[i].type == DFC_FFI_MIFARE_ULTRALIGHT_C ? 0x360 :
                               ultralight                                    ? 0x20 :
                               shapes[i].type == DFC_FFI_MIFARE_PLUS         ? 0xBF :
                               shapes[i].type == DFC_FFI_MIFARE_GEN4         ? 0 :
                               options.image_length == 72 * 16               ? 0x1FC3F :
                                                                               0x1BC3F;
        const unsigned genuine = DFC_FFI_MIFARE_WEAK_NONCE | DFC_FFI_MIFARE_SET_MOD_TYPE |
                                 DFC_FFI_MIFARE_HAS_LEVEL2;
        munit_assert_uint(accepted, ==, CLONES ? known : known & genuine);
        // Nobody can tell a mark that has no meaning yet from one left out.
        const unsigned unknown = ~0x3FFFFu;
        munit_assert_uint(left_out & 0x3FFFF, ==, CLONES ? 0 : known & ~genuine);
        munit_assert_uint(left_out & unknown, ==, unknown);
    }
    // Hidden sectors need the two extra ones, and seeds one for each sector.
    static uint8_t extended[72 * 16];
    static const uint16_t seeds[18] = {0x1234};
    DfcFfiMifare* clone = NULL;
    memcpy(extended, image, 64 * 16);
    options = options_for(&shapes[1]);
    options.image = extended;
    options.image_length = sizeof(extended);
    options.behavior = DFC_FFI_MIFARE_HIDDEN_SECTORS | DFC_FFI_MIFARE_HAS_BACKDOOR_KEY;
    options.nested_seeds = seeds;
    options.nested_seed_count = 18;
    const int32_t status = CLONES ? DFC_FFI_OK : DFC_FFI_UNSUPPORTED;
    munit_assert_int32(dfc_ffi_mifare_create(&options, &clone), ==, status);
    dfc_ffi_mifare_free(clone);
    // Seeds alone make a clone.
    options.behavior = 0;
    munit_assert_int32(dfc_ffi_mifare_create(&options, &clone), ==, status);
    dfc_ffi_mifare_free(clone);
    options.nested_seed_count = 16;
    refused(&options);
    options.nested_seed_count = 18;
    options.nested_seeds = NULL;
    refused(&options);
    options = options_for(&shapes[6]);
    record[56] = 3;
    refused(&options);
    options = options_for(&shapes[6]);
    record[67] = 2;
    refused(&options);
    options = options_for(&shapes[9]);
    record[0] = 2;
    refused(&options);
    options = options_for(&shapes[9]);
    options.ats[0] = 21;
    refused(&options);

    size_t length = 9;
    munit_assert_int32(dfc_ffi_mifare_field_off(NULL), ==, DFC_FFI_INVALID_ARGUMENT);
    munit_assert_int32(
        dfc_ffi_mifare_export_image(NULL, NULL, 0, &length), ==, DFC_FFI_INVALID_ARGUMENT);
    munit_assert_size(length, ==, 0);
    munit_assert_int32(
        dfc_ffi_mifare_export_record(NULL, NULL, 0, NULL), ==, DFC_FFI_INVALID_ARGUMENT);
    dfc_ffi_mifare_free(NULL);
    return MUNIT_OK;
}

static int32_t draw(void* context, uint8_t* buffer, size_t length) {
    int* calls = context;
    if(++*calls == 2) return DFC_FFI_RANDOM_FAILED;
    memset(buffer, 0xC5, length);
    return DFC_FFI_OK;
}

static void select_short(DfcFfiMifare* card) {
    static const uint8_t wake[] = {0x52};
    uint8_t select[9] = {0x93, 0x20};
    dfc_ffi_mifare_field_off(card);
    munit_assert_size(exchange(card, wake, 7), ==, 16);
    munit_assert_size(exchange(card, select, 16), ==, 40);
    select[1] = 0x70;
    memcpy(select + 2, reply, 5);
    DfcTypeAFrame frame;
    dfc_type_a_reply(&frame, select, 7, true);
    munit_assert_size(exchange(card, frame.data, 72), ==, 24);
}

static MunitResult test_exchange(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    int calls = 0;
    DfcFfiMifareOptions options = options_for(&shapes[1]);
    options.random = draw;
    options.random_context = &calls;
    DfcFfiMifare* card = NULL;
    munit_assert_int32(dfc_ffi_mifare_create(&options, &card), ==, DFC_FFI_OK);
    DfcTypeAFrame login;
    static const uint8_t command[] = {0x60, 0x00};
    dfc_type_a_reply(&login, command, 2, true);

    // The caller's random octets reach the card.
    select_short(card);
    munit_assert_size(exchange(card, login.data, 32), ==, 32);
    static const uint8_t nonce[] = {0xC5, 0xC5, 0xC5, 0xC5};
    munit_assert_memory_equal(4, reply, nonce);
    // Its failure is reported, and nothing is sent.
    select_short(card);
    size_t got = 99;
    munit_assert_int32(
        dfc_ffi_mifare_exchange(
            card, login.data, login.parity, 32, reply, reply_parity, CAPACITY, &got),
        ==,
        DFC_FFI_RANDOM_FAILED);
    munit_assert_size(got, ==, 0);

    // A short buffer is noticed before the card hears anything.
    select_short(card);
    munit_assert_int32(
        dfc_ffi_mifare_exchange(
            card, login.data, login.parity, 32, reply, reply_parity, DFC_TYPE_A_FRAME_MAX - 1, &got),
        ==,
        DFC_FFI_BUFFER_TOO_SMALL);
    munit_assert_size(exchange(card, login.data, 32), ==, 32);
    munit_assert_int32(
        dfc_ffi_mifare_exchange(
            card, login.data, login.parity, 0, reply, reply_parity, CAPACITY, &got),
        ==,
        DFC_FFI_INVALID_ARGUMENT);
    munit_assert_int32(
        dfc_ffi_mifare_exchange(card, login.data, NULL, 32, reply, reply_parity, CAPACITY, &got),
        ==,
        DFC_FFI_INVALID_ARGUMENT);
    munit_assert_int32(
        dfc_ffi_mifare_exchange(
            card, login.data, login.parity, 32, reply, reply_parity, CAPACITY, NULL),
        ==,
        DFC_FFI_INVALID_ARGUMENT);
    dfc_ffi_mifare_free(card);
    return MUNIT_OK;
}

// A written page shows in the exported image.
static MunitResult test_write_is_exported(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcFfiMifareOptions options = options_for(&shapes[4]);
    memset(image, 0, sizeof(image)); // No locks
    memcpy(image, options.uid, 3);
    DfcFfiMifare* card = NULL;
    munit_assert_int32(dfc_ffi_mifare_create(&options, &card), ==, DFC_FFI_OK);
    static const uint8_t wake[] = {0x52};
    munit_assert_size(exchange(card, wake, 7), ==, 16);
    for(uint8_t level = 0x93; level <= 0x95; level += 2) {
        uint8_t select[7] = {level, 0x20};
        munit_assert_size(exchange(card, select, 16), ==, 40);
        select[1] = 0x70;
        memcpy(select + 2, reply, 5);
        DfcTypeAFrame frame;
        dfc_type_a_reply(&frame, select, 7, true);
        munit_assert_size(exchange(card, frame.data, 72), ==, 24);
    }
    static const uint8_t write[] = {0xA2, 0x05, 0xDE, 0xAD, 0xBE, 0xEF};
    DfcTypeAFrame frame;
    dfc_type_a_reply(&frame, write, sizeof(write), true);
    munit_assert_size(exchange(card, frame.data, 64), ==, 4);
    munit_assert_uint8(reply[0], ==, 0x0A);
    uint8_t out[64];
    size_t length;
    munit_assert_int32(
        dfc_ffi_mifare_export_image(card, out, sizeof(out), &length), ==, DFC_FFI_OK);
    munit_assert_memory_equal(4, out + 20, write + 2);
    dfc_ffi_mifare_free(card);
    return MUNIT_OK;
}

// The shared interface refuses what the engine behind it would take.
static MunitResult test_interface(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static uint8_t memory[2048];
    static DfcMifare card;
    DfcMfcConfig config = {
        .identity = {.uid_length = 4}, .type = DfcMfc2K, .memory = memory, .block_count = 128};
    munit_assert_false(dfc_mifare_init_classic(&card, &config));
    config.type = DfcMfc1K;
    munit_assert_false(dfc_mifare_init_classic(&card, &config));
    config.block_count = 64;
    munit_assert_true(dfc_mifare_init_classic(&card, &config));
    munit_assert_int(card.type, ==, DfcMifareClassic1K);
    munit_assert_false(dfc_mifare_init_classic(NULL, &config));
    munit_assert_false(dfc_mifare_init_classic(&card, NULL));
    munit_assert_false(dfc_mifare_init_ultralight(&card, NULL));
    munit_assert_false(dfc_mifare_init_plus(&card, NULL));
    // A card that never opened does nothing.
    card.type = DfcMifareTypeCount;
    DfcTypeAFrame wake = {.data = {0x52}, .bits = 7}, answer;
    dfc_mifare_exchange(&card, &wake, &answer);
    munit_assert_uint(answer.bits, ==, 0);
    dfc_mifare_field_off(&card);
    return MUNIT_OK;
}

#define TEST(path, function) {path, function, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}

static size_t read_example(const char* name, uint8_t* out, size_t capacity) {
    char path[128];
    snprintf(path, sizeof(path), "../examples/credentials/%s", name);
    FILE* file = fopen(path, "rb");
    munit_assert_not_null(file);
    size_t length = fread(out, 1, capacity, file);
    fclose(file);
    munit_assert_size(length, >, 0);
    return length;
}

// Either encoding loads the same card, which saves as the files it came from.
static MunitResult test_files(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        const char* name;
        uint32_t type;
        uint8_t card_type;
        bool clone;
    } examples[] = {
        {"v8-mini", DFC_FFI_MIFARE_MINI, 0x10, false},
        {"v8-classic-1k", DFC_FFI_MIFARE_CLASSIC_1K, 0x11, false},
        {"v8-classic-1k-clone", DFC_FFI_MIFARE_CLASSIC_1K, 0x11, true},
        {"v8-classic-4k-partial", DFC_FFI_MIFARE_CLASSIC_4K, 0x12, false},
        {"v8-ultralight", DFC_FFI_MIFARE_ULTRALIGHT, 0x20, false},
        {"v8-ultralight-c", DFC_FFI_MIFARE_ULTRALIGHT_C, 0x21, false},
        {"v8-ultralight-ev1", DFC_FFI_MIFARE_ULTRALIGHT_EV1, 0x22, false},
        {"v8-ultralight-aes", DFC_FFI_MIFARE_ULTRALIGHT_AES, 0x23, false},
        {"v8-plus", DFC_FFI_MIFARE_PLUS, 0x30, false},
        {"v8-ultimate-magic", DFC_FFI_MIFARE_GEN4, 0x40, true},
    };
    static uint8_t files[2][32768], out[32768];
    size_t lengths[2], length;
    char name[64];
    DfcFfiFileInfo info;
    DfcFfiError error;
    DfcFfiMifare* card;
    for(size_t i = 0; i < sizeof(examples) / sizeof(examples[0]); i++) {
        for(size_t text = 0; text < 2; text++) {
            snprintf(name, sizeof(name), "%s.%s", examples[i].name, text ? "dfc" : "dfcb");
            lengths[text] = read_example(name, files[text], sizeof(files[text]));
        }
        for(size_t text = 0; text < 2; text++) {
            munit_assert_int32(
                dfc_ffi_mifare_probe_file(files[text], lengths[text], &info), ==, DFC_FFI_OK);
            munit_assert_uint8(info.is_text, ==, text);
            munit_assert_uint8(info.version, ==, 8);
            munit_assert_uint8(info.card_type, ==, examples[i].card_type);
            const int32_t status =
                dfc_ffi_mifare_load(files[text], lengths[text], NULL, NULL, &card, &error);
            if(examples[i].clone && !CLONES) {
                munit_assert_int32(status, ==, DfcModelUnsupported);
                munit_assert_null(card);
                munit_assert_not_null(strstr(error.message, "this build leaves"));
                continue;
            }
            munit_assert_int32(status, ==, DFC_FFI_OK);
            uint32_t type = 99;
            munit_assert_int32(dfc_ffi_mifare_type(card, &type), ==, DFC_FFI_OK);
            munit_assert_uint32(type, ==, examples[i].type);
            munit_assert_int32(dfc_ffi_mifare_encode(card, NULL, 0, &length), ==, DFC_FFI_OK);
            munit_assert_size(length, ==, lengths[0]);
            munit_assert_int32(
                dfc_ffi_mifare_encode(card, out, length - 1, &length),
                ==,
                DFC_FFI_BUFFER_TOO_SMALL);
            munit_assert_int32(
                dfc_ffi_mifare_encode(card, out, sizeof(out), &length), ==, DFC_FFI_OK);
            munit_assert_memory_equal(length, out, files[0]);
            munit_assert_int32(dfc_ffi_mifare_write_text(card, NULL, 0, &length), ==, DFC_FFI_OK);
            munit_assert_size(length, ==, lengths[1]);
            munit_assert_int32(
                dfc_ffi_mifare_write_text(card, (char*)out, length - 1, &length),
                ==,
                DFC_FFI_BUFFER_TOO_SMALL);
            munit_assert_int32(
                dfc_ffi_mifare_write_text(card, (char*)out, length, &length), ==, DFC_FFI_OK);
            munit_assert_memory_equal(length, out, files[1]);
            dfc_ffi_mifare_free(card);

            if(text) {
                files[1][lengths[1] / 2] = '\n'; // Cuts a line in two
                munit_assert_int32(
                    dfc_ffi_mifare_load(files[text], lengths[text], NULL, NULL, &card, &error),
                    ==,
                    DfcModelMalformed);
                munit_assert_null(card);
                munit_assert_uint32(error.line, !=, 0);
            }
            munit_assert_int32(
                dfc_ffi_mifare_load(files[text], 20, NULL, NULL, &card, &error), !=, DFC_FFI_OK);
            munit_assert_null(card);
            munit_assert_char(error.message[0], !=, '\0');
        }
    }
    // A DESFire card is recognised, and left to its own loader.
    lengths[0] = read_example("v8-minimal.dfcb", files[0], sizeof(files[0]));
    munit_assert_int32(dfc_ffi_mifare_probe_file(files[0], lengths[0], &info), ==, DFC_FFI_OK);
    munit_assert_uint8(info.card_type, ==, 3);
    munit_assert_int32(
        dfc_ffi_mifare_load(files[0], lengths[0], NULL, NULL, &card, NULL),
        ==,
        DfcModelUnsupported);
    munit_assert_int32(
        dfc_ffi_mifare_load(NULL, 0, NULL, NULL, &card, &error), ==, DFC_FFI_INVALID_ARGUMENT);
    munit_assert_int32(dfc_ffi_mifare_probe_file(files[0], 3, &info), ==, DfcModelCapacity);
    munit_assert_int32(
        dfc_ffi_mifare_encode(NULL, NULL, 0, &length), ==, DFC_FFI_INVALID_ARGUMENT);
    return MUNIT_OK;
}

// Runs one operation of the reader against the card, all through the flat interface.
static int32_t
    run(DfcFfiMifareReader* reader, DfcFfiMifare* card, const DfcFfiMifareOperation* operation) {
    static uint8_t request[CAPACITY], request_parity[CAPACITY / 8];
    size_t request_bits = 0, reply_bits = 0;
    int32_t status = dfc_ffi_mifare_reader_begin(reader, operation);
    if(status != DFC_FFI_READER_OK) return status;
    // Another cannot begin meanwhile.
    munit_assert_int32(dfc_ffi_mifare_reader_begin(reader, operation), ==, DFC_FFI_READER_INVALID);
    while((status = dfc_ffi_mifare_reader_step(
               reader,
               reply,
               reply_parity,
               reply_bits,
               request,
               request_parity,
               sizeof(request),
               &request_bits)) == DFC_FFI_READER_PENDING)
        munit_assert_int32(
            dfc_ffi_mifare_exchange(
                card,
                request,
                request_parity,
                request_bits,
                reply,
                reply_parity,
                sizeof(reply),
                &reply_bits),
            ==,
            DFC_FFI_OK);
    munit_assert_size(request_bits, ==, 0);
    return status;
}

#define RUN(...) run(reader, card, &(DfcFfiMifareOperation){__VA_ARGS__})
#define OP(name) .operation = DFC_FFI_MIFARE_OP_##name

static void expect_result(const DfcFfiMifareReader* reader, const uint8_t* expected, size_t size) {
    uint8_t out[DFC_FFI_MIFARE_READER_DATA_MAX];
    size_t length = 0;
    munit_assert_int32(
        dfc_ffi_mifare_reader_result(reader, out, sizeof(out), &length), ==, DFC_FFI_OK);
    munit_assert_size(length, ==, size);
    munit_assert_memory_equal(size, out, expected);
    if(size)
        munit_assert_int32(
            dfc_ffi_mifare_reader_result(reader, out, size - 1, &length),
            ==,
            DFC_FFI_BUFFER_TOO_SMALL);
}

static const uint8_t reader_random[16] = {9, 8, 7, 6, 5, 4, 3, 2, 1};

static MunitResult test_reader(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    munit_assert_uint32(dfc_ffi_mifare_reader_types(), ==, dfc_ffi_mifare_types());
    for(size_t i = 0; i < SHAPES; i++) {
        const Shape* shape = &shapes[i];
        DfcFfiMifareOptions options = options_for(shape);
        DfcFfiMifare* card;
        DfcFfiMifareReader* reader;
        DfcFfiMifareIdentity identity;
        const uint32_t type = shape->type;
        const bool classic = type <= DFC_FFI_MIFARE_CLASSIC_4K || type == DFC_FFI_MIFARE_GEN4;
        uint8_t block[16];
        memset(block, 0x3C, sizeof(block));
        // A sector anyone with a key may use, and a password of zeros.
        memset(image + 48, 0xFF, 16);
        memcpy(image + 48 + 6, "\xFF\x07\x80\x69", 4);
        if(type == DFC_FFI_MIFARE_ULTRALIGHT_C || type == DFC_FFI_MIFARE_ULTRALIGHT_AES)
            memset(image, 0, sizeof(image));
        if(type == DFC_FFI_MIFARE_ULTRALIGHT_C) image[0x2A * 4] = 0x30;
        if(type == DFC_FFI_MIFARE_ULTRALIGHT_AES) image[0x29 * 4 + 3] = 0x3C;
        if(type == DFC_FFI_MIFARE_ULTRALIGHT) memset(image + 8, 0, 8);
        if(type == DFC_FFI_MIFARE_ULTRALIGHT_EV1) {
            memset(image, 0, sizeof(image));
            image[(shape->image_length == 80 ? 16 : 37) * 4 + 3] = 0xFF;
        }
        if(type == DFC_FFI_MIFARE_PLUS) {
            image[48 + 5] = 0x0F;
            memset(record + 2 + 5 * 16, 0x22, 16);
        }
        if(type == DFC_FFI_MIFARE_GEN4) {
            memset(record, 0, DFC_FFI_MIFARE_GEN4_RECORD_LENGTH);
            record[24] = 0x44;
            record[26] = 0x08;
            record[28] = 0xFF;
            image[4] = image[0] ^ image[1] ^ image[2] ^ image[3];
        }
        munit_assert_int32(dfc_ffi_mifare_create(&options, &card), ==, DFC_FFI_OK);
        munit_assert_int32(dfc_ffi_mifare_reader_new(type, &reader), ==, DFC_FFI_OK);
        munit_assert_int32(
            dfc_ffi_mifare_reader_identity(reader, &identity), ==, DFC_FFI_INVALID_ARGUMENT);
        munit_assert_int32(RUN(OP(READ), .count = 1), ==, DFC_FFI_READER_INVALID);
        munit_assert_int32(RUN(OP(SELECT)), ==, DFC_FFI_READER_OK);
        munit_assert_int32(dfc_ffi_mifare_reader_identity(reader, &identity), ==, DFC_FFI_OK);
        if(type != DFC_FFI_MIFARE_GEN4) {
            munit_assert_uint8(identity.uid_length, ==, shape->uid_length);
            munit_assert_memory_equal(identity.uid_length, identity.uid, options.uid);
        }
        expect_result(reader, identity.uid, identity.uid_length);

        if(classic) {
            static const uint8_t key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
            munit_assert_int32(
                RUN(OP(LOGIN),
                    .key = key,
                    .key_length = 6,
                    .random = reader_random,
                    .random_length = 4),
                ==,
                DFC_FFI_READER_OK);
            munit_assert_int32(
                RUN(OP(WRITE), .address = 1, .data = block, .data_length = 16),
                ==,
                DFC_FFI_READER_OK);
            munit_assert_int32(RUN(OP(READ), .address = 1, .count = 1), ==, DFC_FFI_READER_OK);
            expect_result(reader, block, 16);
            // No value in it, so the card refuses and drops out.
            munit_assert_int32(
                RUN(OP(INCREMENT), .address = 1, .amount = 1), ==, DFC_FFI_READER_CARD_ERROR);
            munit_assert_uint8(dfc_ffi_mifare_reader_refusal(reader), !=, 0xFF);
            munit_assert_int32(
                RUN(OP(READ), .address = 1, .count = 1), ==, DFC_FFI_READER_INVALID);
        } else if(type == DFC_FFI_MIFARE_PLUS) {
            uint8_t key[16];
            memset(key, 0x22, sizeof(key));
            munit_assert_int32(RUN(OP(ACTIVATE), .option = 8), ==, DFC_FFI_READER_OK);
            munit_assert_int32(
                RUN(OP(LOGIN),
                    .address = 0x4000,
                    .option = 1,
                    .key = key,
                    .key_length = 16,
                    .random = reader_random,
                    .random_length = 16),
                ==,
                DFC_FFI_READER_OK);
            munit_assert_int32(
                RUN(OP(WRITE), .address = 1, .data = block, .data_length = 16),
                ==,
                DFC_FFI_READER_OK);
            munit_assert_int32(RUN(OP(READ), .address = 1, .count = 1), ==, DFC_FFI_READER_OK);
            expect_result(reader, block, 16);
            // Anything else goes as a message. This is a command it does not have.
            munit_assert_int32(
                RUN(OP(MESSAGE), .data = block, .data_length = 1), ==, DFC_FFI_READER_OK);
            // A refusal ends the session but not ISO-DEP, which only DESELECT does.
            munit_assert_int32(
                RUN(OP(LOGIN),
                    .address = 0x4000,
                    .option = 1,
                    .key = reader_random,
                    .key_length = 16,
                    .random = reader_random,
                    .random_length = 16),
                !=,
                DFC_FFI_READER_OK);
            munit_assert_uint8(dfc_ffi_mifare_reader_refusal(reader), !=, 0);
            munit_assert_int32(RUN(OP(DESELECT)), ==, DFC_FFI_READER_OK);
            munit_assert_int32(RUN(OP(DESELECT)), ==, DFC_FFI_READER_INVALID);
        } else {
            uint8_t key[16] = {0};
            if(type == DFC_FFI_MIFARE_ULTRALIGHT_C || type == DFC_FFI_MIFARE_ULTRALIGHT_AES)
                munit_assert_int32(
                    RUN(OP(LOGIN),
                        .key = key,
                        .key_length = 16,
                        .random = reader_random,
                        .random_length = type == DFC_FFI_MIFARE_ULTRALIGHT_C ? 8 : 16),
                    ==,
                    DFC_FFI_READER_OK);
            munit_assert_int32(
                RUN(OP(WRITE), .address = 5, .data = block, .data_length = 4),
                ==,
                DFC_FFI_READER_OK);
            munit_assert_int32(RUN(OP(READ), .address = 5, .count = 4), ==, DFC_FFI_READER_OK);
            uint8_t pages[16];
            memcpy(pages, image + 20, sizeof(pages));
            memcpy(pages, block, 4);
            expect_result(reader, pages, sizeof(pages));
            const bool newer = type >= DFC_FFI_MIFARE_ULTRALIGHT_EV1;
            const int32_t only_newer = newer ? DFC_FFI_READER_OK : DFC_FFI_READER_UNSUPPORTED;
            munit_assert_int32(RUN(OP(FAST_READ), .address = 5, .count = 2), ==, only_newer);
            if(newer) expect_result(reader, pages, 8);
            munit_assert_int32(RUN(OP(VERSION)), ==, only_newer);
            if(newer) expect_result(reader, record, 8);
            munit_assert_int32(RUN(OP(RESTORE)), ==, DFC_FFI_READER_UNSUPPORTED);
        }
        if(type == DFC_FFI_MIFARE_GEN4) {
            uint8_t password[4] = {0}, forbidden[1] = {0};
            dfc_ffi_mifare_field_off(card);
            munit_assert_int32(RUN(OP(SELECT)), ==, DFC_FFI_READER_OK);
            munit_assert_int32(
                RUN(OP(SETTINGS),
                    .address = 0xF1,
                    .key = password,
                    .key_length = 4,
                    .data = forbidden,
                    .data_length = 0),
                ==,
                DFC_FFI_READER_INVALID);
            munit_assert_int32(
                RUN(OP(SETTINGS), .address = 0xCC, .key = password, .key_length = 4),
                ==,
                DFC_FFI_READER_OK);
        } else {
            munit_assert_int32(RUN(OP(SETTINGS), .address = 0xCC), !=, DFC_FFI_READER_OK);
        }
        // The radio failed on the way.
        dfc_ffi_mifare_field_off(card);
        munit_assert_int32(RUN(OP(SELECT)), ==, DFC_FFI_READER_OK);
        dfc_ffi_mifare_reader_abort(reader);
        munit_assert_int32(dfc_ffi_mifare_reader_identity(reader, &identity), ==, DFC_FFI_OK);
        munit_assert_int32(
            dfc_ffi_mifare_reader_begin(reader, &(DfcFfiMifareOperation){OP(HALT)}),
            ==,
            DFC_FFI_READER_OK);
        dfc_ffi_mifare_reader_abort(reader);
        munit_assert_int32(RUN(OP(HALT)), ==, DFC_FFI_READER_INVALID);

        // A radio that selects cards itself.
        dfc_ffi_mifare_field_off(card);
        munit_assert_int32(
            RUN(OP(SELECT), .data = identity.uid, .data_length = identity.uid_length),
            ==,
            DFC_FFI_READER_OK);
        munit_assert_int32(
            dfc_ffi_mifare_reader_assume_selected(reader, &identity), ==, DFC_FFI_OK);
        munit_assert_int32(RUN(OP(HALT)), ==, DFC_FFI_READER_OK);
        munit_assert_int32(RUN(OP(HALT)), ==, DFC_FFI_READER_INVALID);
        munit_assert_int32(RUN(OP(SELECT)), ==, DFC_FFI_READER_CARD_ERROR);
        munit_assert_int32(RUN(OP(SELECT), .option = 1), ==, DFC_FFI_READER_OK);
        dfc_ffi_mifare_reader_free(reader);
        dfc_ffi_mifare_free(card);
    }
    DfcFfiMifareReader* reader = (DfcFfiMifareReader*)1;
    munit_assert_int32(dfc_ffi_mifare_reader_new(99, &reader), ==, DFC_FFI_INVALID_ARGUMENT);
    munit_assert_null(reader);
    dfc_ffi_mifare_reader_free(NULL);
    dfc_ffi_mifare_reader_abort(NULL);
    munit_assert_size(dfc_ffi_mifare_frame_capacity(), >, 0);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    TEST("/reader", test_reader),
    {"/files", test_files, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    TEST("/types", test_types),
    TEST("/every-shape", test_every_shape),
    TEST("/bad-options", test_bad_options),
    TEST("/exchange", test_exchange),
    TEST("/write-is-exported", test_write_is_exported),
    TEST("/interface", test_interface),
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/ffi-mifare", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
