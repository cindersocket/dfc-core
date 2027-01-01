// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
//
// Telling what a credential file holds, and carrying what a newer one adds.

#include "munit/munit.h"

#include "dfc_credential.h"
#include "dfc_der.h"
#include "dfc_file.h"
#include "dfc_text.h"
#include "dfc_tlv.h"

#include <stdio.h>
#include <string.h>

static uint8_t file[DFC_TEXT_MAX_SIZE];
static uint8_t binary[DFC_DER_MAX_SIZE];
static char text[DFC_TEXT_MAX_SIZE];
static DfcCredential credential;

static size_t load(const char* name) {
    char path[128];
    snprintf(path, sizeof(path), "../examples/credentials/%s", name);
    FILE* f = fopen(path, "rb");
    munit_assert_not_null(f);
    size_t length = fread(file, 1, sizeof(file), f);
    fclose(f);
    munit_assert_size(length, >, 0);
    return length;
}

static DfcModelStatus probe_text(const char* head, DfcFileInfo* info) {
    return dfc_file_probe((const uint8_t*)head, strlen(head), info);
}

// Every shorter start asks for more, and more of the file changes nothing.
static MunitResult test_prefixes(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        const char* name;
        uint8_t version;
    } files[] = {
        {"v7-minimal.dfcb", 7},
        {"v7-minimal.dfc", 7},
        {"v7-maximal.dfcb", 7},
        {"v8-minimal.dfcb", 8},
        {"v8-minimal.dfc", 8},
        {"v8-maximal.dfcb", 8},
        {"v8-maximal.dfc", 8},
    };
    for(size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        size_t length = load(files[i].name);
        bool is_text = files[i].name[strlen(files[i].name) - 1] == 'c';
        bool known = false;
        for(size_t n = 0; n <= length; n++) {
            DfcFileInfo info;
            DfcModelStatus status = dfc_file_probe(file, n, &info);
            if(status == DfcModelCapacity) {
                munit_assert_false(known);
                continue;
            }
            munit_assert_int(status, ==, DfcModelOk);
            if(!known && !is_text) munit_assert_size(n, <=, DFC_FILE_PROBE_BINARY_SIZE);
            known = true;
            munit_assert_int(info.text, ==, is_text);
            munit_assert_uint8(info.version, ==, files[i].version);
            munit_assert_uint8(info.card_type, ==, DfcCardDesfireEv3);
        }
        munit_assert_true(known);
    }
    return MUNIT_OK;
}

static MunitResult test_types(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcFileInfo info;
    size_t named = 0;
    for(unsigned type = 0; type < 0x80; type++) {
        const char* name = dfc_card_type_name((uint8_t)type);
        uint8_t head[] = {0x60, 0x82, 0x10, 0x00, 0x80, 1, 8, 0xA1, 0x82, 0x08, 0x00, 0x80, 1, 0};
        head[13] = (uint8_t)type;
        munit_assert_int(
            dfc_file_probe(head, sizeof(head), &info),
            ==,
            name ? DfcModelOk : DfcModelUnsupported);
        munit_assert_uint8(info.version, ==, 8);
        munit_assert_uint8(info.card_type, ==, type);
        // The same in version 7, which had DESFire only.
        head[6] = 7;
        munit_assert_int(
            dfc_file_probe(head, sizeof(head), &info),
            ==,
            dfc_card_type_is_desfire((uint8_t)type) ? DfcModelOk : DfcModelMalformed);
        if(!name || dfc_card_type_is_desfire((uint8_t)type)) continue;
        named++;
        char line[96];
        snprintf(
            line, sizeof(line), "Filetype: DFC Credential\nVersion: 8\nCard Type: %s\n", name);
        munit_assert_int(probe_text(line, &info), ==, DfcModelOk);
        munit_assert_uint8(info.card_type, ==, type);
    }
    munit_assert_size(named, ==, 9);
    return MUNIT_OK;
}

static MunitResult test_text_heads(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        const char* head;
        DfcModelStatus status;
        uint8_t version, type;
    } cases[] = {
        {"# A comment\n\nFiletype: DFC Credential\n# x\nVersion: 8\nCard Generation: EV1\n",
         DfcModelOk,
         8,
         DfcCardDesfireEv1},
        {"# A comment that has not ended", DfcModelCapacity, 0, 0},
        {"Filetype: DFC Cred", DfcModelCapacity, 0, 0},
        {"Filetype: Flipper NFC device\n", DfcModelMalformed, 0, 0},
        {"F", DfcModelCapacity, 0, 0},
        {"PK\003\004", DfcModelMalformed, 0, 0},
        {"Filetype: DFC Credential\r\n", DfcModelMalformed, 0, 0},
        {"Filetype: DFC Credential\nCard Type: MIFARE Mini\n", DfcModelMalformed, 0, 0},
        {"Filetype: DFC Credential\nVersion: 08\n", DfcModelMalformed, 0, 0},
        {"Filetype: DFC Credential\nVersion: x\n", DfcModelMalformed, 0, 0},
        {"Filetype: DFC Credential\nVersion: 3\nCard Generation: EV1\n",
         DfcModelUnsupported,
         3,
         DfcCardDesfireEv1},
        {"Filetype: DFC Credential\nVersion: 9\nCard Type: MIFARE Mini\n",
         DfcModelUnsupported,
         9,
         DfcCardMini},
        {"Filetype: DFC Credential\nVersion: 9\n", DfcModelUnsupported, 9, 0},
        {"Filetype: DFC Credential\nVersion: 999\n", DfcModelUnsupported, 255, 0},
        {"Filetype: DFC Credential\nVersion: 8\nCard Type: MIFARE Something\n",
         DfcModelUnsupported,
         8,
         0},
        {"Filetype: DFC Credential\nVersion: 8\nCard Generation: EV4\n", DfcModelMalformed, 8, 0},
        {"Filetype: DFC Credential\nVersion: 8\nUID: 01 02 03 04\n", DfcModelMalformed, 8, 0},
        {"Filetype: DFC Credential\nVersion: 7\nCard Type: MIFARE Mini\n",
         DfcModelMalformed,
         7,
         DfcCardMini},
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        DfcFileInfo info;
        munit_logf(MUNIT_LOG_INFO, "case %zu", i);
        munit_assert_int(probe_text(cases[i].head, &info), ==, cases[i].status);
        munit_assert_true(info.text);
        munit_assert_uint8(info.version, ==, cases[i].version);
        munit_assert_uint8(info.card_type, ==, cases[i].type);
    }
    return MUNIT_OK;
}

static MunitResult test_binary_heads(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcFileInfo info;
    munit_assert_int(dfc_file_probe(NULL, 0, &info), ==, DfcModelCapacity);
    munit_assert_int(dfc_file_probe(file, 1, NULL), ==, DfcModelMalformed);
    // Version 9 moved the type, or did not.
    const uint8_t moved[] = {0x60, 6, 0x80, 1, 9, 0x82, 1, 0};
    munit_assert_int(dfc_file_probe(moved, sizeof(moved), &info), ==, DfcModelUnsupported);
    munit_assert_uint8(info.version, ==, 9);
    munit_assert_uint8(info.card_type, ==, 0);
    const uint8_t kept[] = {0x60, 8, 0x80, 1, 9, 0xA1, 3, 0x80, 1, 0x11};
    munit_assert_int(dfc_file_probe(kept, sizeof(kept), &info), ==, DfcModelUnsupported);
    munit_assert_uint8(info.card_type, ==, DfcCardClassic1K);

    static const uint8_t bad[][10] = {
        {0x60, 0x80, 0x80, 1, 8, 0xA1, 3, 0x80, 1, 3}, // Indefinite length
        {0x60, 0x81, 0x08, 0x80, 1, 8, 0xA1, 3, 0x80, 1}, // Length not minimal
        {0x60, 8, 0x81, 1, 8, 0xA1, 3, 0x80, 1, 3},
        {0x60, 8, 0x80, 2, 0, 8, 0xA1, 3, 0x80, 1},
        {0x60, 8, 0x80, 1, 0x88, 0xA1, 3, 0x80, 1, 3}, // Negative
        {0x60, 8, 0x80, 1, 8, 0xA2, 3, 0x80, 1, 3},
        {0x60, 8, 0x80, 1, 8, 0xA1, 3, 0x81, 1, 3},
    };
    for(size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        munit_logf(MUNIT_LOG_INFO, "case %zu", i);
        munit_assert_int(dfc_file_probe(bad[i], sizeof(bad[i]), &info), ==, DfcModelMalformed);
    }
    return MUNIT_OK;
}

// ------------------------------------------------------------- extensions ---

// Puts `extra` at the end of the root component of v8-minimal, in `file`.
static size_t extend(const uint8_t* extra, size_t extra_length) {
    static uint8_t body[DFC_DER_MAX_SIZE];
    size_t length = load("v8-minimal.dfcb");
    munit_assert_size(file[1], ==, length - 2);
    memcpy(body, file + 2, length - 2);
    memcpy(body + length - 2, extra, extra_length);
    length += extra_length - 2;
    size_t header = 2;
    if(length < 128) {
        file[1] = (uint8_t)length;
    } else if(length < 256) {
        file[1] = 0x81;
        file[2] = (uint8_t)length;
        header = 3;
    } else {
        file[1] = 0x82;
        file[2] = (uint8_t)(length >> 8);
        file[3] = (uint8_t)length;
        header = 4;
    }
    memcpy(file + header, body, length);
    return header + length;
}

static MunitResult test_extensions_survive(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static uint8_t extra[DFC_EXTENSION_MAX];
    static uint8_t want[DFC_DER_MAX_SIZE];
    static const uint8_t first[] = {0xC0, 0, 0xC1, 2, 0xAB, 0xCD, 0xE0, 3, 0x80, 1, 5};
    static const size_t lengths[] = {32, 33, 64, 200, 256, 257, 288, DFC_EXTENSION_MAX};
    for(size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        memset(extra, 0x5A, sizeof(extra));
        memcpy(extra, first, sizeof(first));
        size_t left = lengths[i] - sizeof(first);
        size_t header = left - 2 < 128 ? 2 : left - 3 < 256 ? 3 : 4;
        extra[sizeof(first)] = 0xFE;
        left -= header;
        uint8_t* at = extra + sizeof(first) + 1;
        if(header == 3) *at++ = 0x81;
        if(header == 4) {
            *at++ = 0x82;
            *at++ = (uint8_t)(left >> 8);
        }
        *at = (uint8_t)left;

        size_t length = extend(extra, lengths[i]);
        memcpy(want, file, length);
        munit_assert_int(dfc_credential_load(&credential, want, length, NULL), ==, DfcTextOk);
        munit_assert_size(credential.extensions.length, ==, lengths[i]);
        size_t written = 0;
        munit_assert_int(dfc_text_write(&credential, text, sizeof(text), &written), ==, DfcTextOk);
        munit_assert_not_null(
            strstr(text, "\nExtension Data 00: C0 00 C1 02 AB CD E0 03 80 01 05"));
        DfcTextError detail = {0};
        DfcTextStatus status = dfc_text_parse(&credential, text, written, &detail);
        munit_logf(MUNIT_LOG_INFO, "line %zu: %s", detail.line, detail.message);
        munit_assert_int(status, ==, DfcTextOk);
        munit_assert_int(
            dfc_der_encode(&credential, binary, sizeof(binary), &written), ==, DfcDerOk);
        munit_assert_size(written, ==, length);
        munit_assert_memory_equal(length, binary, want);
    }
    return MUNIT_OK;
}

static MunitResult test_bad_extensions(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static uint8_t extra[DFC_EXTENSION_MAX + 1];
    static const uint8_t bad[][6] = {
        {0xC1, 0, 0xC0, 0, 0xC2, 0}, // Out of order
        {0xC0, 0, 0xC0, 0, 0xC2, 0}, // Twice
        {0xC0, 0, 0xDF, 0x21, 1, 0}, // A tag of two octets
        {0xC0, 0, 0xFF, 0x21, 1, 0},
        {0xC0, 0, 0xC1, 0x81, 1, 0}, // Length not minimal
        {0xC0, 0, 0xC1, 0x80, 0, 0}, // Indefinite length
        {0xC0, 0, 0xC1, 3, 0, 0}, // Cut short
        {0xC0, 3, 0, 0, 0, 0xC1},
        {0xC0, 2, 0, 0, 0xA4, 0}, // A known kind of field after them
        {0x84, 0, 0xC0, 2, 0, 0}, // A required field this version does not have
    };
    extra[0] = 0xC0;
    for(size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        munit_logf(MUNIT_LOG_INFO, "case %zu", i);
        munit_assert_int(
            dfc_der_decode(&credential, file, extend(bad[i], sizeof(bad[0]))),
            ==,
            DfcDerMalformed);
    }
    // One octet over the limit.
    size_t body = sizeof(extra) - 4;
    extra[1] = 0x82;
    extra[2] = (uint8_t)(body >> 8);
    extra[3] = (uint8_t)body;
    munit_assert_int(
        dfc_der_decode(&credential, file, extend(extra, sizeof(extra))), ==, DfcDerMalformed);
    // Version 7 had no extensions.
    extra[1] = 0x81;
    extra[2] = 0xF0;
    size_t length = extend(extra, 0xF0 + 3);
    munit_assert_int(dfc_der_decode(&credential, file, length), ==, DfcDerOk);
    file[6] = 7;
    munit_assert_int(dfc_der_decode(&credential, file, length), ==, DfcDerMalformed);
    // Neither codec writes a model with broken ones.
    munit_assert_int(dfc_der_decode(&credential, file, load("v8-minimal.dfcb")), ==, DfcDerOk);
    credential.extensions.length = 1;
    credential.extensions.data[0] = 0xC0;
    size_t written;
    munit_assert_int(
        dfc_der_encode(&credential, binary, sizeof(binary), &written), ==, DfcDerMalformed);
    munit_assert_int(
        dfc_text_write(&credential, text, sizeof(text), &written), ==, DfcTextMalformed);
    return MUNIT_OK;
}

static MunitResult test_bad_extension_text(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        const char* rows;
        DfcTextStatus status;
    } cases[] = {
        {"Extension Data 00: C0 01 07\n", DfcTextOk},
        {"Extension Data 00: C0 01\n", DfcTextMalformed},
        {"Extension Data 00: 80 01 07\n", DfcTextMalformed},
        {"Extension Data 01: C0 01 07\n", DfcTextMalformed},
        // A short row is the last one.
        {"Extension Data 00: C0 01\nExtension Data 01: 07\n", DfcTextMalformed},
        {"Extension Data 00: C0 01 07\nExtension Data 00: C1 00\n", DfcTextMalformed},
        {"Extension Data 00: C0 1F 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
         "00 00 00 00 00 00 00 00 00 00\n",
         DfcTextMalformed},
        {"Something New: 1\n", DfcTextMalformed},
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t length = load("v8-minimal.dfc");
        strcpy((char*)file + length, cases[i].rows);
        munit_logf(MUNIT_LOG_INFO, "case %zu", i);
        munit_assert_int(
            dfc_text_parse(&credential, (char*)file, strlen((char*)file), NULL),
            ==,
            cases[i].status);
    }
    return MUNIT_OK;
}

// The DESFire codecs name another card as unsupported, not as damage.
static MunitResult test_other_cards(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    const uint8_t classic[] = {0x60, 8, 0x80, 1, 8, 0xA1, 3, 0x80, 1, 0x11};
    munit_assert_int(dfc_der_decode(&credential, classic, sizeof(classic)), ==, DfcDerUnsupported);
    static const char mini[] =
        "Filetype: DFC Credential\nVersion: 8\nCard Type: MIFARE Mini\nUID: 01 02 03 04\n";
    DfcTextError detail = {0};
    munit_assert_int(
        dfc_text_parse(&credential, mini, sizeof(mini) - 1, &detail), ==, DfcTextUnsupported);
    munit_assert_size(detail.line, ==, 3);
    // A later version may hold anything.
    const uint8_t later[] = {0x60, 5, 0x80, 1, 9, 0xBE, 0};
    munit_assert_int(dfc_der_decode(&credential, later, sizeof(later)), ==, DfcDerUnsupported);
    return MUNIT_OK;
}

#define TEST(name, function) {name, function, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}

// The largest file allowed, and the first that is not.
static MunitResult test_size_limits(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static uint8_t big[DFC_DER_MAX_SIZE + 1] = {DFC_DER_CREDENTIAL_TAG, 0x82, 0xFF, 0xFB};
    munit_assert_size(dfc_der_length(big, sizeof(big)), ==, DFC_DER_MAX_SIZE);
    big[3]++;
    munit_assert_size(dfc_der_length(big, sizeof(big)), ==, 0);
    DfcFileInfo info;
    munit_assert_int(dfc_file_probe(big, 0, &info), ==, DfcModelCapacity);
    munit_assert_int(dfc_file_probe(NULL, 1, &info), ==, DfcModelCapacity);
    return MUNIT_OK;
}

static MunitResult test_integers(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const struct {
        uint8_t field[11];
        bool valid;
        int64_t value;
    } cases[] = {
        {{0x80, 1, 0x80}, true, -128},
        {{0x80, 8, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, true, INT64_MAX},
        {{0x80, 8, 0x80, 0, 0, 0, 0, 0, 0, 0}, true, INT64_MIN},
        {{0x80, 9, 0x01, 0, 0, 0, 0, 0, 0, 0, 0}, false, 0},
        {{0x80, 0}, false, 0},
        {{0x80, 2, 0x00, 0x7F}, false, 0},
        {{0x80, 2, 0x00, 0x80}, true, 128},
        {{0x80, 2, 0xFF, 0x80}, false, 0},
        {{0x80, 2, 0xFF, 0x7F}, true, -129},
    };
    for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int64_t value = 0;
        munit_assert_int(dfc_tlv_get_int(cases[i].field, &value), ==, cases[i].valid);
        munit_assert_int64(value, ==, cases[i].value);
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    TEST("/size-limits", test_size_limits),
    TEST("/integers", test_integers),
    TEST("/prefixes", test_prefixes),
    TEST("/types", test_types),
    TEST("/text-heads", test_text_heads),
    TEST("/binary-heads", test_binary_heads),
    TEST("/extensions-survive", test_extensions_survive),
    TEST("/bad-extensions", test_bad_extensions),
    TEST("/bad-extension-text", test_bad_extension_text),
    TEST("/other-cards", test_other_cards),
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/dfc-file", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
