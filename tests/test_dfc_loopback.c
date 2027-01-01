/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The loopback lines against real cards, with a host that keeps them in memory.
 */
#include <munit.h>

#include <stdio.h>
#include <string.h>

#include "dfc_loopback_card.h"

#define VECTORS  "../examples/credentials/"
#define FILE_MAX 65536

typedef struct {
    DfcLoopback loopback;
    DfcLoopbackCard* card;
    char out[32768];
    size_t length;
    uint32_t clock;
    uint8_t buffer[FILE_MAX];
    bool held;
    uint8_t response[DFC_LOOPBACK_RESPONSE_MAX];
} Host;

static void host_write(void* context, const char* text, size_t length) {
    Host* host = context;
    munit_assert_size(host->length + length, <, sizeof(host->out));
    memcpy(host->out + host->length, text, length);
    host->length += length;
    host->out[host->length] = '\0';
}

static uint32_t host_microseconds(void* context) {
    Host* host = context;
    return host->clock += 7;
}

static void* host_card(void* context, const DfcLoopbackCardOps** ops) {
    Host* host = context;
    *ops = &dfc_loopback_card_ops;
    return host->card;
}

static DfcLoopbackStatus host_close(void* context) {
    Host* host = context;
    if(!host->card) return DfcLoopbackNoCard;
    dfc_loopback_card_free(host->card);
    host->card = NULL;
    return DfcLoopbackOk;
}

static DfcLoopbackStatus host_install(void* context, const uint8_t* dfcb, size_t length) {
    Host* host = context;
    DfcLoopbackCard* card = NULL;
    DfcLoopbackStatus status = dfc_loopback_card_open(dfcb, length, &card);
    if(status != DfcLoopbackOk) return status;
    host_close(host);
    host->card = card;
    return DfcLoopbackOk;
}

static uint8_t* host_buffer_get(void* context, size_t size) {
    Host* host = context;
    munit_assert_false(host->held);
    if(size > sizeof(host->buffer)) return NULL;
    host->held = true;
    return host->buffer;
}

static void host_buffer_release(void* context) {
    Host* host = context;
    // The line part wipes what it gives back.
    for(size_t i = 0; i < sizeof(host->buffer); i++)
        munit_assert_uint8(host->buffer[i], ==, 0);
    host->held = false;
}

static const DfcLoopbackHost operations = {
    .write = host_write,
    .microseconds = host_microseconds,
    .card = host_card,
    .install = host_install,
    .close = host_close,
    .buffer_get = host_buffer_get,
    .buffer_release = host_buffer_release,
};

static Host* host_start(void) {
    static Host host;
    memset(&host, 0, sizeof(host));
    dfc_loopback_init(&host.loopback, &operations, &host, host.response, sizeof(host.response));
    return &host;
}

static void host_stop(Host* host) {
    dfc_loopback_end(&host->loopback);
    host_close(host);
}

// Runs one line and returns everything it wrote.
static const char* run(Host* host, const char* text) {
    static char line[1024];
    munit_assert_size(strlen(text), <, sizeof(line));
    strcpy(line, text);
    host->length = 0;
    host->out[0] = '\0';
    dfc_loopback_line(&host->loopback, line);
    // The line may have held keys.
    for(size_t i = 0; i < strlen(text); i++)
        munit_assert_char(line[i], ==, '\0');
    return host->out;
}

#define assert_answer(host, line, expected) munit_assert_string_equal(run(host, line), expected)
#define assert_starts(host, line, prefix) \
    munit_assert_memory_equal(strlen(prefix), run(host, line), prefix)
#define assert_contains(host, line, part) munit_assert_ptr_not_null(strstr(run(host, line), part))

static uint32_t crc32_of(const uint8_t* data, size_t length) {
    uint32_t crc = 0xFFFFFFFF;
    for(size_t i = 0; i < length; i++) {
        crc ^= data[i];
        for(int bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1)));
    }
    return ~crc;
}

static size_t read_vector(const char* name, uint8_t* out, size_t capacity) {
    char path[256];
    snprintf(path, sizeof(path), VECTORS "%s", name);
    FILE* file = fopen(path, "rb");
    munit_assert_ptr_not_null(file);
    size_t length = fread(out, 1, capacity, file);
    munit_assert_int(fclose(file), ==, 0);
    munit_assert_size(length, >, 0);
    return length;
}

static const char* send(Host* host, const uint8_t* file, size_t length) {
    char line[600];
    snprintf(line, sizeof(line), "put %zu %08X", length, (unsigned)crc32_of(file, length));
    assert_starts(host, line, "OK");
    for(size_t offset = 0; offset < length; offset += 128) {
        size_t chunk = length - offset < 128 ? length - offset : 128;
        int written = snprintf(line, sizeof(line), "data %zu ", offset);
        munit_assert_int(written, >, 0);
        munit_assert_size((size_t)written, <, sizeof(line));
        size_t used = (size_t)written;
        for(size_t i = 0; i < chunk; i++) {
            int hex_written = snprintf(line + used, sizeof(line) - used, "%02X", file[offset + i]);
            munit_assert_int(hex_written, ==, 2);
            munit_assert_size((size_t)hex_written, <, sizeof(line) - used);
            used += (size_t)hex_written;
        }
        const char* answer = run(host, line);
        if(offset + chunk == length) return answer;
        munit_assert_memory_equal(7, answer, "OK got=");
    }
    return "";
}

static void install(Host* host, const char* name) {
    static uint8_t file[FILE_MAX];
    size_t length = read_vector(name, file, sizeof(file));
    munit_assert_memory_equal(8, send(host, file, length), "OK type=");
}

static MunitResult refusals(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Host* host = host_start();
    assert_answer(host, "", "ERR usage\n");
    assert_answer(host, "   ", "ERR usage\n");
    assert_answer(host, "bogus", "ERR usage\n");
    assert_answer(host, "apdu 9060000000", "ERR nocard\n");
    assert_answer(host, "info", "ERR nocard\n");
    assert_answer(host, "close", "ERR nocard\n");
    assert_answer(host, "apdu 90600", "ERR hex\n");
    assert_answer(host, "apdu 90xx", "ERR hex\n");
    // The host of this test gives no files, names or blank cards.
    assert_answer(host, "open /nothing", "ERR unsupported\n");
    assert_answer(host, "blank mini", "ERR unsupported\n");
    assert_answer(host, "types", "ERR unsupported\n");
    assert_answer(host, "data 0 00", "ERR state\n");
    assert_answer(host, "put 0 00000000", "ERR length\n");
    assert_answer(host, "put 99999999 00000000", "ERR length\n");
    assert_answer(host, "put 4 xyz", "ERR hex\n");
    host_stop(host);
    return MUNIT_OK;
}

static MunitResult upload_checks(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Host* host = host_start();
    assert_starts(host, "put 2 00000000", "OK");
    assert_answer(host, "data 1 00", "ERR state\n");
    assert_starts(host, "put 2 00000000", "OK");
    assert_answer(host, "data 0 000000", "ERR length\n");
    assert_starts(host, "put 2 00000000", "OK");
    assert_answer(host, "data 0 0000", "ERR crc\n");
    // A CRC that matches still has to be a card.
    static const uint8_t junk[] = {1, 2, 3, 4};
    munit_assert_string_equal(send(host, junk, sizeof(junk)), "ERR format\n");
    // An abandoned upload gives its buffer back.
    assert_starts(host, "put 8 00000000", "OK");
    dfc_loopback_end(&host->loopback);
    munit_assert_false(host->held);
    host_stop(host);
    return MUNIT_OK;
}

static MunitResult desfire(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Host* host = host_start();
    install(host, "v8-minimal.dfcb");
    assert_contains(host, "info", "type=desfire-ev");
    assert_contains(host, "select", " ats=");
    assert_contains(host, "select norats", " ats=");
    // Over APDUs, more than one frame to an answer.
    assert_contains(host, "select", "sak=20");
    assert_starts(host, "apdu 9060000000", "OK rx=");
    assert_contains(host, "apdu 90AF000000", "91AF us=");
    assert_contains(host, "apdu 90AF000000", "9100 us=7");
    // Natively, and as a frame with its block number.
    assert_contains(host, "native 60", "rx=AF");
    assert_contains(host, "select", "uid=");
    assert_starts(host, "frame 0200", "OK rx=02");
    assert_answer(host, "frame 02/7", "ERR unsupported\n");

    assert_starts(host, "field off", "OK");
    assert_answer(host, "apdu 9060000000", "ERR state\n");
    assert_answer(host, "select", "ERR state\n");
    assert_starts(host, "field on", "OK");
    assert_starts(host, "apdu 9060000000", "OK rx=");
    assert_answer(host, "field sideways", "ERR usage\n");
    assert_starts(host, "advance 5", "OK");
    assert_answer(host, "advance 4294967296", "ERR usage\n");

    // The dump is the card, and installs again.
    static uint8_t dump[FILE_MAX];
    size_t length = 0;
    const char* out = run(host, "dump");
    while(strncmp(out, "data ", 5) == 0) {
        size_t offset = 0;
        int used = 0;
        munit_assert_int(sscanf(out, "data %zu %n", &offset, &used), ==, 1);
        munit_assert_size(offset, ==, length);
        unsigned value = 0;
        for(out += used; *out != '\n'; out += 2) {
            munit_assert_int(sscanf(out, "%2x", &value), ==, 1);
            dump[length++] = (uint8_t)value;
        }
        out++;
    }
    char end[64];
    snprintf(
        end, sizeof(end), "OK len=%zu crc32=%08X\n", length, (unsigned)crc32_of(dump, length));
    munit_assert_string_equal(out, end);
    munit_assert_memory_equal(8, send(host, dump, length), "OK type=");

    assert_starts(host, "close", "OK");
    assert_answer(host, "info", "ERR nocard\n");
    host_stop(host);
    return MUNIT_OK;
}

static MunitResult mifare(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Host* host = host_start();
    install(host, "v8-classic-1k.dfcb");
    assert_contains(host, "info", "type=classic-1k");
    assert_contains(host, "select", "sak=08");
    assert_answer(host, "apdu 9060000000", "ERR unsupported\n");
    assert_answer(host, "native 60", "ERR unsupported\n");
    // A read without a login is answered with a refusal or not at all.
    assert_starts(host, "frame 300002A8", "OK rx=");
    assert_contains(host, "frame 26/7", "rx=");
    assert_answer(host, "frame 26/9", "ERR length\n");
    assert_answer(host, "frame 26 parity=zz", "ERR hex\n");

    install(host, "v8-ultralight.dfcb");
    assert_contains(host, "info", "type=ultralight");
    assert_contains(host, "select", "atqa=4400");
    assert_contains(host, "frame 300002A8", "rx=");
    assert_contains(host, "info", "dirty=0");
    assert_starts(host, "frame A20401020304D2B8", "OK rx=");
    host_stop(host);
    return MUNIT_OK;
}

static MunitResult scripted_random(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Host* host = host_start();
    assert_answer(host, "random AA", "ERR nocard\n");
    install(host, "v8-minimal.dfcb");
    uint8_t out[4] = {0};
    bool ok = false;
    munit_assert_false(dfc_loopback_random_take(out, sizeof(out), &ok));
    assert_starts(host, "random 01020304", "OK");
    munit_assert_true(dfc_loopback_random_take(out, sizeof(out), &ok));
    munit_assert_true(ok);
    static const uint8_t expected[] = {1, 2, 3, 4};
    munit_assert_memory_equal(sizeof(expected), out, expected);
    // Nothing left: a failure, as a replay expects, and not the port's source.
    munit_assert_true(dfc_loopback_random_take(out, 1, &ok));
    munit_assert_false(ok);
    assert_starts(host, "random off", "OK");
    munit_assert_false(dfc_loopback_random_take(out, 1, &ok));
    assert_starts(host, "random clear", "OK");
    munit_assert_true(dfc_loopback_random_take(out, 1, &ok));
    munit_assert_false(ok);
    // Closing the card ends the script.
    assert_starts(host, "close", "OK");
    munit_assert_false(dfc_loopback_random_take(out, 1, &ok));
    host_stop(host);
    return MUNIT_OK;
}

static MunitResult transient_response_guards_upload(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    Host* host = host_start();
    dfc_loopback_init(&host->loopback, &operations, host, NULL, DFC_LOOPBACK_RESPONSE_MAX);
    install(host, "v8-minimal.dfcb");
    assert_starts(host, "select", "OK");
    // Transient borrow succeeds and wipes host->buffer before release.
    assert_starts(host, "apdu 9060000000", "OK rx=");
    munit_assert_false(host->held);
    // Starting an upload holds the shared transfer buffer; exchange must refuse
    // instead of colliding with the in-flight upload.
    assert_starts(host, "put 4 00000000", "OK");
    munit_assert_true(host->held);
    assert_answer(host, "apdu 9060000000", "ERR state\n");
    assert_answer(host, "native 60", "ERR state\n");
    munit_assert_true(host->held);
    host_stop(host);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/refusals", refusals, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/upload", upload_checks, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/desfire", desfire, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/mifare", mifare, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/random", scripted_random, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/transient-response-guards-upload",
     transient_response_guards_upload,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/loopback", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
