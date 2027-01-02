// libFuzzer target for the loopback line parser. The input is a list of lines,
// run against a host whose card accepts everything, so that sanitizers check the
// parser and the formatter alone.

#include "dfc_loopback_line.h"

#include <stdlib.h>
#include <string.h>

static uint8_t* buffer;
static int card;

static void write_out(void* context, const char* text, size_t length) {
    (void)context;
    // Reading every octet lets the address sanitizer see a bad length.
    static volatile size_t sum;
    for(size_t i = 0; i < length; i++)
        sum += (uint8_t)text[i];
}

static DfcLoopbackStatus info(void* context, DfcLoopbackInfo* out) {
    (void)context;
    *out = (DfcLoopbackInfo){.type = "fuzz", .uid_length = 7, .ats_length = 6};
    return DfcLoopbackOk;
}

static DfcLoopbackStatus echo(const uint8_t* data, size_t bits, DfcLoopbackReply* reply) {
    size_t octets = (bits + 7) / 8;
    if(octets > reply->capacity) return DfcLoopbackLength;
    memcpy(reply->data, data, octets);
    reply->bits = bits;
    return DfcLoopbackOk;
}

static DfcLoopbackStatus frame(
    void* context,
    const uint8_t* data,
    size_t bits,
    const uint8_t* parity,
    DfcLoopbackReply* reply) {
    (void)context;
    if(parity) memcpy(reply->parity, parity, (bits / 8 + 7) / 8);
    reply->parity_set = parity != NULL;
    return echo(data, bits, reply);
}

static DfcLoopbackStatus
    command(void* context, const uint8_t* data, size_t length, DfcLoopbackReply* reply) {
    (void)context;
    return echo(data, length * 8, reply);
}

static DfcLoopbackStatus encode(void* context, uint8_t* out, size_t capacity, size_t* length) {
    (void)context;
    *length = 70;
    if(out) memset(out, 0x60, capacity);
    return DfcLoopbackOk;
}

static const DfcLoopbackCardOps ops = {
    .info = info,
    .frame = frame,
    .apdu = command,
    .native = command,
    .encode = encode,
};

static void* open_card(void* context, const DfcLoopbackCardOps** table) {
    (void)context;
    *table = &ops;
    return &card;
}

static DfcLoopbackStatus path_verb(void* context, const char* path) {
    (void)context;
    return strlen(path) % 2 ? DfcLoopbackNoFile : DfcLoopbackOk;
}

static DfcLoopbackStatus save(void* context, const char* path, bool force) {
    (void)force;
    return path_verb(context, path);
}

static DfcLoopbackStatus install(void* context, const uint8_t* data, size_t length) {
    (void)context;
    static volatile size_t sum;
    for(size_t i = 0; i < length; i++)
        sum += data[i];
    return DfcLoopbackOk;
}

static uint8_t* buffer_get(void* context, size_t size) {
    (void)context;
    if(buffer || size > 4096) return NULL;
    return buffer = malloc(size);
}

static void buffer_release(void* context) {
    (void)context;
    free(buffer);
    buffer = NULL;
}

static const DfcLoopbackHost host = {
    .write = write_out,
    .card = open_card,
    .blank = path_verb,
    .open = path_verb,
    .install = install,
    .save = save,
    .buffer_get = buffer_get,
    .buffer_release = buffer_release,
};

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static uint8_t response[64];
    DfcLoopback loopback;
    dfc_loopback_init(&loopback, &host, NULL, response, sizeof(response));
    while(size) {
        size_t length = 0;
        while(length < size && data[length] != '\n' && data[length])
            length++;
        // A line of its own, so that reading past its end is seen.
        char* line = malloc(length + 1);
        if(!line) break;
        memcpy(line, data, length);
        line[length] = '\0';
        dfc_loopback_line(&loopback, line);
        free(line);
        data += length;
        size -= length;
        if(size) data++, size--;
    }
    dfc_loopback_end(&loopback);
    return 0;
}
