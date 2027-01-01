/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The loopback interface on a workstation: lines on standard input, answers on
 * standard output, as a device takes them over its serial port. It lets
 * scripts/dfc-loopback.py and its tests run without hardware.
 *
 *     dfc_loopback_host [--blanks DIRECTORY]
 *
 * `open` and `save` use the workstation's files. `open` also takes .dfc text.
 */
#define _POSIX_C_SOURCE 200809L

// The host port, with its random source behind the script of a `random` line.
#define dfc_random_fill                 dfc_host_random_fill
#define dfc_random_failure_is_retryable dfc_host_random_failure_is_retryable
#include "../port/host/dfc_port_host.c"
#undef dfc_random_fill
#undef dfc_random_failure_is_retryable

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "dfc_der.h"
#include "dfc_loopback_card.h"
#include "dfc_mifare_text.h"
#include "dfc_text.h"

bool dfc_random_fill(uint8_t* buffer, size_t length) {
    bool ok = false;
    if(dfc_loopback_random_take(buffer, length, &ok)) return ok;
    // As on a device, so that nothing leans on a predictable challenge.
    FILE* source = fopen("/dev/urandom", "rb");
    if(!source) return false;
    ok = fread(buffer, 1, length, source) == length;
    fclose(source);
    return ok;
}

bool dfc_random_failure_is_retryable(void) {
    return dfc_loopback_random_failed();
}

#define FILE_MAX 262144

typedef struct {
    DfcLoopbackCard* card;
    char name[256];
    const char* blanks;
    uint8_t* buffer;
} Host;

static const struct {
    const char* type;
    const char* file;
} blank_cards[] = {
    {"desfire-ev3", "v8-minimal.dfcb"},
    {"mini", "v8-mini.dfcb"},
    {"classic-1k", "v8-classic-1k.dfcb"},
    {"classic-4k", "v8-classic-4k-partial.dfcb"},
    {"ultralight", "v8-ultralight.dfcb"},
    {"ultralight-c", "v8-ultralight-c.dfcb"},
    {"ultralight-ev1", "v8-ultralight-ev1.dfcb"},
    {"ultralight-aes", "v8-ultralight-aes.dfcb"},
    {"plus", "v8-plus.dfcb"},
    {"gen4", "v8-ultimate-magic.dfcb"},
};

static void host_write(void* context, const char* text, size_t length) {
    (void)context;
    fwrite(text, 1, length, stdout);
    if(length && text[length - 1] == '\n') fflush(stdout);
}

static uint32_t host_microseconds(void* context) {
    (void)context;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint32_t)((uint64_t)now.tv_sec * 1000000u + (uint64_t)now.tv_nsec / 1000u);
}

static void* host_card(void* context, const DfcLoopbackCardOps** ops) {
    Host* host = context;
    *ops = host->card ? &dfc_loopback_card_ops : NULL;
    return host->card;
}

static void host_status(void* context, const char** name, size_t* free_heap) {
    Host* host = context;
    if(host->name[0]) *name = host->name;
    *free_heap = 0;
}

static const char* host_type_name(void* context, size_t index) {
    (void)context;
    return index < sizeof(blank_cards) / sizeof(blank_cards[0]) ? blank_cards[index].type : NULL;
}

static DfcLoopbackStatus host_close(void* context) {
    Host* host = context;
    if(!host->card) return DfcLoopbackNoCard;
    dfc_loopback_card_free(host->card);
    host->card = NULL;
    host->name[0] = '\0';
    return DfcLoopbackOk;
}

static DfcLoopbackStatus host_install(void* context, const uint8_t* dfcb, size_t length) {
    Host* host = context;
    DfcLoopbackCard* card = NULL;
    DfcLoopbackStatus status = dfc_loopback_card_open(dfcb, length, &card);
    if(status != DfcLoopbackOk) return status;
    if(host->card) dfc_loopback_card_free(host->card);
    host->card = card;
    host->name[0] = '\0';
    return DfcLoopbackOk;
}

// Text becomes the binary form that a card is opened from.
static DfcLoopbackStatus install_text(Host* host, const char* text, size_t length) {
    DfcFileInfo info;
    if(dfc_file_probe((const uint8_t*)text, length, &info) != DfcModelOk) return DfcLoopbackFormat;
    uint8_t* binary = malloc(DFC_DER_MAX_SIZE + 4);
    if(!binary) return DfcLoopbackMemory;
    size_t written = 0;
    DfcLoopbackStatus status = DfcLoopbackFormat;
    if(dfc_card_type_is_desfire(info.card_type)) {
        DfcCredential* credential = dfc_credential_alloc();
        if(credential && dfc_text_parse(credential, text, length, NULL) == DfcTextOk &&
           dfc_der_encode(credential, binary, DFC_DER_MAX_SIZE + 4, &written) == DfcDerOk)
            status = DfcLoopbackOk;
        dfc_credential_free(credential);
    } else {
        static uint8_t storage[DFC_MIFARE_STORAGE_MAX];
        DfcMifareFile file;
        if(dfc_mifare_text_parse(&file, text, length, storage, sizeof(storage), NULL) ==
               DfcTextOk &&
           dfc_mifare_der_encode(&file, binary, DFC_DER_MAX_SIZE + 4, &written) == DfcModelOk)
            status = DfcLoopbackOk;
    }
    if(status == DfcLoopbackOk) status = host_install(host, binary, written);
    free(binary);
    return status;
}

static DfcLoopbackStatus host_open(void* context, const char* path) {
    Host* host = context;
    FILE* file = fopen(path, "rb");
    if(!file) return DfcLoopbackNoFile;
    static uint8_t content[FILE_MAX];
    size_t length = fread(content, 1, sizeof(content), file);
    bool whole = feof(file) && !ferror(file);
    fclose(file);
    if(!whole) return DfcLoopbackLength;
    DfcLoopbackStatus status = length && content[0] == DFC_DER_CREDENTIAL_TAG ?
                                   host_install(host, content, length) :
                                   install_text(host, (const char*)content, length);
    if(status == DfcLoopbackOk) {
        const char* name = strrchr(path, '/');
        snprintf(host->name, sizeof(host->name), "%s", name ? name + 1 : path);
    }
    return status;
}

static DfcLoopbackStatus host_blank(void* context, const char* type) {
    Host* host = context;
    for(size_t i = 0; i < sizeof(blank_cards) / sizeof(blank_cards[0]); i++) {
        if(strcmp(type, blank_cards[i].type) != 0) continue;
        char path[1024];
        snprintf(path, sizeof(path), "%s/%s", host->blanks, blank_cards[i].file);
        return host_open(host, path);
    }
    return DfcLoopbackUnsupported;
}

static DfcLoopbackStatus host_save(void* context, const char* path, bool force) {
    Host* host = context;
    if(!host->card) return DfcLoopbackNoCard;
    size_t length = 0;
    DfcLoopbackStatus status = dfc_loopback_card_ops.encode(host->card, NULL, 0, &length);
    if(status != DfcLoopbackOk) return status;
    uint8_t* encoded = malloc(length);
    if(!encoded) return DfcLoopbackMemory;
    status = dfc_loopback_card_ops.encode(host->card, encoded, length, &length);
    if(status == DfcLoopbackOk) {
        FILE* file = fopen(path, force ? "wb" : "wbx");
        if(!file) {
            status = DfcLoopbackExists;
            FILE* existing = fopen(path, "rb");
            if(existing)
                fclose(existing);
            else
                status = DfcLoopbackNoFile;
        } else {
            bool written = fwrite(encoded, 1, length, file) == length;
            if(fclose(file) != 0 || !written) status = DfcLoopbackNoFile;
        }
    }
    if(status == DfcLoopbackOk) dfc_loopback_card_saved(host->card);
    free(encoded);
    return status;
}

static uint8_t* host_buffer_get(void* context, size_t size) {
    Host* host = context;
    if(host->buffer) return NULL;
    host->buffer = malloc(size ? size : 1);
    return host->buffer;
}

static void host_buffer_release(void* context) {
    Host* host = context;
    free(host->buffer);
    host->buffer = NULL;
}

static const DfcLoopbackHost host_table = {
    .write = host_write,
    .microseconds = host_microseconds,
    .card = host_card,
    .status = host_status,
    .type_name = host_type_name,
    .blank = host_blank,
    .open = host_open,
    .install = host_install,
    .save = host_save,
    .close = host_close,
    .buffer_get = host_buffer_get,
    .buffer_release = host_buffer_release,
};

int main(int argc, char** argv) {
    static Host host = {.blanks = "examples/credentials"};
    if(argc == 3 && strcmp(argv[1], "--blanks") == 0) {
        host.blanks = argv[2];
    } else if(argc != 1) {
        fputs("usage: dfc_loopback_host [--blanks DIRECTORY]\n", stderr);
        return 2;
    }

    static uint8_t response[DFC_LOOPBACK_RESPONSE_MAX];
    static DfcLoopback loopback;
    dfc_loopback_init(&loopback, &host_table, &host, response, sizeof(response));

    static char line[FILE_MAX];
    while(fgets(line, sizeof(line), stdin)) {
        size_t length = strcspn(line, "\r\n");
        line[length] = '\0';
        if(length) dfc_loopback_line(&loopback, line);
    }
    dfc_loopback_end(&loopback);
    if(host.card) dfc_loopback_card_free(host.card);
    return 0;
}
