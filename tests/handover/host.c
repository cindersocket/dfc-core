/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * Replays recordings the way an application with two plugins would: the codec fills the
 * model and is unloaded, the engine runs the card and is unloaded, the codec saves it.
 * The two are never loaded together.
 *
 *   host <codec> <engine> <plan>...
 *   host --refused <codec> <engine> <plan>
 */
#include "handover.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE_MAX_LENGTH 70000
#define BYTES_MAX       8192
#define FILE_MAX        65535

static const char* plan_path;

static void fail(const char* what) {
    fprintf(stderr, "%s: %s\n", plan_path ? plan_path : "handover", what);
    exit(1);
}

static void* load(const char* path, const char* symbol, const void** table) {
    void* library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if(!library) fail(dlerror());
    const void* (*entry)(void) = NULL;
    *(void**)&entry = dlsym(library, symbol);
    if(!entry) fail("the library lacks its entry point");
    *table = entry();
    return library;
}

static int nibble(char c) {
    if(c >= '0' && c <= '9') return c - '0';
    if(c >= 'A' && c <= 'F') return c - 'A' + 10;
    if(c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

// "??" is an octet that may be anything, "-" no octets.
static size_t hex(const char* text, uint8_t* out, bool* fixed, size_t capacity) {
    if(!text) fail("a line is short");
    if(strcmp(text, "-") == 0) return 0;
    size_t length = 0;
    for(; text[0] && text[1]; text += 2, length++) {
        if(length == capacity) fail("too many octets");
        const bool open = text[0] == '?' && text[1] == '?';
        if(!open && (nibble(text[0]) < 0 || nibble(text[1]) < 0)) fail("bad hex");
        out[length] = open ? 0 : (uint8_t)(nibble(text[0]) << 4 | nibble(text[1]));
        if(fixed) fixed[length] = !open;
    }
    if(text[0]) fail("odd hex");
    return length;
}

static uint64_t little_endian(const uint8_t* bytes, size_t length) {
    uint64_t value = 0;
    for(size_t i = length; i > 0; i--)
        value = value << 8 | bytes[i - 1];
    return value;
}

static void check_reply(const uint8_t* got, size_t got_length) {
    static uint8_t want[BYTES_MAX];
    static bool fixed[BYTES_MAX];
    const size_t length = hex(strtok(NULL, " \n"), want, fixed, sizeof(want));
    if(length != got_length) fail("the reply has another length than recorded");
    const char* clause;
    while((clause = strtok(NULL, " \n"))) {
        unsigned long long offset, size, delta;
        if(sscanf(clause, "tol=%llu+%llu:%llu", &offset, &size, &delta) != 3 || offset > length ||
           size > length - offset || size > 8)
            fail("bad tolerance");
        const uint64_t a = little_endian(got + offset, size);
        const uint64_t b = little_endian(want + offset, size);
        if((a > b ? a - b : b - a) > delta) fail("the reply is out of tolerance");
        memset(fixed + offset, 0, size * sizeof(fixed[0]));
    }
    for(size_t i = 0; i < length; i++)
        if(fixed[i] && got[i] != want[i]) fail("the reply differs from the recording");
}

static void step(const HandoverEngine* engine, void* card, void* model, bool* cleared) {
    static uint8_t command[BYTES_MAX], reply[BYTES_MAX];
    const char* op = strtok(NULL, " \n");
    if(!op) fail("an empty step");
    size_t reply_length = 0;
    if(strcmp(op, "scan") == 0) {
        if(!engine->scan(card)) fail("scan refused");
    } else if(strcmp(op, "field-off") == 0) {
        engine->field_off(card);
    } else if(strcmp(op, "clear-dirty") == 0) {
        engine->clear_dirty(model);
        *cleared = true;
    } else if(strcmp(op, "random-clear") == 0) {
        engine->random_script(NULL, 0);
        engine->random_script(command, 0);
    } else if(strcmp(op, "random-inject") == 0) {
        const size_t length = hex(strtok(NULL, " \n"), command, NULL, sizeof(command));
        engine->random_script(command, length);
    } else if(strcmp(op, "advance-time") == 0) {
        const char* milliseconds = strtok(NULL, " \n");
        if(!milliseconds || !engine->advance_time(card, (uint32_t)strtoul(milliseconds, NULL, 10)))
            fail("advance-time failed");
    } else if(strcmp(op, "exchange") == 0 || strcmp(op, "frame") == 0) {
        const size_t length = hex(strtok(NULL, " \n"), command, NULL, sizeof(command));
        if(!engine->exchange(
               card, op[0] == 'f', command, length, reply, sizeof(reply), &reply_length))
            fail("transport error");
        check_reply(reply, reply_length);
    } else if(strcmp(op, "error") == 0) {
        strtok(NULL, " \n");
        const char* target = strtok(NULL, " \n");
        if(!target) fail("an error step is short");
        if(strcmp(target, "scan") == 0) {
            if(engine->scan(card)) fail("scan succeeded");
        } else {
            const size_t length = hex(strtok(NULL, " \n"), command, NULL, sizeof(command));
            if(engine->exchange(
                   card, target[0] == 'f', command, length, reply, sizeof(reply), &reply_length))
                fail("the exchange succeeded");
        }
    } else if(strcmp(op, "assert") != 0) {
        // Asserts read the model, which the host cannot. The final file covers it.
        fail("unknown step");
    }
}

typedef struct {
    const char* codec;
    const char* engine;
    bool refused;
} Libraries;

static uint8_t* encode(const HandoverCodec* codec, const void* model, size_t* length) {
    if(codec->encode(model, NULL, 0, length) != 0) fail("the model cannot be saved");
    uint8_t* data = malloc(*length);
    if(!data || codec->encode(model, data, *length, length) != 0) fail("saving failed");
    return data;
}

// Returns false for a plan that has nothing to replay.
static bool replay(const Libraries* libraries) {
    static char line[LINE_MAX_LENGTH];
    static uint8_t file[FILE_MAX], final[FILE_MAX];
    size_t file_length = 0, final_length = 0;
    bool finite = false;
    FILE* plan = fopen(plan_path, "r");
    if(!plan) fail("cannot open");
    while(fgets(line, sizeof(line), plan)) {
        const char* key = strtok(line, " \n");
        if(!key) continue;
        if(strcmp(key, "skip") == 0) {
            fclose(plan);
            return false;
        }
        if(strcmp(key, "credential") == 0)
            file_length = hex(strtok(NULL, " \n"), file, NULL, sizeof(file));
        if(strcmp(key, "final") == 0)
            final_length = hex(strtok(NULL, " \n"), final, NULL, sizeof(final));
        if(strcmp(key, "random") == 0) finite = strcmp(strtok(NULL, " \n"), "finite") == 0;
    }

    // Load the codec, fill the model, unload.
    const HandoverCodec* codec;
    void* library = load(libraries->codec, "handover_codec", (const void**)&codec);
    const uint32_t layout = codec->layout;
    void* model = malloc(codec->size);
    if(!model || codec->decode(model, file, file_length) != 0) fail("decode failed");
    size_t opened_length = 0;
    uint8_t* opened = encode(codec, model, &opened_length);
    dlclose(library);

    // Load the engine, run the card, unload.
    const HandoverEngine* engine;
    library = load(libraries->engine, "handover_engine", (const void**)&engine);
    void* card = NULL;
    const int status = engine->open(model, layout, &card);
    if(libraries->refused) {
        if(engine->layout == layout) fail("the two builds share a layout value");
        if(status != 2 /* DfcModelUnsupported */ || card) fail("the model was not refused");
    } else {
        if(status != 0) fail("the engine refused the model");
        if(engine->dirty(model)) fail("a card that was only loaded is dirty");
        if(finite) engine->random_script(file, 0);
        bool cleared = false;
        rewind(plan);
        while(fgets(line, sizeof(line), plan)) {
            const char* key = strtok(line, " \n");
            if(key && strcmp(key, "step") == 0) step(engine, card, model, &cleared);
        }
        const bool dirty = engine->dirty(model);
        if(engine->loopback_refuses_to_save && !engine->loopback_refuses_to_save(card))
            fail("an engine without the codec saved a card");
        engine->close(card);
        dlclose(library);

        // Load the codec again and save.
        library = load(libraries->codec, "handover_codec", (const void**)&codec);
        size_t length = 0;
        uint8_t* saved = encode(codec, model, &length);
        if(length != final_length || memcmp(saved, final, length) != 0)
            fail("the saved card differs from the recorded end of the session");
        if(!cleared && !dirty && (length != opened_length || memcmp(saved, opened, length) != 0))
            fail("the card changed and dirty is not set");
        free(saved);
    }
    dlclose(library);
    free(opened);
    free(model);
    fclose(plan);
    return true;
}

int main(int argc, char** argv) {
    int first = 1;
    Libraries libraries = {0};
    if(argc > 1 && strcmp(argv[1], "--refused") == 0) {
        libraries.refused = true;
        first++;
    }
    if(argc < first + 3) fail("usage: host [--refused] <codec> <engine> <plan>...");
    libraries.codec = argv[first];
    libraries.engine = argv[first + 1];
    int replayed = 0;
    for(int i = first + 2; i < argc; i++) {
        plan_path = argv[i];
        replayed += replay(&libraries);
    }
    printf("%d\n", replayed);
    return 0;
}
