/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The line half of the loopback interface. It depends on nothing but its header,
 * so that an application can carry it without any card code.
 */
#include "dfc_loopback_line.h"

#if DFC_ENABLE_LOOPBACK

#include <string.h>

// The largest .dfcb value and its header.
#define UPLOAD_MAX 65539u
#define DUMP_ROW   32u

// The compiler may not drop writes through a volatile pointer.
static void wipe(void* data, size_t length) {
    volatile uint8_t* octets = data;
    while(length--)
        *octets++ = 0;
}

// ------------------------------------------------------------------ writing ---

static void put(const DfcLoopback* lb, const char* text) {
    lb->host->write(lb->context, text, strlen(text));
}

static void put_hex(const DfcLoopback* lb, const uint8_t* data, size_t length) {
    static const char digits[] = "0123456789ABCDEF";
    char chunk[64];
    size_t used = 0;
    for(size_t i = 0; i < length; i++) {
        chunk[used++] = digits[data[i] >> 4];
        chunk[used++] = digits[data[i] & 0x0F];
        if(used == sizeof(chunk) || i + 1 == length) {
            lb->host->write(lb->context, chunk, used);
            used = 0;
        }
    }
    wipe(chunk, sizeof(chunk));
}

static void put_number(const DfcLoopback* lb, const char* label, uint32_t value) {
    char digits[11];
    char* start = digits + sizeof(digits) - 1;
    *start = '\0';
    do {
        *--start = (char)('0' + value % 10);
        value /= 10;
    } while(value);
    put(lb, label);
    put(lb, start);
}

static void
    put_field(const DfcLoopback* lb, const char* label, const uint8_t* data, size_t length) {
    put(lb, label);
    put_hex(lb, data, length);
}

static void put_error(const DfcLoopback* lb, DfcLoopbackStatus status) {
    // In the order of DfcLoopbackStatus, after Ok.
    static const char words[] = "usage\0hex\0length\0nocard\0nofile\0noplugin\0memory\0format\0"
                                "version\0unsupported\0exists\0state\0crc\0";
    const char* word = words;
    for(int i = 1; i < (int)status && word[strlen(word) + 1]; i++)
        word += strlen(word) + 1;
    put(lb, "ERR ");
    put(lb, word);
    put(lb, "\n");
}

// ------------------------------------------------------------------ parsing ---

static char lower(char c) {
    return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

// Cuts the next word off the front of `*line`. Empty at the end.
static char* next_word(char** line) {
    char* word = *line;
    while(*word == ' ')
        word++;
    char* end = word;
    while(*end && *end != ' ')
        end++;
    if(*end) *end++ = '\0';
    *line = end;
    return word;
}

// The rest of the line without the spaces around it.
static char* rest_of(char* line) {
    while(*line == ' ')
        line++;
    size_t length = strlen(line);
    while(length && line[length - 1] == ' ')
        line[--length] = '\0';
    return line;
}

static bool is_word(const char* word, const char* expected) {
    while(*expected && lower(*word) == *expected) {
        word++;
        expected++;
    }
    return !*expected && !*word;
}

static int nibble(char c) {
    if(c >= '0' && c <= '9') return c - '0';
    c = lower(c);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

// Decodes hex over its own text, spaces allowed.
static bool decode_hex(char* text, size_t* length) {
    uint8_t* out = (uint8_t*)text;
    size_t digits = 0;
    int high = 0;
    for(const char* in = text; *in; in++) {
        if(*in == ' ') continue;
        int value = nibble(*in);
        if(value < 0) return false;
        if(digits++ % 2)
            out[digits / 2 - 1] = (uint8_t)(high << 4 | value);
        else
            high = value;
    }
    *length = digits / 2;
    return digits % 2 == 0;
}

static bool parse_number(const char* word, uint32_t* value) {
    uint32_t result = 0;
    if(!*word) return false;
    for(; *word; word++) {
        if(*word < '0' || *word > '9') return false;
        uint32_t digit = (uint32_t)(*word - '0');
        if(result > (UINT32_MAX - digit) / 10) return false;
        result = result * 10 + digit;
    }
    *value = result;
    return true;
}

// CRC-32 as zlib computes it, so that a client needs no code of its own.
static uint32_t crc32_of(const uint8_t* data, size_t length) {
    uint32_t crc = 0xFFFFFFFFu;
    for(size_t i = 0; i < length; i++) {
        crc ^= data[i];
        for(int bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

// ------------------------------------------------------------------ reports ---

static void* open_card(const DfcLoopback* lb, const DfcLoopbackCardOps** ops) {
    *ops = NULL;
    void* card = lb->host->card(lb->context, ops);
    return *ops ? card : NULL;
}

static void put_identity(const DfcLoopback* lb, const DfcLoopbackInfo* info) {
    put_field(lb, " uid=", info->uid, info->uid_length);
    put_field(lb, " atqa=", info->atqa, sizeof(info->atqa));
    put_field(lb, " sak=", &info->sak, 1);
    if(info->ats_length) put_field(lb, " ats=", info->ats, info->ats_length);
}

// `OK` and what the open card is. `full` adds what the host knows about it.
static DfcLoopbackStatus report_card(const DfcLoopback* lb, bool full) {
    const DfcLoopbackCardOps* ops;
    void* card = open_card(lb, &ops);
    if(!card) return DfcLoopbackNoCard;
    DfcLoopbackInfo info = {0};
    DfcLoopbackStatus status = ops->info(card, &info);
    if(status != DfcLoopbackOk) return status;
    put(lb, "OK type=");
    put(lb, info.type ? info.type : "unknown");
    put_identity(lb, &info);
    put_number(lb, " dirty=", info.dirty);
    if(full && lb->host->status) {
        const char* name = NULL;
        size_t heap = 0;
        lb->host->status(lb->context, &name, &heap);
        put_number(lb, " heap=", (uint32_t)heap);
        // Last, because a file name may hold spaces.
        if(name) {
            put(lb, " name=");
            put(lb, name);
        }
    }
    put(lb, "\n");
    return DfcLoopbackOk;
}

// A host verb that replaces the card. The card is loaded either way if the
// report fails, so the verb still succeeded.
static DfcLoopbackStatus report_opened(const DfcLoopback* lb, DfcLoopbackStatus status) {
    if(status != DfcLoopbackOk) return status;
    if(report_card(lb, false) != DfcLoopbackOk) put(lb, "OK\n");
    return DfcLoopbackOk;
}

// ------------------------------------------------------------------- upload ---

void dfc_loopback_end(DfcLoopback* lb) {
    if(!lb->upload) return;
    wipe(lb->upload, lb->upload_total);
    if(lb->host->buffer_release) lb->host->buffer_release(lb->context);
    lb->upload = NULL;
    lb->upload_total = 0;
    lb->upload_length = 0;
}

static DfcLoopbackStatus begin_upload(DfcLoopback* lb, char* line) {
    uint32_t total = 0;
    const char* count = next_word(&line);
    char* check = next_word(&line);
    size_t check_length = 0;
    if(!parse_number(count, &total) || !*check || *rest_of(line)) return DfcLoopbackUsage;
    if(!decode_hex(check, &check_length) || check_length != 4) return DfcLoopbackHex;
    if(!lb->host->buffer_get || !lb->host->install) return DfcLoopbackUnsupported;
    if(total == 0 || total > UPLOAD_MAX) return DfcLoopbackLength;
    dfc_loopback_end(lb);
    lb->upload = lb->host->buffer_get(lb->context, total);
    if(!lb->upload) return DfcLoopbackMemory;
    lb->upload_total = total;
    const uint8_t* crc = (const uint8_t*)check;
    lb->upload_crc = (uint32_t)crc[0] << 24 | (uint32_t)crc[1] << 16 | (uint32_t)crc[2] << 8 |
                     crc[3];
    put(lb, "OK\n");
    return DfcLoopbackOk;
}

static DfcLoopbackStatus add_upload(DfcLoopback* lb, char* line) {
    uint32_t offset = 0;
    const char* at = next_word(&line);
    size_t length = 0;
    if(!parse_number(at, &offset) || !*rest_of(line)) return DfcLoopbackUsage;
    if(!decode_hex(line, &length)) return DfcLoopbackHex;
    if(!lb->upload || offset != lb->upload_length) return DfcLoopbackState;
    if(length > lb->upload_total - lb->upload_length) {
        dfc_loopback_end(lb);
        return DfcLoopbackLength;
    }
    memcpy(lb->upload + lb->upload_length, line, length);
    lb->upload_length += length;
    if(lb->upload_length < lb->upload_total) {
        put_number(lb, "OK got=", (uint32_t)lb->upload_length);
        put(lb, "\n");
        return DfcLoopbackOk;
    }
    DfcLoopbackStatus status = DfcLoopbackCrc;
    if(crc32_of(lb->upload, lb->upload_total) == lb->upload_crc)
        status = lb->host->install(lb->context, lb->upload, lb->upload_total);
    dfc_loopback_end(lb);
    return report_opened(lb, status);
}

static DfcLoopbackStatus
    dump(DfcLoopback* lb, const DfcLoopbackCardOps* ops, void* card, size_t length) {
    uint8_t* buffer = lb->host->buffer_get(lb->context, length);
    if(!buffer) return DfcLoopbackMemory;
    size_t written = 0;
    DfcLoopbackStatus status = ops->encode(card, buffer, length, &written);
    if(status == DfcLoopbackOk) {
        for(size_t offset = 0; offset < written; offset += DUMP_ROW) {
            size_t row = written - offset < DUMP_ROW ? written - offset : DUMP_ROW;
            put_number(lb, "data ", (uint32_t)offset);
            put_field(lb, " ", buffer + offset, row);
            put(lb, "\n");
        }
        const uint32_t crc = crc32_of(buffer, written);
        const uint8_t check[] = {
            (uint8_t)(crc >> 24), (uint8_t)(crc >> 16), (uint8_t)(crc >> 8), (uint8_t)crc};
        put_number(lb, "OK len=", (uint32_t)written);
        put_field(lb, " crc32=", check, sizeof(check));
        put(lb, "\n");
    }
    wipe(buffer, length);
    lb->host->buffer_release(lb->context);
    return status;
}

// ---------------------------------------------------------------- exchanges ---

static bool parity_is_odd(const DfcLoopbackReply* reply, size_t index) {
    uint8_t value = reply->data[index];
    value ^= value >> 4;
    value ^= value >> 2;
    value ^= value >> 1;
    return (((reply->parity[index / 8] >> (7 - index % 8)) ^ ~value) & 1) == 0;
}

static void put_reply(const DfcLoopback* lb, const DfcLoopbackReply* reply, uint32_t elapsed) {
    const size_t whole = reply->bits / 8;
    put_field(lb, "OK rx=", reply->data, (reply->bits + 7) / 8);
    if(reply->bits == 0) put(lb, " silent=1");
    if(reply->bits % 8) put_number(lb, " bits=", (uint32_t)reply->bits);
    if(reply->parity_set) {
        // Only an encrypted or damaged answer needs its parity spelled out, and
        // one that ends or starts inside an octet, whose parity cannot be told
        // from what is here.
        bool odd = reply->bits % 8 == 0;
        for(size_t i = 0; odd && i < whole; i++)
            odd = parity_is_odd(reply, i);
        if(!odd) put_field(lb, " parity=", reply->parity, ((reply->bits + 7) / 8 + 7) / 8);
    }
    put_number(lb, " us=", elapsed);
    put(lb, "\n");
}

typedef enum {
    VerbFrame,
    VerbApdu,
    VerbNative,
} ExchangeVerb;

static DfcLoopbackStatus exchange(DfcLoopback* lb, ExchangeVerb verb, char* line) {
    char* parity = NULL;
    uint32_t bits = 0;
    bool has_bits = false;
    if(verb == VerbFrame) {
        // `<hex>[/<bits>] [parity=<hex>]`, where the hex may hold spaces.
        for(char* at = line; *at; at++) {
            if(lower(at[0]) != 'p') continue;
            static const char name[] = "parity=";
            size_t i = 0;
            while(name[i] && lower(at[i]) == name[i])
                i++;
            if(name[i]) return DfcLoopbackHex;
            *at = '\0';
            parity = rest_of(at + i);
            break;
        }
        char* slash = strchr(line, '/');
        if(slash) {
            *slash = '\0';
            if(!parse_number(rest_of(slash + 1), &bits)) return DfcLoopbackUsage;
            has_bits = true;
        }
    }
    size_t length = 0, parity_length = 0;
    if(!*rest_of(line)) return DfcLoopbackUsage;
    if(!decode_hex(line, &length) || (parity && !decode_hex(parity, &parity_length)))
        return DfcLoopbackHex;
    if(length == 0) return DfcLoopbackUsage;
    if(!has_bits) bits = (uint32_t)length * 8;
    if(verb == VerbFrame &&
       (length > DFC_LOOPBACK_FRAME_MAX || bits == 0 || (bits + 7) / 8 != length ||
        (parity && parity_length != (bits / 8 + 7) / 8)))
        return DfcLoopbackLength;

    const DfcLoopbackCardOps* ops;
    void* card = open_card(lb, &ops);
    if(!card) return DfcLoopbackNoCard;
    const uint8_t* command = (const uint8_t*)line;
    if((verb == VerbFrame && !ops->frame) || (verb == VerbApdu && !ops->apdu) ||
       (verb == VerbNative && !ops->native))
        return DfcLoopbackUnsupported;

    uint8_t* response = lb->response;
    bool borrowed = false;
    if(!response && lb->response_capacity) {
        if(lb->upload) return DfcLoopbackState;
        if(!lb->host->buffer_get || !lb->host->buffer_release) return DfcLoopbackMemory;
        response = lb->host->buffer_get(lb->context, lb->response_capacity);
        if(!response) return DfcLoopbackMemory;
        borrowed = true;
    }
    DfcLoopbackReply reply = {.data = response, .capacity = lb->response_capacity};

    uint32_t (*clock)(void*) = lb->host->microseconds;
    const uint32_t started = clock ? clock(lb->context) : 0;
    DfcLoopbackStatus status =
        verb == VerbFrame ? ops->frame(card, command, bits, (const uint8_t*)parity, &reply) :
        verb == VerbApdu  ? ops->apdu(card, command, length, &reply) :
                            ops->native(card, command, length, &reply);
    const uint32_t elapsed = clock ? clock(lb->context) - started : 0;
    if(status == DfcLoopbackOk) put_reply(lb, &reply, elapsed);
    if(response) wipe(response, lb->response_capacity);
    if(borrowed) lb->host->buffer_release(lb->context);
    return status;
}

// ------------------------------------------------------------------- verbs ---

static DfcLoopbackStatus list_types(const DfcLoopback* lb) {
    if(!lb->host->type_name) return DfcLoopbackUnsupported;
    put(lb, "OK types=");
    for(size_t i = 0;; i++) {
        const char* name = lb->host->type_name(lb->context, i);
        if(!name) break;
        if(i) put(lb, ",");
        put(lb, name);
    }
    put(lb, "\n");
    return DfcLoopbackOk;
}

// Verbs that need an open card and answer with a bare `OK`.
static DfcLoopbackStatus card_verb(DfcLoopback* lb, const char* verb, char* line) {
    const DfcLoopbackCardOps* ops;
    void* card = open_card(lb, &ops);
    DfcLoopbackStatus status;
    if(is_word(verb, "field")) {
        const char* state = next_word(&line);
        const bool on = is_word(state, "on");
        if((!on && !is_word(state, "off")) || *rest_of(line)) return DfcLoopbackUsage;
        if(!card) return DfcLoopbackNoCard;
        status = ops->field ? ops->field(card, on) : DfcLoopbackUnsupported;
    } else if(is_word(verb, "advance")) {
        uint32_t milliseconds = 0;
        if(!parse_number(rest_of(line), &milliseconds)) return DfcLoopbackUsage;
        if(!card) return DfcLoopbackNoCard;
        status = ops->advance ? ops->advance(card, milliseconds) : DfcLoopbackUnsupported;
    } else if(is_word(verb, "random")) {
        char* text = rest_of(line);
        const bool clear = is_word(text, "clear"), off = is_word(text, "off");
        size_t length = 0;
        if(!*text) return DfcLoopbackUsage;
        if(!clear && !off && !decode_hex(text, &length)) return DfcLoopbackHex;
        if(!card) return DfcLoopbackNoCard;
        status = ops->random ?
                     ops->random(card, clear || off ? NULL : (const uint8_t*)text, length, !off) :
                     DfcLoopbackUnsupported;
    } else {
        return DfcLoopbackUsage;
    }
    if(status == DfcLoopbackOk) put(lb, "OK\n");
    return status;
}

static DfcLoopbackStatus run(DfcLoopback* lb, char* line) {
    const DfcLoopbackHost* host = lb->host;
    const char* verb = next_word(&line);

    if(is_word(verb, "frame")) return exchange(lb, VerbFrame, line);
    if(is_word(verb, "apdu")) return exchange(lb, VerbApdu, line);
    if(is_word(verb, "native")) return exchange(lb, VerbNative, line);
    if(is_word(verb, "put")) return begin_upload(lb, line);
    if(is_word(verb, "data")) return add_upload(lb, line);
    if(is_word(verb, "types")) return *rest_of(line) ? DfcLoopbackUsage : list_types(lb);
    if(is_word(verb, "info")) return *rest_of(line) ? DfcLoopbackUsage : report_card(lb, true);

    if(is_word(verb, "open") || is_word(verb, "blank")) {
        const char* argument = rest_of(line);
        DfcLoopbackStatus (*load)(void*, const char*) = is_word(verb, "open") ? host->open :
                                                                                host->blank;
        if(!*argument) return DfcLoopbackUsage;
        if(!load) return DfcLoopbackUnsupported;
        dfc_loopback_end(lb);
        return report_opened(lb, load(lb->context, argument));
    }
    if(is_word(verb, "save")) {
        char* path = rest_of(line);
        bool force = false;
        char* last = strrchr(path, ' ');
        if(last && is_word(last + 1, "force")) {
            *last = '\0';
            path = rest_of(path);
            force = true;
        }
        if(!*path) return DfcLoopbackUsage;
        if(!host->save) return DfcLoopbackUnsupported;
        DfcLoopbackStatus status = host->save(lb->context, path, force);
        if(status == DfcLoopbackOk) put(lb, "OK\n");
        return status;
    }
    if(is_word(verb, "close")) {
        if(*rest_of(line)) return DfcLoopbackUsage;
        if(!host->close) return DfcLoopbackUnsupported;
        DfcLoopbackStatus status = host->close(lb->context);
        if(status == DfcLoopbackOk) put(lb, "OK\n");
        return status;
    }
    if(is_word(verb, "select")) {
        const char* mode = next_word(&line);
        const bool rats = !is_word(mode, "norats");
        if((*mode && rats) || *rest_of(line)) return DfcLoopbackUsage;
        const DfcLoopbackCardOps* ops;
        void* card = open_card(lb, &ops);
        if(!card) return DfcLoopbackNoCard;
        if(!ops->select) return DfcLoopbackUnsupported;
        DfcLoopbackInfo info = {0};
        DfcLoopbackStatus status = ops->select(card, rats, &info);
        if(status != DfcLoopbackOk) return status;
        put(lb, "OK");
        put_identity(lb, &info);
        put(lb, "\n");
        return DfcLoopbackOk;
    }
    if(is_word(verb, "dump")) {
        if(*rest_of(line)) return DfcLoopbackUsage;
        const DfcLoopbackCardOps* ops;
        void* card = open_card(lb, &ops);
        if(!card) return DfcLoopbackNoCard;
        if(!ops->encode || !host->buffer_get || !host->buffer_release)
            return DfcLoopbackUnsupported;
        // An upload holds the one buffer.
        if(lb->upload) return DfcLoopbackState;
        size_t length = 0;
        DfcLoopbackStatus status = ops->encode(card, NULL, 0, &length);
        return status == DfcLoopbackOk ? dump(lb, ops, card, length) : status;
    }
    return card_verb(lb, verb, line);
}

void dfc_loopback_init(
    DfcLoopback* lb,
    const DfcLoopbackHost* host,
    void* context,
    uint8_t* response,
    size_t response_capacity) {
    *lb = (DfcLoopback){
        .host = host,
        .context = context,
        .response = response,
        .response_capacity = response_capacity,
    };
}

void dfc_loopback_line(DfcLoopback* lb, char* line) {
    const size_t length = strlen(line);
    DfcLoopbackStatus status = run(lb, line);
    if(status != DfcLoopbackOk) put_error(lb, status);
    wipe(line, length);
}

#else

// A translation unit may not be empty.
typedef int DfcLoopbackLineUnused;

#endif // DFC_ENABLE_LOOPBACK
