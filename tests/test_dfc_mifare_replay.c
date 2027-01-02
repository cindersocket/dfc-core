// Replays the captured MIFARE sessions against the emulated card.
//
// Every reader frame goes in as it was sent, parity included, and every card
// frame must come back bit for bit, parity included. Two things are taken from
// the recording: the card's random challenge, and nothing else about replies.
//
// The recorder stores octets without a bit count. The frame's duration gives it
// away. See air_bits.
#define _POSIX_C_SOURCE 200809L

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dfc_challenge.h"
#include "dfc_gen4.h"
#include "dfc_mfc.h"
#include "dfc_mfu.h"
#include "dfc_mifare_follower.h"
#include "dfc_mifare_text.h"
#include "dfc_port_host.h"
#include "munit.h"

#define TRACE_MAX       65536
#define SESSION_MAX     16384
#define SESSION_NAME    96
#define REPORTED_MAX    25
#define DUMP_BLOCKS_MAX 256

typedef struct {
    bool from_card;
    const uint8_t* data;
    const uint8_t* parity;
    size_t length;
    uint32_t start;
    unsigned duration;
} TraceFrame;

// A genuine Ultralight C hears nothing for about 1.37 ms after it has refused a frame. In
// batch 20261228-37 the latest wake-up it missed came 1.383 ms after the refusal, and the
// earliest it answered came after 1.364 ms. This is the time, in ticks of 1/13.56 us, within
// which a wake-up may go unanswered. One that was answered is replayed however early it came.
#define DEAF_TICKS 18800

// What a card family brings to the shared replay.
typedef struct {
    const char* root;
    // The replies after which the card hears nothing for a while, and how long.
    bool (*is_deaf_after)(const TraceFrame* captured, const DfcTypeAFrame* reply);
    uint32_t deaf_ticks;
    // False for a card that this build leaves out.
    bool (*start_card)(char* arguments);
    // An entry that changes the card. False when the word is not known.
    bool (*entry)(const char* word, char* arguments);
    // Looks ahead in a recording for what the card draws before it shows it.
    void (*begin)(const uint8_t* trace, size_t length);
    // Queues the random octets behind the recorded reply.
    void (*prepare)(const TraceFrame* request, const TraceFrame* expected);
    void (*exchange)(const DfcTypeAFrame* request, DfcTypeAFrame* reply);
    void (*field_off)(void);
    DfcFollowedCard followed;
    // What the session list comes to, so that a list cannot lose entries unnoticed.
    unsigned sessions, replies, skipped;
    // How much of that is of cards which need no clone switch.
    unsigned nxp_sessions, nxp_replies;
    // The requests that our own reader sends just like the recorded one. The rest are
    // damaged or made up to see what the card does.
    unsigned requests, nxp_requests;
    unsigned puzzling; // Answers our reader is right not to accept
} Family;

// A build has every kind of clone or none.
#define CLONES DFC_ENABLE_MIFARE_CLASSIC_CLONES
#if CLONES != DFC_ENABLE_MIFARE_GEN1A || CLONES != DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES || \
    CLONES != DFC_ENABLE_MIFARE_GEN4
#error "The totals below are for a build with all clones and one with none"
#endif

typedef struct {
    const Family* family;
    bool ready;
    unsigned replayed;
    unsigned left_out;
    unsigned skipped;
    unsigned failed;
    unsigned replies;
} Replay;

static char listed[SESSION_MAX][SESSION_NAME];
static size_t listed_count;
// Where the family being replayed keeps its files.
static const char* family_root;

static size_t read_file(const char* root, const char* name, uint8_t* output, size_t capacity) {
    char path[256];
    snprintf(path, sizeof(path), "%shardware/%s", root, name);
    FILE* file = fopen(path, "rb");
    if(!file) munit_errorf("cannot open %s", path);
    size_t length = fread(output, 1, capacity, file);
    if(!feof(file) && fgetc(file) != EOF) munit_errorf("%s is too large", path);
    fclose(file);
    return length;
}

static size_t read_trace(const char* root, const char* name, uint8_t* output, size_t capacity) {
    char file[SESSION_NAME + 8];
    snprintf(file, sizeof(file), "%s.trace", name);
    return read_file(root, file, output, capacity);
}

static size_t parse_hex(const char* text, uint8_t* output, size_t capacity) {
    size_t length = strlen(text);
    munit_assert_size(length % 2, ==, 0);
    munit_assert_size(length / 2, <=, capacity);
    for(size_t i = 0; i < length / 2; i++) {
        unsigned value;
        munit_assert_int(sscanf(text + 2 * i, "%2x", &value), ==, 1);
        output[i] = (uint8_t)value;
    }
    return length / 2;
}

// start(4) duration(2) flags and length(2), data, one parity bit for each octet
static bool next_frame(const uint8_t* trace, size_t length, size_t* offset, TraceFrame* frame) {
    if(*offset == length) return false;
    munit_assert_size(length - *offset, >=, 8);
    const uint8_t* header = trace + *offset;
    unsigned flags = header[6] | (unsigned)header[7] << 8;
    frame->start = header[0] | (uint32_t)header[1] << 8 | (uint32_t)header[2] << 16 |
                   (uint32_t)header[3] << 24;
    frame->from_card = (flags & 0x8000) != 0;
    frame->length = flags & 0x7FFF;
    frame->duration = header[4] | (unsigned)header[5] << 8;
    frame->data = header + 8;
    frame->parity = frame->data + frame->length;
    size_t total = 8 + frame->length + (frame->length + 7) / 8;
    munit_assert_size(length - *offset, >=, total);
    *offset += total;
    return true;
}

// The bits on air, parity included. Each lasts 128 carrier ticks, and one more
// opens the frame. The recorder stops the clock 64 ticks early when a card's last
// bit is a one, and 32 early or late for a reader's. It stops for
// good at 65,535, which only whole octets have reached.
static size_t air_bits(const TraceFrame* frame) {
    if(frame->duration == UINT16_MAX) return 9 * frame->length;
    return (frame->duration + 64) / 128 - 1;
}

static bool stored_bit(const uint8_t* data, size_t index) {
    return (data[index / 8] >> (index % 8)) & 1;
}

// Sent with parity of the reader's choosing. The recorder then stores octets and
// parity as they went: a run of nine-bit groups. The same goes for the reply.
static bool is_packed(const TraceFrame* request) {
    size_t bits = air_bits(request);
    return request->length == (bits + 7) / 8 && request->length != (bits - bits / 9 + 7) / 8;
}

// The request as the card received it. An octet whose parity bit was never sent
// is not a whole one, so it goes in a bit short.
static DfcTypeAFrame request_on_air(const TraceFrame* frame) {
    DfcTypeAFrame sent = {0};
    size_t bits = air_bits(frame);
    if(is_packed(frame)) {
        for(size_t i = 0; i < bits; i++) {
            bool bit = stored_bit(frame->data, i);
            if(i % 9 == 8)
                dfc_type_a_set_parity_bit(&sent, i / 9, bit);
            else
                sent.data[i / 9] |= (uint8_t)(bit << (i % 9));
        }
        sent.bits = (uint16_t)(bits - bits / 9 - (bits % 9 == 8 && bits > 8));
        return sent;
    }
    memcpy(sent.data, frame->data, frame->length);
    memcpy(sent.parity, frame->parity, (frame->length + 7) / 8);
    sent.bits = (uint16_t)(bits - bits / 9);
    munit_assert_size(frame->length, ==, (sent.bits + 7u) / 8);
    return sent;
}

// The rest of an octet that anticollision stopped in, its parity bit, and the
// whole octets after it. The recorder stores that run from its first bit on.
static bool split_reply_matches(const DfcTypeAFrame* actual, const TraceFrame* expected) {
    size_t index = 0, count = (actual->bits + 7u) / 8;
    for(size_t i = 0; i < count; i++) {
        size_t bits = i == 0 ? actual->bits % 8 : 8;
        for(size_t j = 0; j <= bits; j++, index++) {
            bool bit = j < bits ? (actual->data[i] >> j) & 1 : dfc_type_a_parity_bit(actual, i);
            size_t octet = index / 9;
            if(octet >= expected->length) return false;
            bool stored = index % 9 < 8 ? (expected->data[octet] >> (index % 9)) & 1 :
                                          (expected->parity[octet / 8] >> (7 - octet % 8)) & 1;
            if(bit != stored) return false;
        }
    }
    return index == air_bits(expected);
}

static bool packed_reply_matches(const DfcTypeAFrame* actual, const TraceFrame* expected) {
    // The clock stops before the longest frames end.
    size_t bits = expected->duration == UINT16_MAX ? actual->bits / 8u * 9 : air_bits(expected);
    if(actual->bits % 8 != 0 || bits != actual->bits / 8u * 9 ||
       expected->length != (bits + 7) / 8)
        return false;
    for(size_t i = 0; i < bits; i++) {
        bool bit = i % 9 < 8 ? (actual->data[i / 9] >> (i % 9)) & 1 :
                               dfc_type_a_parity_bit(actual, i / 9);
        if(bit != stored_bit(expected->data, i)) return false;
    }
    return true;
}

static bool reply_matches(
    const TraceFrame* recorded,
    const DfcTypeAFrame* request,
    const DfcTypeAFrame* actual,
    const TraceFrame* expected) {
    if(!expected) return actual->bits == 0;
    bool selects = request->data[0] == 0x93 || request->data[0] == 0x95 ||
                   request->data[0] == 0x97;
    if(selects && (request->bits % 8 != 0 || (actual->bits % 8 != 0 && actual->bits != 4)))
        return actual->bits % 8 != 0 && split_reply_matches(actual, expected);
    if(air_bits(expected) == 4)
        return actual->bits == 4 && actual->data[0] == (expected->data[0] & 0x0F);
    if(is_packed(recorded)) return packed_reply_matches(actual, expected);
    if(actual->bits != expected->length * 8 ||
       memcmp(actual->data, expected->data, expected->length) != 0)
        return false;
    for(size_t i = 0; i < expected->length; i++) {
        if(dfc_type_a_parity_bit(actual, i) != ((expected->parity[i / 8] >> (7 - i % 8)) & 1))
            return false;
    }
    return true;
}

static void print_octets(const char* label, const uint8_t* data, size_t length) {
    printf(" %s ", label);
    if(length == 0) printf("silence");
    for(size_t i = 0; i < length; i++)
        printf("%02X", data[i]);
}

static bool is_wake_up(const TraceFrame* frame) {
    return air_bits(frame) == 7 && (frame->data[0] == 0x26 || frame->data[0] == 0x52);
}

// Replays a recording. `odd` lists the frames, in order, whose answer nothing could
// reproduce. The card still gets those, and each must still differ.
static void replay_session(Replay* replay, const char* name, const char* odd) {
    static uint8_t trace[TRACE_MAX];
    const Family* family = replay->family;
    size_t length = read_trace(family->root, name, trace, sizeof(trace));

    family->field_off();
    dfc_follower_start(family->followed);
    if(family->begin) family->begin(trace, length);
    size_t offset = 0, index = 0;
    bool powered = false; // The card has answered in this field
    uint32_t hears_from = 0; // After a refusal
    TraceFrame request, next;
    bool more = next_frame(trace, length, &offset, &request);
    munit_assert_true(more);
    while(more) {
        munit_assert_false(request.from_card);
        munit_assert_size(request.length, <=, DFC_TYPE_A_FRAME_MAX);
        more = next_frame(trace, length, &offset, &next);
        const TraceFrame* expected = more && next.from_card ? &next : NULL;
        // The reader calls until the field has brought the card up.
        if(!expected && is_wake_up(&request) && (!powered || request.start < hears_from)) {
            index++;
            request = next;
            continue;
        }
        powered |= expected != NULL;

        DfcTypeAFrame sent = request_on_air(&request), reply;
        dfc_host_clear_random_buffer();
        if(expected) family->prepare(&request, expected);
        dfc_follower_request(&sent);
        family->exchange(&sent, &reply);
        bool matches = reply_matches(&request, &sent, &reply, expected);
        dfc_follower_answer(&reply);
        if(odd && strtoul(odd, NULL, 10) == index) {
            if(matches) munit_errorf("%s frame %zu matches after all", name, index);
            odd = strchr(odd, ',');
            if(odd) odd++;
        } else if(!matches) {
            if(replay->failed++ < REPORTED_MAX) {
                printf("%s frame %zu:", name, index);
                print_octets("sent", request.data, request.length);
                print_octets(
                    "captured", expected ? expected->data : NULL, expected ? expected->length : 0);
                print_octets("emulated", reply.data, (reply.bits + 7u) / 8);
                printf("\n");
            }
            return;
        }
        if(expected) {
            replay->replies += matches;
            bool deaf = family->is_deaf_after && family->is_deaf_after(expected, &reply);
            hears_from = deaf ? expected->start + expected->duration + family->deaf_ticks : 0;
            index++;
            more = next_frame(trace, length, &offset, &next);
        }
        index++;
        request = next;
    }
    if(odd) munit_errorf("%s has no frame %s to answer", name, odd);
    replay->replayed++;
}

// Set to start each session from a credential file of the card as it stands. What
// the file leaves out then shows as a wrong reply.
static bool from_files;

// The card, by way of the text and binary encodings.
static void through_files(DfcMifareFile* file, DfcMifare* card) {
    static uint8_t binary[8192], storage[DFC_MIFARE_STORAGE_MAX];
    static char text[32768];
    size_t length = 0;
    file->uid_provenance = DfcUidProvenanceReal;
    munit_assert_int(dfc_mifare_der_encode(file, binary, sizeof(binary), &length), ==, DfcModelOk);
    munit_assert_int(dfc_mifare_der_decode(file, binary, length), ==, DfcModelOk);
    munit_assert_int(dfc_mifare_text_write(file, text, sizeof(text), &length), ==, DfcTextOk);
    munit_assert_int(
        dfc_mifare_text_parse(file, text, length, storage, sizeof(storage), NULL), ==, DfcTextOk);
    munit_assert_int(dfc_mifare_file_open(file, card), ==, DfcModelOk);
}

#define CLASSIC_ROOT "vectors/classic/"

static DfcMfc classic;
static uint8_t classic_memory[DUMP_BLOCKS_MAX * DFC_MFC_BLOCK_LENGTH];

// The challenge the card must draw to send the recorded one. A later login in a
// session sends it encrypted, and only the sector key recovers it. A wrong key
// cannot hide here: the reply's parity and the reader's answer both depend on it.
static void queue_classic_nonce(
    const DfcMfc* card,
    uint8_t command,
    uint8_t block,
    const uint8_t drawn[4]) {
    const DfcMfcConfig* config = &card->config;
    // Only these bits of a login matter to a card with loose opcodes.
    if(config->behavior.loose_opcodes && (command & 0xF0) == 0x60) command &= 0x65;
    bool backdoor = config->behavior.has_backdoor_key && (command & 0xFE) == 0x64;
    if((command & 0xFE) != 0x60 && !backdoor) return;
    const uint8_t* uid = config->identity.uid + config->identity.uid_length - 4;
    uint8_t nonce[4];
    memcpy(nonce, drawn, sizeof(nonce));
    if(card->encrypted && block < config->block_count) {
        size_t trailer = block | (block < 128 ? 3u : 15u);
        const uint8_t* key =
            backdoor ? config->behavior.backdoor_key :
                       config->memory + trailer * DFC_MFC_BLOCK_LENGTH + (command & 1 ? 10 : 0);
        DfcCrypto1 cipher;
        dfc_crypto1_init(&cipher, key);
        for(size_t i = 0; i < sizeof(nonce); i++)
            nonce[i] ^= dfc_crypto1_byte(&cipher, drawn[i] ^ uid[i], true);
    }
    if(config->behavior.nonce == DfcMfcNonceWeak ||
       (config->behavior.nonce == DfcMfcNonceStatic && card->nested)) {
        // Winding the generator round its whole period but 32 steps finds the
        // seed. A challenge it could not have made will not match the reply.
        uint32_t value = (uint32_t)nonce[0] << 24 | (uint32_t)nonce[1] << 16 |
                         (uint32_t)nonce[2] << 8 | nonce[3];
        uint32_t seed = dfc_crypto1_successor(value, 65535 - 32);
        uint8_t draw[2] = {(uint8_t)(seed >> 8), (uint8_t)seed};
        dfc_host_set_random_buffer(draw, sizeof(draw));
    } else if(config->behavior.nonce == DfcMfcNonceRandom) {
        dfc_host_set_random_buffer(nonce, sizeof(nonce));
    }
}

static uint16_t classic_nested[18];

static bool start_classic(char* arguments) {
    char type[8], uid[16], atqa[8], sak[4], nonce[32];
    int used = 0;
    munit_assert_int(
        sscanf(arguments, "%7s %15s %7s %3s %31s%n", type, uid, atqa, sak, nonce, &used), ==, 5);
    bool clone = false; // Something no card from NXP does
    DfcMfcConfig config = {.memory = classic_memory};
    config.type = strcmp(type, "mini") == 0 ? DfcMfcMini :
                  strcmp(type, "4k") == 0   ? DfcMfc4K :
                                              DfcMfc1K;
    config.block_count = dfc_mfc_block_count(config.type);
    config.identity.uid_length =
        (uint8_t)parse_hex(uid, config.identity.uid, sizeof(config.identity.uid));
    munit_assert_size(parse_hex(atqa, config.identity.atqa, 2), ==, 2);
    munit_assert_size(parse_hex(sak, &config.identity.sak, 1), ==, 1);
    if(strcmp(nonce, "weak") == 0) {
        config.behavior.nonce = DfcMfcNonceWeak;
    } else if(strncmp(nonce, "static=", 7) == 0) {
        clone = true;
        config.behavior.nonce = DfcMfcNonceStatic;
        // One challenge, or one for each key.
        char* end;
        config.behavior.static_nonce = (uint32_t)strtoul(nonce + 7, &end, 16);
        config.behavior.static_nonce_b = *end == '/' ? (uint32_t)strtoul(end + 1, NULL, 16) :
                                                       config.behavior.static_nonce;
    } else {
        munit_assert_string_equal(nonce, "random");
    }
    for(char* word = strtok(arguments + used, " "); word; word = strtok(NULL, " ")) {
        clone |= strcmp(word, "set-mod-type") != 0 && strcmp(word, "originality-sectors") != 0;
        if(strcmp(word, "key-b-reads") == 0)
            config.behavior.readable_key_b_has_access = true;
        else if(strcmp(word, "challenge-past-end") == 0)
            config.behavior.challenge_past_end = true;
        else if(strcmp(word, "refuses-failed-login") == 0)
            config.behavior.refuses_failed_login = true;
        else if(strcmp(word, "set-mod-type") == 0)
            config.behavior.set_mod_type = true;
        else if(strcmp(word, "refuses-with-5") == 0)
            config.behavior.refuses_with_5 = true;
        else if(strcmp(word, "gen1a") == 0)
            config.behavior.gen1a_backdoor = true;
        else if(strcmp(word, "silent-on-damage") == 0)
            config.behavior.silent_on_damage = true;
        else if(strcmp(word, "refuses-in-clear") == 0)
            config.behavior.refuses_in_clear = true;
        else if(strcmp(word, "loose-opcodes") == 0)
            config.behavior.loose_opcodes = true;
        else if(strcmp(word, "fm11rf32n") == 0)
            config.behavior.fm11rf32n = true;
        else if(strcmp(word, "sak-in-cascade") == 0)
            config.behavior.sak_in_cascade = true;
        else if(strcmp(word, "originality-sectors") == 0)
            config.block_count += 8;
        else if(strcmp(word, "hidden-sectors") == 0)
            config.hidden_sectors = true;
        else if(strncmp(word, "backdoor-key=", 13) == 0) {
            config.behavior.has_backdoor_key = true;
            munit_assert_size(parse_hex(word + 13, config.behavior.backdoor_key, 6), ==, 6);
        } else
            munit_errorf("unknown behaviour %s", word);
    }
    if(config.hidden_sectors) config.block_count += 8;
    memset(classic_nested, 0, sizeof(classic_nested));
    memset(classic_memory, 0, sizeof(classic_memory));
    munit_assert_int(dfc_mfc_init(&classic, &config), ==, CLONES || !clone);
    return CLONES || !clone;
}

static void load_blank_blocks(uint8_t* memory, size_t block_count, const char* block0) {
    static const uint8_t trailer[DFC_MFC_BLOCK_LENGTH] = {
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0x07,
        0x80,
        0x69,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF};
    for(size_t block = 3; block < block_count; block += block < 127 ? 4 : 16)
        memcpy(memory + block * DFC_MFC_BLOCK_LENGTH, trailer, sizeof(trailer));
    munit_assert_size(parse_hex(block0, memory, DFC_MFC_BLOCK_LENGTH), ==, 16);
}

static void load_classic_dump(const char* name) {
    size_t length = read_file(CLASSIC_ROOT, name, classic_memory, sizeof(classic_memory));
    // Hidden sectors come from another file.
    if(classic.config.hidden_sectors) return;
    // A 1K dump may include the two originality sectors.
    DfcMfcConfig config = classic.config;
    config.block_count = length / DFC_MFC_BLOCK_LENGTH;
    munit_assert_size(length % DFC_MFC_BLOCK_LENGTH, ==, 0);
    munit_assert_true(dfc_mfc_init(&classic, &config));
}

// What the card holds must be what was read from it at this point. A backdoor reads keys
// as zero. A dump as long as the two hidden sectors is of those.
static void expect_classic_memory(const char* name, bool masked) {
    static uint8_t dump[sizeof(classic_memory)], held[sizeof(classic_memory)];
    const size_t hidden = classic.config.hidden_sectors ? 8 * DFC_MFC_BLOCK_LENGTH : 0;
    const size_t plain = classic.config.block_count * DFC_MFC_BLOCK_LENGTH - hidden;
    const size_t length = read_file(CLASSIC_ROOT, name, dump, sizeof(dump));
    munit_assert_true(length == plain || (hidden && length == hidden));
    memcpy(held, classic_memory + (length == plain ? 0 : plain), length);
    for(size_t i = 0; masked && i < length; i++)
        if(i % 64 >= 48 && (i % 16 < 6 || i % 16 >= 10)) held[i] = 0;
    munit_assert_memory_equal(length, held, dump);
}

static bool classic_entry(const char* word, char* arguments) {
    if(strcmp(word, "blank") == 0) {
        load_blank_blocks(classic_memory, classic.config.block_count, arguments);
    } else if(strcmp(word, "dump") == 0) {
        load_classic_dump(arguments);
    } else if(strcmp(word, "block") == 0) {
        char* bytes;
        unsigned long block = strtoul(arguments, &bytes, 10);
        munit_assert_size(block, <, classic.config.block_count);
        munit_assert_size(
            parse_hex(bytes + 1, classic_memory + block * DFC_MFC_BLOCK_LENGTH, 16), ==, 16);
        if(block == 0) memcpy(classic.config.identity.uid, classic_memory, 4);
    } else if(strcmp(word, "nested") == 0) {
        char* next = arguments;
        for(size_t i = 0; *next; i++) {
            munit_assert_size(i, <, 18);
            classic_nested[i] = (uint16_t)strtoul(next, &next, 16);
        }
        classic.config.nested_seeds = classic_nested;
    } else if(strcmp(word, "expect") == 0) {
        expect_classic_memory(arguments, false);
    } else if(strcmp(word, "expect-masked") == 0) {
        expect_classic_memory(arguments, true);
    } else {
        return false;
    }
    return true;
}

static void
    prepare_login(const DfcMfc* card, const TraceFrame* request, const TraceFrame* expected) {
    DfcTypeAFrame sent = request_on_air(request), drawn = request_on_air(expected);
    if(dfc_type_a_octets(&sent) != 4 || dfc_type_a_octets(&drawn) != 4) return;
    // Follow the cipher on a copy to see which key a login asks for.
    DfcCrypto1 cipher = card->cipher;
    uint8_t plain[2] = {sent.data[0], sent.data[1]};
    for(size_t i = 0; card->encrypted && i < sizeof(plain); i++)
        plain[i] ^= dfc_crypto1_byte(&cipher, 0, false);
    queue_classic_nonce(card, plain[0], plain[1], drawn.data);
}

static void prepare_classic(const TraceFrame* request, const TraceFrame* expected) {
    prepare_login(&classic, request, expected);
}

static void exchange_classic(const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    dfc_mfc_exchange(&classic, request, reply);
}

static void classic_through_files(void) {
    const DfcMfcConfig* config = &classic.config;
    const DfcMfcBehavior* behavior = &config->behavior;
    static const uint8_t types[] = {
        [DfcMfcMini] = DfcCardMini, [DfcMfc1K] = DfcCardClassic1K, [DfcMfc4K] = DfcCardClassic4K};
    static DfcMifareFile file;
    static DfcMifare card;
    file = (DfcMifareFile){
        .card_type = types[config->type],
        .identity = config->identity,
        .behavior =
            (behavior->nonce == DfcMfcNonceWeak ? DFC_MIFARE_WEAK_NONCE : 0) |
            (behavior->nonce == DfcMfcNonceStatic ? DFC_MIFARE_STATIC_NONCE : 0) |
            (behavior->readable_key_b_has_access ? DFC_MIFARE_READABLE_KEY_B_HAS_ACCESS : 0) |
            (behavior->refuses_failed_login ? DFC_MIFARE_REFUSES_FAILED_LOGIN : 0) |
            (behavior->challenge_past_end ? DFC_MIFARE_CHALLENGE_PAST_END : 0) |
            (behavior->set_mod_type ? DFC_MIFARE_SET_MOD_TYPE : 0) |
            (behavior->refuses_with_5 ? DFC_MIFARE_REFUSES_WITH_5 : 0) |
            (behavior->gen1a_backdoor ? DFC_MIFARE_GEN1A_BACKDOOR : 0) |
            (behavior->silent_on_damage ? DFC_MIFARE_SILENT_ON_DAMAGE : 0) |
            (behavior->loose_opcodes ? DFC_MIFARE_LOOSE_OPCODES : 0) |
            (behavior->refuses_in_clear ? DFC_MIFARE_REFUSES_IN_CLEAR : 0) |
            (behavior->fm11rf32n ? DFC_MIFARE_FM11RF32N : 0) |
            (behavior->sak_in_cascade ? DFC_MIFARE_SAK_IN_CASCADE : 0) |
            (behavior->has_backdoor_key ? DFC_MIFARE_HAS_BACKDOOR_KEY : 0) |
            (config->hidden_sectors ? DFC_MIFARE_HIDDEN_SECTORS : 0),
        .static_nonce = behavior->static_nonce,
        .static_nonce_b = behavior->static_nonce_b,
        .memory = classic_memory,
        .memory_length = config->block_count * DFC_MFC_BLOCK_LENGTH,
    };
    memcpy(file.backdoor_key, behavior->backdoor_key, sizeof(file.backdoor_key));
    if(config->nested_seeds) {
        file.nested_seed_count = (uint8_t)dfc_mifare_classic_sectors(config->block_count);
        memcpy(file.nested_seeds, config->nested_seeds, 2u * file.nested_seed_count);
    }
    through_files(&file, &card);
    classic = card.card.classic;
    memcpy(classic_memory, file.memory, file.memory_length);
    classic.config.memory = classic_memory;
    if(file.nested_seed_count) {
        memcpy(classic_nested, file.nested_seeds, 2u * file.nested_seed_count);
        classic.config.nested_seeds = classic_nested;
    }
}

static void classic_field_off(void) {
    if(from_files) classic_through_files();
    dfc_mfc_field_off(&classic);
}

static const Family classic_family = {
    .root = CLASSIC_ROOT,
    .start_card = start_classic,
    .entry = classic_entry,
    .prepare = prepare_classic,
    .exchange = exchange_classic,
    .field_off = classic_field_off,
    .followed = {.classic = &classic},
    .sessions = 6297,
    .replies = 60667,
    .skipped = 3136,
    .nxp_sessions = 2455,
    .nxp_replies = 29082,
    .requests = 64528,
    .nxp_requests = 33514,
    .puzzling = 1, // A wrong check octet after the UID
};

static DfcMfu ultralight;
static DfcMfuRecord ultralight_record;
static uint8_t ultralight_memory[DFC_MFU_PAGES_MAX * DFC_MFU_PAGE_LENGTH];

static bool start_ultralight(char* arguments) {
    char type[12], uid[16], atqa[8], sak[4];
    int used = 0;
    munit_assert_int(sscanf(arguments, "%11s %15s %7s %3s%n", type, uid, atqa, sak, &used), ==, 4);
    bool clone = false; // Every mark is of a copy
    DfcMfuConfig config = {.memory = ultralight_memory, .record = &ultralight_record};
    DfcTypeAIdentity* identity = &config.identity;
    identity->uid_length = (uint8_t)parse_hex(uid, identity->uid, sizeof(identity->uid));
    munit_assert_size(parse_hex(atqa, identity->atqa, 2), ==, 2);
    munit_assert_size(parse_hex(sak, &identity->sak, 1), ==, 1);
    if(strcmp(type, "original") == 0) {
        config.type = DfcMfuOriginal;
        config.page_count = 16;
    } else if(strcmp(type, "c") == 0) {
        config.type = DfcMfuC;
        config.page_count = 48;
    } else if(strcmp(type, "ev1-48") == 0 || strcmp(type, "ev1-128") == 0) {
        config.type = DfcMfuEv1;
        config.page_count = strcmp(type, "ev1-48") == 0 ? 20 : 41;
    } else {
        munit_assert_string_equal(type, "aes");
        config.type = DfcMfuAes;
        config.page_count = 60;
    }
    for(char* word = strtok(arguments + used, " "); word; word = strtok(NULL, " ")) {
        clone = true;
        if(strcmp(word, "ignores-unknown") == 0)
            config.behavior.ignores_unknown_commands = true;
        else if(strcmp(word, "refuses-signature") == 0)
            config.behavior.refuses_read_signature = true;
        else if(strcmp(word, "full-counter-takes-zero") == 0)
            config.behavior.full_counter_takes_zero = true;
        else if(strcmp(word, "refuses-failed-login") == 0)
            config.behavior.refuses_failed_login = true;
        else
            munit_errorf("unknown behaviour %s", word);
    }
    memset(ultralight_memory, 0, sizeof(ultralight_memory));
    memset(&ultralight_record, 0, sizeof(ultralight_record));
    // The manufacturer pages follow from the UID.
    const uint8_t* id = identity->uid;
    memcpy(ultralight_memory, id, 3);
    ultralight_memory[3] = 0x88 ^ id[0] ^ id[1] ^ id[2];
    memcpy(ultralight_memory + 4, id + 3, 4);
    ultralight_memory[8] = id[3] ^ id[4] ^ id[5] ^ id[6];
    ultralight_memory[9] = 0x48;
    munit_assert_int(dfc_mfu_init(&ultralight, &config), ==, CLONES || !clone);
    return CLONES || !clone;
}

static bool ultralight_entry(const char* word, char* arguments) {
    if(strcmp(word, "page") == 0) {
        char* bytes;
        size_t offset = strtoul(arguments, &bytes, 16) * DFC_MFU_PAGE_LENGTH;
        size_t capacity = ultralight.config.page_count * DFC_MFU_PAGE_LENGTH;
        munit_assert_size(offset, <, capacity);
        parse_hex(bytes + 1, ultralight_memory + offset, capacity - offset);
    } else if(strcmp(word, "key") == 0) {
        uint8_t key[16];
        munit_assert_size(parse_hex(arguments, key, sizeof(key)), ==, sizeof(key));
        // A key is stored from its last octet: each half on its own for 3DES.
        bool des = ultralight.config.type == DfcMfuC;
        size_t part = des ? 8 : 16;
        uint8_t* stored = ultralight_memory + (des ? 0x2C : 0x30) * DFC_MFU_PAGE_LENGTH;
        for(size_t i = 0; i < sizeof(key); i++)
            stored[i] = key[i - i % part + part - 1 - i % part];
    } else if(strcmp(word, "expect") == 0) {
        // The Proxmark3 client puts what it knows of the card in front of the pages.
        enum {
            HeaderLength = 56
        };
        static uint8_t dump[HeaderLength + sizeof(ultralight_memory)];
        const size_t pages = ultralight.config.page_count * DFC_MFU_PAGE_LENGTH;
        munit_assert_size(
            read_file(family_root, arguments, dump, sizeof(dump)), ==, HeaderLength + pages);
        munit_assert_memory_equal(pages, ultralight_memory, dump + HeaderLength);
    } else if(strcmp(word, "version") == 0) {
        munit_assert_size(parse_hex(arguments, ultralight_record.version, 8), ==, 8);
    } else if(strcmp(word, "signature") == 0) {
        munit_assert_size(
            parse_hex(arguments, ultralight_record.signature, 48),
            ==,
            ultralight.config.type == DfcMfuAes ? 48 : 32);
    } else {
        return false;
    }
    return true;
}

// The random UID in a recording, which the card draws as it wakes.
static uint8_t random_uid[3];

static void begin_ultralight(const uint8_t* trace, size_t length) {
    size_t offset = 0;
    TraceFrame frame;
    memset(random_uid, 0, sizeof(random_uid));
    while(next_frame(trace, length, &offset, &frame)) {
        if(!frame.from_card || frame.length != 5 || frame.data[0] != 0x08) continue;
        memcpy(random_uid, frame.data + 1, sizeof(random_uid));
        return;
    }
}

// Decrypting the recorded challenge under the card's key gives the draw behind
// it. With a wrong key the challenge still matches, but the answer to the
// reader's token cannot.
static void prepare_ultralight(const TraceFrame* request, const TraceFrame* expected) {
    size_t length = ultralight.config.type == DfcMfuAes ? 16 : 8;
    if(is_wake_up(request)) dfc_host_set_random_buffer(random_uid, sizeof(random_uid));
    if(request->data[0] != 0x1A || expected->length != length + 3) return;
    uint8_t iv[16] = {0}, challenge[16];
    munit_assert_true(dfc_cipher_cbc(
        length == 16 ? DfcCipherAes : DfcCipherDes,
        false,
        ultralight.keys[request->data[1]],
        sizeof(ultralight.keys[0]),
        iv,
        expected->data + 1,
        challenge,
        length));
    dfc_host_set_random_buffer(challenge, length);
}

static void exchange_ultralight(const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    dfc_mfu_exchange(&ultralight, request, reply);
}

static void ultralight_through_files(void) {
    const DfcMfuConfig* config = &ultralight.config;
    const DfcMfuBehavior* behavior = &config->behavior;
    static DfcMifareFile file;
    static DfcMifare card;
    file = (DfcMifareFile){
        .card_type = (uint8_t)(DfcCardUltralight + (config->type - DfcMfuOriginal)),
        .identity = config->identity,
        .behavior =
            (behavior->ignores_unknown_commands ? DFC_MIFARE_IGNORES_UNKNOWN_COMMANDS : 0) |
            (behavior->refuses_failed_login ? DFC_MIFARE_REFUSES_FAILED_LOGIN : 0) |
            (behavior->refuses_read_signature ? DFC_MIFARE_REFUSES_READ_SIGNATURE : 0) |
            (behavior->full_counter_takes_zero ? DFC_MIFARE_FULL_COUNTER_TAKES_ZERO : 0),
        .memory = ultralight_memory,
        .memory_length = config->page_count * DFC_MFU_PAGE_LENGTH,
        .ultralight = ultralight_record,
    };
    through_files(&file, &card);
    ultralight_record = file.ultralight;
    memcpy(ultralight_memory, file.memory, file.memory_length);
    ultralight = card.card.ultralight;
    ultralight.config.memory = ultralight_memory;
    ultralight.config.record = &ultralight_record;
}

static void ultralight_field_off(void) {
    if(from_files) ultralight_through_files();
    dfc_mfu_field_off(&ultralight);
}

static bool is_refusal(const TraceFrame* captured, const DfcTypeAFrame* reply) {
    // Of four bits that end anticollision, the last is parity.
    return air_bits(captured) == 4 && reply->bits == 4 && captured->data[0] != DFC_TYPE_A_ACK;
}

#define ULTRALIGHT_FAMILY(                       \
    directory,                                   \
    session_count,                               \
    reply_count,                                 \
    skip_count,                                  \
    nxp_session_count,                           \
    nxp_reply_count,                             \
    request_count,                               \
    nxp_request_count)                           \
    {                                            \
        .root = "vectors/" directory "/",        \
        .is_deaf_after = is_refusal,             \
        .deaf_ticks = DEAF_TICKS,                \
        .start_card = start_ultralight,          \
        .entry = ultralight_entry,               \
        .begin = begin_ultralight,               \
        .prepare = prepare_ultralight,           \
        .exchange = exchange_ultralight,         \
        .field_off = ultralight_field_off,       \
        .followed = {.ultralight = &ultralight}, \
        .sessions = session_count,               \
        .replies = reply_count,                  \
        .skipped = skip_count,                   \
        .nxp_sessions = nxp_session_count,       \
        .nxp_replies = nxp_reply_count,          \
        .requests = request_count,               \
        .nxp_requests = nxp_request_count,       \
    }

static const Family ultralight_families[] = {
    ULTRALIGHT_FAMILY("ultralight", 19, 108, 0, 19, 108, 106, 106),
    ULTRALIGHT_FAMILY("ultralight-c", 2924, 40667, 1, 1990, 34356, 41326, 35010),
    ULTRALIGHT_FAMILY("ultralight-ev1", 95, 566, 0, 63, 374, 570, 378),
    ULTRALIGHT_FAMILY("ultralight-aes", 7462, 80308, 0, 7462, 80308, 85819, 85819),
};

#if DFC_ENABLE_MIFARE_GEN4
#define GEN4_ROOT "vectors/gen4/"

static DfcGen4 gen4;
static uint8_t gen4_memory[DFC_GEN4_MEMORY_LENGTH], gen4_store[DFC_GEN4_MEMORY_LENGTH];
static uint8_t gen4_settings[DFC_GEN4_SETTINGS_LENGTH];

static bool start_gen4(char* arguments) {
    const DfcGen4Config config = {
        .memory = gen4_memory, .settings = gen4_settings, .store = gen4_store};
    munit_assert_size(
        parse_hex(arguments, gen4_settings, sizeof(gen4_settings)), ==, sizeof(gen4_settings));
    memset(gen4_memory, 0, sizeof(gen4_memory));
    memset(gen4_store, 0, sizeof(gen4_store));
    munit_assert_true(dfc_gen4_init(&gen4, &config));
    return true;
}

static void load_gen4_block(uint8_t* memory, const char* arguments) {
    char* bytes;
    size_t offset = strtoul(arguments, &bytes, 16) * DFC_MFC_BLOCK_LENGTH;
    munit_assert_size(offset, <, DFC_GEN4_MEMORY_LENGTH);
    munit_assert_size(
        parse_hex(bytes + 1, memory + offset, DFC_MFC_BLOCK_LENGTH), ==, DFC_MFC_BLOCK_LENGTH);
}

static bool gen4_entry(const char* word, char* arguments) {
    if(strcmp(word, "blank") == 0) {
        load_blank_blocks(gen4_memory, DFC_GEN4_BLOCKS, arguments);
        memcpy(gen4_store, gen4_memory, sizeof(gen4_store));
    } else if(strcmp(word, "block") == 0) {
        load_gen4_block(gen4_memory, arguments);
        load_gen4_block(gen4_store, arguments);
    } else if(strcmp(word, "store") == 0) {
        // The copy that a shadow mode keeps, where it differs from what is shown.
        load_gen4_block(gen4_store, arguments);
    } else if(strcmp(word, "settings") == 0) {
        munit_assert_size(
            parse_hex(arguments, gen4_settings, sizeof(gen4_settings)), ==, sizeof(gen4_settings));
    } else if(strcmp(word, "buffer") == 0) {
        // What came before in the receive buffer, which a short command stores.
        parse_hex(arguments, gen4.received, sizeof(gen4.received));
    } else {
        return false;
    }
    return true;
}

static void prepare_gen4(const TraceFrame* request, const TraceFrame* expected) {
    if(request->data[0] != 0x1A || gen4.classic.encrypted || expected->length != 11) {
        prepare_login(&gen4.classic, request, expected);
        return;
    }
    // The key as pages 2C to 2F hold it, each half from its last octet.
    uint8_t key[16], iv[8] = {0}, challenge[8];
    for(size_t i = 0; i < sizeof(key); i++) {
        size_t from = i ^ 7;
        key[i] = gen4_memory[(0x2C + from / 4) * DFC_MFC_BLOCK_LENGTH + from % 4];
    }
    munit_assert_true(dfc_cipher_cbc(
        DfcCipherDes, false, key, sizeof(key), iv, expected->data + 1, challenge, 8));
    dfc_host_set_random_buffer(challenge, sizeof(challenge));
}

static void exchange_gen4(const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    dfc_gen4_exchange(&gen4, request, reply);
}

// The card hears nothing while it stores what a report of its settings resets.
#define GEN4_DEAF_TICKS 250000

static bool is_gen4_report(const TraceFrame* captured, const DfcTypeAFrame* reply) {
    (void)reply;
    return captured->length == DFC_GEN4_SETTINGS_LENGTH + 4 &&
           memcmp(captured->data + DFC_GEN4_SETTINGS_LENGTH, "\x4F\x6B", 2) == 0;
}

static void gen4_field_off(void) {
    dfc_gen4_field_off(&gen4);
}

static const Family gen4_family = {
    .root = GEN4_ROOT,
    .is_deaf_after = is_gen4_report,
    .deaf_ticks = GEN4_DEAF_TICKS,
    .start_card = start_gen4,
    .entry = gen4_entry,
    .prepare = prepare_gen4,
    .exchange = exchange_gen4,
    .field_off = gen4_field_off,
    .followed = {.gen4 = &gen4},
    .sessions = 323,
    .replies = 17189,
    .requests = 19989,
};
#endif

static void list_session(const char* name) {
    for(size_t i = 0; i < listed_count; i++) {
        if(strcmp(listed[i], name) == 0) munit_errorf("%s is listed twice", name);
    }
    munit_assert_size(listed_count, <, SESSION_MAX);
    munit_assert_size(strlen(name), <, SESSION_NAME);
    strcpy(listed[listed_count++], name);
}

// Every recording below a directory.
static size_t count_captures(const char* path) {
    size_t count = 0;
    DIR* directory = opendir(path);
    if(!directory) return 0;
    for(struct dirent* entry; (entry = readdir(directory));) {
        if(entry->d_name[0] == '.') continue;
        size_t length = strlen(entry->d_name);
        if(strchr(entry->d_name, '.')) {
            if(length > 6 && strcmp(entry->d_name + length - 6, ".trace") == 0) count++;
            continue;
        }
        char child[512];
        munit_assert_int(
            snprintf(child, sizeof(child), "%s/%s", path, entry->d_name), <, (int)sizeof(child));
        count += count_captures(child);
    }
    closedir(directory);
    return count;
}

// A recorder read more than once in one field saves the session so far each
// time. The longest copy is replayed, and must contain the shorter ones.
static void check_prefix(const char* root, char* names) {
    static uint8_t shorter[TRACE_MAX], longer[TRACE_MAX];
    char* whole = strchr(names, ' ');
    munit_assert_not_null(whole);
    *whole++ = '\0';
    size_t length = read_trace(root, names, shorter, sizeof(shorter));
    munit_assert_size(length, <, read_trace(root, whole, longer, sizeof(longer)));
    munit_assert_memory_equal(length, shorter, longer);
    list_session(names);
}

static MunitResult replay_family(const Family* family) {
    Replay replay = {.family = family};
    unsigned contained = 0;
    bool supported = false;
    char path[128], line[256];
    listed_count = 0;
    family_root = family->root;
    snprintf(path, sizeof(path), "%sreplay/sessions.txt", family->root);
    FILE* list = fopen(path, "r");
    munit_assert_not_null(list);
    while(fgets(line, sizeof(line), list)) {
        munit_assert_not_null(strchr(line, '\n'));
        line[strcspn(line, "\n")] = '\0';
        if(line[0] == '#' || line[0] == '\0') continue;
        char* arguments = strchr(line, ' ');
        munit_assert_not_null(arguments);
        *arguments++ = '\0';
        if(strcmp(line, "card") == 0) {
            supported = family->start_card(arguments);
            replay.ready = true;
            continue;
        }
        munit_assert_true(replay.ready);
        const bool run = strcmp(line, "run") == 0, except = strcmp(line, "except") == 0;
        if(!supported && (run || except)) {
            arguments[strcspn(arguments, " ")] = '\0';
            list_session(arguments);
            replay.left_out++;
        } else if(run) {
            list_session(arguments);
            replay_session(&replay, arguments, NULL);
        } else if(except) {
            // All of the session but the frames named, and why.
            char* odd = strchr(arguments, ' ');
            munit_assert_not_null(odd);
            *odd++ = '\0';
            char* reason = strchr(odd, ' ');
            munit_assert_not_null(reason);
            *reason = '\0';
            list_session(arguments);
            replay_session(&replay, arguments, odd);
        } else if(strcmp(line, "prefix") == 0) {
            check_prefix(family->root, arguments);
            contained++;
        } else if(strcmp(line, "skip") == 0) {
            char* reason = strchr(arguments, ' ');
            munit_assert_not_null(reason);
            *reason = '\0';
            list_session(arguments);
            replay.skipped++;
        } else if(supported && !family->entry(line, arguments)) {
            munit_errorf("unknown entry %s", line);
        }
    }
    fclose(list);
    dfc_host_clear_random_buffer();
    printf(
        "%s %u sessions replayed, %u contained in them, %u card replies matched, "
        "%u failed, %u skipped, %u of cards left out\n",
        family->root,
        replay.replayed,
        contained,
        replay.replies,
        replay.failed,
        replay.skipped,
        replay.left_out);
    DfcFollowed read = dfc_follower_take_totals();
    printf(
        "%s our reader sent %u of the requests, finished %u operations, had %u refused "
        "and %u answers it could not accept. It gave its caller the right data %u times and "
        "refused %u altered answers\n",
        family->root,
        read.frames,
        read.finished,
        read.refused,
        read.puzzled,
        read.compared,
        read.altered);
    if(!family->followed.gen4) munit_assert_uint(read.compared, >, 0);
    munit_assert_uint(read.altered, >=, read.finished / 2);
    munit_assert_uint(read.frames, ==, CLONES ? family->requests : family->nxp_requests);
    munit_assert_uint(read.puzzled, ==, CLONES ? family->puzzling : 0);
    munit_assert_uint(replay.failed, ==, 0);
    munit_assert_uint(replay.replayed + replay.left_out, ==, family->sessions);
    munit_assert_uint(replay.replayed, ==, CLONES ? family->sessions : family->nxp_sessions);
    munit_assert_uint(replay.replies, ==, CLONES ? family->replies : family->nxp_replies);
    munit_assert_uint(replay.skipped, ==, family->skipped);
    snprintf(path, sizeof(path), "%shardware", family->root);
    munit_assert_size(listed_count, >, 0);
    munit_assert_size(listed_count, ==, count_captures(path));
    return MUNIT_OK;
}

static MunitResult test_classic_sessions(const MunitParameter params[], void* data) {
    (void)params;
    from_files = data != NULL;
    return replay_family(&classic_family);
}

static MunitResult test_ultralight_sessions(const MunitParameter params[], void* data) {
    (void)params;
    from_files = data != NULL;
    for(size_t i = 0; i < sizeof(ultralight_families) / sizeof(ultralight_families[0]); i++)
        replay_family(&ultralight_families[i]);
    return MUNIT_OK;
}

#if DFC_ENABLE_MIFARE_GEN4
static MunitResult test_gen4_sessions(const MunitParameter params[], void* data) {
    (void)params;
    from_files = data != NULL;
    return replay_family(&gen4_family);
}
#endif

static void* use_files(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    return &from_files;
}

static MunitTest tests[] = {
    {"/classic", test_classic_sessions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/ultralight", test_ultralight_sessions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if DFC_ENABLE_MIFARE_GEN4
    {"/gen4", test_gen4_sessions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {"/classic-from-files", test_classic_sessions, use_files, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/ultralight-from-files",
     test_ultralight_sessions,
     use_files,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/mifare-replay", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
