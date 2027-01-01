/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_gen4.h"

#if DFC_ENABLE_MIFARE_GEN4

#include <string.h>

#include "dfc_base.h"
#include "dfc_crypto.h"
#include "dfc_port.h"

#define CMD_SETTINGS 0xCF // The password and a function code follow
#define CMD_HALT     0x50
#define CMD_RATS     0xE0
#define CMD_AUTH_A   0x60 // GET_VERSION when it stands alone
#define CMD_AUTH_B   0x61
#define CMD_READ     0x30
#define CMD_WRITE    0xA0

#define CMD_WRITE_PAGE     0xA2
#define CMD_FAST_READ      0x3A
#define CMD_READ_COUNTER   0x39
#define CMD_CHECK_TEARING  0x3E
#define CMD_READ_SIGNATURE 0x3C
#define CMD_PASSWORD       0x1B
#define CMD_LOGIN          0x1A
#define CMD_CONTINUE       0xAF

enum {
    FN_SHADOW = 0x32,
    FN_ATS = 0x34,
    FN_ATQA_SAK = 0x35,
    FN_UID_LENGTH = 0x68,
    FN_TYPE = 0x69,
    FN_ULTRALIGHT_MODE = 0x6A,
    FN_LAST_BLOCK = 0x6B,
    FN_REPORT = 0xC6,
    FN_VERSION = 0xCC,
    FN_WRITE = 0xCD,
    FN_READ = 0xCE,
    FN_LOCK_BLOCK0 = 0xCF,
    FN_SETTINGS = 0xF0,
    FN_PASSWORD = 0xFE,
};
#define FN_OFFSET       5
#define ARGUMENTS       6
#define NAK             0x04
// The card halts at 50 00 with anything behind it, up to this length.
#define HALT_LENGTH_MAX 12
#define LAST_BLOCK      0x6B // As the card leaves the factory

// Where the pages of an Ultralight keep what has no page of its own on a real one.
#define PAGE_PASSWORD_REPLY 0x13
#define PAGE_KEY            0x2C
#define PAGE_PASSWORD       0xE5
#define PAGE_COUNTERS       0xE7
#define PAGE_SIGNATURE      0xF2
#define PAGE_VERSION        0xFA
#define PAGE_LENGTH         4
#define FAST_READ_PAGES     64 // The reply buffer, which a longer one runs round

static uint8_t* block_at(const DfcGen4* card, uint8_t block) {
    return card->config.memory + (size_t)block * DFC_MFC_BLOCK_LENGTH;
}

static uint8_t* stored_at(const DfcGen4* card, uint8_t block) {
    return card->config.store ? card->config.store + (size_t)block * DFC_MFC_BLOCK_LENGTH : NULL;
}

static bool is_ultralight(const DfcGen4* card) {
    return card->active[DfcGen4Ultralight] == 1;
}

// Whether a reader's write goes only to the store.
static bool hides(const DfcGen4* card) {
    uint8_t shadow = card->config.settings[DfcGen4Shadow];
    return shadow == DFC_GEN4_SHADOW_READ_ONCE || shadow > DFC_GEN4_SHADOW_RESTORE;
}

// A block that was written where it shows. The two quiet modes store it as well.
static void block_written(DfcGen4* card, uint8_t block) {
    uint8_t shadow = card->config.settings[DfcGen4Shadow];
    bool both = shadow == DFC_GEN4_SHADOW_KEEP || shadow == DFC_GEN4_SHADOW_DEFAULT;
    if(both && card->config.store)
        memcpy(stored_at(card, block), block_at(card, block), DFC_MFC_BLOCK_LENGTH);
}

static void store_page(DfcGen4* card, uint8_t page, const uint8_t data[PAGE_LENGTH]);

static void leave_session(DfcGen4* card) {
    if(card->pending) store_page(card, card->page, card->written);
    card->pending = false;
    dfc_mfc_forget_session(&card->classic);
    card->phase = DfcGen4PhaseCommand;
    card->iso = false;
}

// What a wake-up takes over from the settings.
static void wake(DfcGen4* card) {
    DfcTypeAIdentity* identity = &card->classic.config.identity;
    memcpy(card->active, card->config.settings, sizeof(card->active));
    dfc_gen4_identity(card->active, card->config.memory, identity);
    card->classic.config.behavior.last_block = card->active[DfcGen4LastBlock];
}

void dfc_gen4_field_off(DfcGen4* card) {
    leave_session(card);
    dfc_mfc_field_off(&card->classic);
    card->classic.selection.trusts_count = true;
    card->frozen = card->deaf = card->read_once = card->has_written = false;
    wake(card);
}

bool dfc_gen4_init(DfcGen4* card, const DfcGen4Config* config) {
    if(!card) return false;
    memset(card, 0, sizeof(*card));
    DfcTypeAIdentity identity;
    if(!config || !config->memory || !config->settings ||
       !dfc_gen4_identity(config->settings, config->memory, &identity))
        return false;
    const DfcMfcConfig classic = {
        .identity = identity,
        .type = DfcMfc4K,
        .behavior = {.gen4 = true, .readable_key_b_has_access = true},
        .memory = config->memory,
        .block_count = DFC_GEN4_BLOCKS,
    };
    if(!dfc_mfc_init(&card->classic, &classic)) return false;
    card->config = *config;
    dfc_gen4_field_off(card);
    return true;
}

// The card drops out, and answers again when it is woken.
static void drop(DfcGen4* card, DfcTypeAFrame* reply) {
    leave_session(card);
    dfc_type_a_release(&card->classic.selection);
    dfc_type_a_silent(reply);
}

static void halt(DfcGen4* card) {
    leave_session(card);
    dfc_type_a_halt(&card->classic.selection);
}

static void refuse_and_drop(DfcGen4* card, DfcTypeAFrame* reply) {
    drop(card, reply);
    dfc_type_a_reply_short(reply, NAK);
}

// ---------------------------------------------------------------- settings ---

static void set_shadow(DfcGen4* card, uint8_t shadow) {
    bool returns = shadow == DFC_GEN4_SHADOW_DEFAULT &&
                   card->config.settings[DfcGen4Shadow] != DFC_GEN4_SHADOW_DEFAULT;
    if(returns && card->config.store)
        memcpy(card->config.memory, card->config.store, DFC_GEN4_MEMORY_LENGTH);
    card->config.settings[DfcGen4Shadow] = shadow;
    card->read_once = false;
}

// Carries out one of the commands. False for a code the card does not know.
static bool
    run_function(DfcGen4* card, const uint8_t* frame, size_t length, DfcTypeAFrame* reply) {
    static const uint8_t version[] = {0x00, 0x00, 0x00, 0x03, 0xA0};
    static const uint8_t done[] = {0x90, 0x00};
    static const uint8_t unknown[] = {0x4F, 0x6B}; // The same in every report
    uint8_t* settings = card->config.settings;
    const uint8_t* arguments = frame + ARGUMENTS;
    uint8_t report[DFC_GEN4_SETTINGS_LENGTH + sizeof(unknown)];
    switch(frame[FN_OFFSET]) {
    case FN_VERSION:
        dfc_type_a_reply(reply, version, sizeof(version), true);
        return true;
    case FN_READ:
        dfc_type_a_reply(reply, block_at(card, arguments[0]), DFC_MFC_BLOCK_LENGTH, true);
        return true;
    case FN_REPORT:
        memcpy(report, settings, DFC_GEN4_SETTINGS_LENGTH);
        memcpy(report + DFC_GEN4_SETTINGS_LENGTH, unknown, sizeof(unknown));
        // The report costs the card its selection and the limit of its memory.
        settings[DfcGen4LastBlock] = LAST_BLOCK;
        drop(card, reply);
        dfc_type_a_reply(reply, report, sizeof(report), true);
        return true;
    case FN_WRITE:
        memcpy(block_at(card, arguments[0]), card->received + ARGUMENTS + 1, DFC_MFC_BLOCK_LENGTH);
        block_written(card, arguments[0]);
        break;
    case FN_SHADOW:
        set_shadow(card, arguments[0]);
        break;
    case FN_ATS:
        // Beyond the new ATS it keeps whatever the buffer held.
        settings[DfcGen4AtsLength] = arguments[0] <= DFC_GEN4_ATS_MAX ? arguments[0] :
                                                                        DFC_GEN4_ATS_MAX;
        memcpy(settings + DfcGen4Ats, card->received + ARGUMENTS + 1, DFC_GEN4_ATS_MAX);
        break;
    case FN_ATQA_SAK:
        memcpy(settings + DfcGen4Atqa, card->received + ARGUMENTS, 3);
        break;
    case FN_UID_LENGTH:
        // A length it does not know was never tried.
        if(arguments[0] <= 2) settings[DfcGen4UidLength] = arguments[0];
        break;
    case FN_TYPE:
        settings[DfcGen4Ultralight] = arguments[0];
        break;
    case FN_ULTRALIGHT_MODE:
        settings[DfcGen4UltralightMode] = arguments[0];
        break;
    case FN_LAST_BLOCK:
        settings[DfcGen4LastBlock] = arguments[0];
        break;
    case FN_LOCK_BLOCK0:
        settings[DfcGen4LockBlock0] = arguments[0];
        break;
    case FN_PASSWORD:
        memcpy(settings + DfcGen4Password, card->received + ARGUMENTS, DFC_GEN4_PASSWORD_LENGTH);
        break;
    case FN_SETTINGS: {
        // Settings that no card could have are not taken. None was tried.
        if(length < ARGUMENTS + DFC_GEN4_SETTINGS_LENGTH || arguments[DfcGen4UidLength] > 2 ||
           arguments[DfcGen4AtsLength] > DFC_GEN4_ATS_MAX)
            return false;
        // A shadow mode set this way leaves the blocks as they are.
        memcpy(settings, arguments, DFC_GEN4_SETTINGS_LENGTH);
        break;
    }
    // F1 fixes the settings for good. No specimen was spent on it, so it is refused as
    // any unknown code.
    default:
        return false;
    }
    dfc_type_a_reply(reply, done, sizeof(done), true);
    return true;
}

static void settings_command(DfcGen4* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    size_t length = dfc_type_a_octets(request);
    bool overlooked = card->deaf;
    card->deaf = card->iso = false;
    if(overlooked || !dfc_type_a_parity_ok(request) || !dfc_type_a_crc_ok(request->data, length)) {
        drop(card, reply);
        return;
    }
    // Every code takes an argument from the frame, if only its CRC. One without its
    // code, with a wrong password or an unknown code freezes the card.
    memcpy(
        card->received,
        request->data,
        length < sizeof(card->received) ? length : sizeof(card->received));
    if(length < ARGUMENTS + 2 ||
       !dfc_ct_equal(
           request->data + 1, card->config.settings + DfcGen4Password, DFC_GEN4_PASSWORD_LENGTH) ||
       !run_function(card, request->data, length, reply)) {
        drop(card, reply);
        card->frozen = true;
    }
}

// -------------------------------------------------------------- Ultralight ---

// What a reader sees in a page. A block written in the read-once mode shows its new
// content this time.
static void load_page(DfcGen4* card, uint8_t page, uint8_t output[PAGE_LENGTH]) {
    bool once = card->read_once && card->once == page && card->config.store;
    memcpy(output, once ? stored_at(card, page) : block_at(card, page), PAGE_LENGTH);
    if(once) card->read_once = false;
}

static void store_page(DfcGen4* card, uint8_t page, const uint8_t data[PAGE_LENGTH]) {
    uint8_t* target = hides(card) ? stored_at(card, page) : block_at(card, page);
    if(target) {
        memcpy(target, data, PAGE_LENGTH);
    }
    if(!hides(card)) block_written(card, page);
    if(card->config.settings[DfcGen4Shadow] == DFC_GEN4_SHADOW_READ_ONCE) {
        card->read_once = true;
        card->once = page;
    }
}

static void send_pages(DfcGen4* card, uint8_t first, size_t count, DfcTypeAFrame* reply) {
    uint8_t data[FAST_READ_PAGES * PAGE_LENGTH];
    for(size_t i = 0; i < count; i++)
        load_page(card, (uint8_t)(first + i), data + i * PAGE_LENGTH);
    dfc_type_a_reply(reply, data, count * PAGE_LENGTH, true);
}

static void fast_read(DfcGen4* card, uint8_t first, uint8_t last, DfcTypeAFrame* reply) {
    // One page past the limit is still given out. The last page of all never is.
    if(first > last || last == UINT8_MAX || last > card->active[DfcGen4LastBlock] + 1) {
        refuse_and_drop(card, reply);
        return;
    }
    // Later pages take the place of earlier ones in the buffer, and only what does not
    // fill it again is sent.
    size_t count = (size_t)last - first + 1;
    size_t rest = count % FAST_READ_PAGES;
    send_pages(card, (uint8_t)(first + count - rest), rest ? rest : FAST_READ_PAGES, reply);
}

static bool login_cipher(DfcGen4* card, bool encrypt, const uint8_t* in, uint8_t* out, size_t n) {
    // Each half of the key is stored last octet first.
    uint8_t key[16];
    for(size_t i = 0; i < sizeof(key); i++) {
        size_t from = i ^ 7;
        key[i] = block_at(card, (uint8_t)(PAGE_KEY + from / PAGE_LENGTH))[from % PAGE_LENGTH];
    }
    bool ok = dfc_crypto_des_cbc(encrypt, key, sizeof(key), card->iv, in, out, n);
    dfc_secure_wipe(key, sizeof(key));
    return ok;
}

static void begin_login(DfcGen4* card, DfcTypeAFrame* reply) {
    uint8_t random[8], message[9] = {CMD_CONTINUE};
    memset(card->iv, 0, sizeof(card->iv));
    if(!dfc_random_fill(random, sizeof(random)) ||
       !login_cipher(card, true, random, message + 1, sizeof(random))) {
        drop(card, reply);
        return;
    }
    memcpy(card->iv, message + 1, sizeof(card->iv));
    card->phase = DfcGen4PhaseLogin;
    dfc_type_a_reply(reply, message, sizeof(message), true);
}

// Answers whatever the reader sent. The card never checks it, and guards nothing.
static void finish_login(DfcGen4* card, const uint8_t* token, DfcTypeAFrame* reply) {
    uint8_t clear[16], rotated[8], message[9] = {0};
    bool ok = login_cipher(card, false, token, clear, sizeof(clear));
    memcpy(rotated, clear + 1, 7);
    rotated[7] = clear[0];
    memcpy(card->iv, token + 8, sizeof(card->iv));
    if(!ok || !login_cipher(card, true, rotated, message + 1, sizeof(rotated))) {
        drop(card, reply);
        return;
    }
    dfc_type_a_reply(reply, message, sizeof(message), true);
}

// The new content of the page written last, or one from a compatibility write, does not
// show before the card is selected again.
static void write_page(DfcGen4* card, uint8_t page, bool compatibility, const uint8_t* data) {
    if(card->pending) store_page(card, card->page, card->written);
    card->pending = compatibility || (card->has_written && card->page == page);
    card->has_written = true;
    card->page = page;
    memcpy(card->written, data, sizeof(card->written));
    if(!card->pending) store_page(card, page, data);
}

// A frame that belongs to an unfinished command.
static void
    continue_command(DfcGen4* card, const uint8_t* data, size_t length, DfcTypeAFrame* reply) {
    DfcGen4Phase phase = card->phase;
    card->phase = DfcGen4PhaseCommand;
    if(phase == DfcGen4PhaseWrite && length == DFC_MFC_BLOCK_LENGTH + 2) {
        write_page(card, card->target, true, data);
        dfc_type_a_reply_short(reply, DFC_TYPE_A_ACK);
        return;
    }
    if(phase == DfcGen4PhaseLogin && length == 19 && data[0] == CMD_CONTINUE) {
        finish_login(card, data + 1, reply);
        return;
    }
    drop(card, reply);
}

// The commands that read fixed pages. False for any other.
static bool page_command(DfcGen4* card, const uint8_t* data, size_t length, DfcTypeAFrame* reply) {
    static const uint8_t torn = 0xBD; // Never torn, whichever counter
    switch(data[0]) {
    case CMD_FAST_READ:
        if(length < 4) return false;
        fast_read(card, data[1], data[2], reply);
        return true;
    case CMD_READ_COUNTER:
        dfc_type_a_reply(reply, block_at(card, PAGE_COUNTERS), 3, true);
        return true;
    case CMD_CHECK_TEARING:
        dfc_type_a_reply(reply, &torn, 1, true);
        return true;
    case CMD_READ_SIGNATURE:
        send_pages(card, PAGE_SIGNATURE, 8, reply);
        return true;
    default:
        return false;
    }
}

static void
    ultralight_command(DfcGen4* card, const uint8_t* data, size_t length, DfcTypeAFrame* reply) {
    uint8_t limit = card->active[DfcGen4LastBlock];
    bool ultralight_c = card->active[DfcGen4UltralightMode] == DFC_GEN4_MODE_ULTRALIGHT_C;
    switch(data[0]) {
    case CMD_AUTH_A:
        if(ultralight_c || length != 3) break;
        send_pages(card, PAGE_VERSION, 2, reply);
        return;
    case CMD_READ:
        if(length < 4) break;
        if(data[1] > limit) {
            refuse_and_drop(card, reply);
            return;
        }
        send_pages(card, data[1], 4, reply);
        card->deaf = true;
        return;
    case CMD_PASSWORD:
        // A short password ends in the CRC of the frame.
        if(length < 5 || memcmp(data + 1, block_at(card, PAGE_PASSWORD), PAGE_LENGTH) != 0) {
            refuse_and_drop(card, reply);
            return;
        }
        dfc_type_a_reply(reply, block_at(card, PAGE_PASSWORD_REPLY), 2, true);
        return;
    case CMD_LOGIN:
        if(!ultralight_c) break;
        begin_login(card, reply);
        return;
    case CMD_WRITE_PAGE:
        if(length != 8) break;
        if(data[1] > limit) return; // Silent, and still selected
        write_page(card, data[1], false, data + 2);
        dfc_type_a_reply_short(reply, DFC_TYPE_A_ACK);
        return;
    case CMD_WRITE:
        if(length != 4) break;
        card->phase = DfcGen4PhaseWrite;
        card->target = data[1];
        dfc_type_a_reply_short(reply, DFC_TYPE_A_ACK);
        return;
    default:
        break;
    }
    drop(card, reply);
}

// ----------------------------------------------------------------- Classic ---

typedef struct {
    uint8_t data[HALT_LENGTH_MAX];
    size_t length; // Zero for a damaged frame, and for one longer than any command
} Command;

// Decrypts a command that arrives after a login, and leaves the cipher alone.
static Command peek_command(const DfcMfc* classic, const DfcTypeAFrame* request) {
    Command command = {.length = dfc_type_a_octets(request)};
    if(command.length > sizeof(command.data)) command.length = 0;
    DfcCrypto1 cipher = classic->cipher;
    bool intact = true;
    for(size_t i = 0; i < command.length; i++) {
        command.data[i] = request->data[i] ^ dfc_crypto1_byte(&cipher, 0, false);
        bool parity = dfc_type_a_parity_bit(request, i) ^ dfc_crypto1_peek(&cipher);
        // The last bit is overlooked.
        intact &= i == command.length - 1 || request->parity_unknown ||
                  parity == dfc_type_a_odd_parity(command.data[i]);
    }
    if(!intact || !dfc_type_a_crc_ok(command.data, command.length)) command.length = 0;
    dfc_secure_wipe(&cipher, sizeof(cipher));
    return command;
}

// The commands of an Ultralight work after a login as well, and end it. True when the
// frame was one of these, or is one that the card drops out at.
static bool run_foreign_command(DfcGen4* card, const Command* command, DfcTypeAFrame* reply) {
    static const uint8_t own[] = {
        CMD_AUTH_A, CMD_AUTH_B, CMD_READ, CMD_WRITE, CMD_PASSWORD, 0xB0, 0xC0, 0xC1, 0xC2};
    if(command->length != 0 && command->data[0] == CMD_HALT) {
        halt(card);
        card->deaf = false;
        return true;
    }
    if(command->length != 4) {
        drop(card, reply);
        return true;
    }
    if(memchr(own, command->data[0], sizeof(own))) return false;
    DfcTypeAFrame clear;
    dfc_type_a_silent(&clear);
    // One it refuses was never tried after a login. Nothing is sent then.
    if(!page_command(card, command->data, command->length, &clear) ||
       dfc_type_a_octets(&clear) == 0) {
        drop(card, reply);
        return true;
    }
    DfcMfc* classic = &card->classic;
    for(size_t i = 0; i < command->length; i++)
        dfc_crypto1_byte(&classic->cipher, 0, false);
    dfc_mfc_send(classic, clear.data, dfc_type_a_octets(&clear) - 2, reply);
    classic->authenticated = false;
    return true;
}

static void classic_exchange(DfcGen4* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    DfcMfc* classic = &card->classic;
    uint8_t block = classic->block, command = 0;
    bool writes = classic->phase == DfcMfcPhaseWrite;
    bool login = classic->phase == DfcMfcPhaseLogin;
    if(classic->authenticated && classic->phase == DfcMfcPhaseCommand) {
        Command received = peek_command(classic, request);
        if(run_foreign_command(card, &received, reply)) return;
        command = received.data[0];
        block = received.data[1];
    } else if(!classic->encrypted) {
        block = request->data[1]; // Of the first login
    }
    // It does not touch a sector whose access bits are invalid.
    if(classic->phase == DfcMfcPhaseCommand && !is_ultralight(card) &&
       !dfc_mfc_access_is_valid(classic, block)) {
        drop(card, reply);
        return;
    }
    writes = writes || command == 0xB0;
    bool once = command == CMD_READ && card->read_once && card->once == block &&
                card->config.store;
    // The session engine knows one memory. It gets the hidden block for a moment.
    uint8_t kept[DFC_MFC_BLOCK_LENGTH];
    memcpy(kept, block_at(card, block), sizeof(kept));
    if(once) memcpy(block_at(card, block), stored_at(card, block), sizeof(kept));
    classic->config.behavior.block0_locked = card->config.settings[DfcGen4LockBlock0] == 1;
    dfc_mfc_exchange(classic, request, reply);
    bool acknowledged = reply->bits == 4 && classic->selection.state == DfcTypeASelected;
    if(once) {
        memcpy(block_at(card, block), kept, sizeof(kept));
        card->read_once = false;
    } else if(writes && acknowledged && hides(card)) {
        if(card->config.store) memcpy(stored_at(card, block), block_at(card, block), sizeof(kept));
        memcpy(block_at(card, block), kept, sizeof(kept));
        if(card->config.settings[DfcGen4Shadow] == DFC_GEN4_SHADOW_READ_ONCE) {
            card->read_once = true;
            card->once = block;
        }
    } else if(writes && acknowledged) {
        block_written(card, block);
    }
    // A login leaves it deaf to one settings command, unless it wrote or was halted.
    if(login && classic->authenticated) card->deaf = true;
    if(writes && acknowledged) card->deaf = false;
    dfc_secure_wipe(kept, sizeof(kept));
}

// ------------------------------------------------------------ all of them ---

// The answer of the ISO layer. Nothing is behind it: a command it can place gets
// 6D00, and any other frame halts the card.
static void iso_command(DfcGen4* card, const uint8_t* data, size_t length, DfcTypeAFrame* reply) {
    uint8_t message[4];
    size_t header = data[0] & 0x08 ? 2 : 1;
    if((data[0] & 0xF6) == 0x02 && length > header + 2) {
        const uint8_t* command = data + header;
        bool placed = command[0] == 0x60 || command[0] == 0x00 ||
                      (command[0] == 0x90 && command[1] == 0x5A);
        if(placed) {
            memcpy(message, data, header);
            message[header] = 0x6D;
            message[header + 1] = 0x00;
            dfc_type_a_reply(reply, message, header + 2, true);
            return;
        }
    } else if(data[0] == 0xA2 || data[0] == 0xB2) {
        static const uint8_t last[] = {0x02, 0x6D, 0x00};
        dfc_type_a_reply(reply, last, sizeof(last), true);
        return;
    } else if(data[0] == 0xA3 || data[0] == 0xB3) {
        message[0] = data[0] == 0xA3 ? 0xA3 : 0xA2;
        dfc_type_a_reply(reply, message, 1, true);
        return;
    } else if(data[0] == 0xC2) {
        halt(card);
        dfc_type_a_reply(reply, data, 1, true);
        return;
    } else if(data[0] == 0xD0 && length == 5 && data[1] == 0x11) {
        // It takes any speed, and is lost at any but the first.
        if(data[2] != 0) drop(card, reply);
        dfc_type_a_reply(reply, data, 1, true);
        return;
    }
    halt(card);
}

static void rats(DfcGen4* card, uint8_t parameter, DfcTypeAFrame* reply) {
    size_t length = card->active[DfcGen4AtsLength];
    if(length == 0 && (!is_ultralight(card) || card->active[DfcGen4UidLength] == 1)) {
        dfc_type_a_reply_short(reply, NAK);
        return;
    }
    if(length == 0 || (parameter & 0x0F) == 0x0F) {
        drop(card, reply);
        return;
    }
    dfc_type_a_reply(reply, card->active + DfcGen4Ats, length, true);
    card->iso = true;
}

static void run_command(DfcGen4* card, const uint8_t* data, size_t length, DfcTypeAFrame* reply) {
    switch(data[0]) {
    case CMD_HALT:
        if(length > HALT_LENGTH_MAX || data[1] != 0) break;
        halt(card);
        return;
    case CMD_RATS:
        if(length != 4) break;
        rats(card, data[1], reply);
        return;
    case 0x62:
    case 0xB2:
    case 0xC2:
        // Sent back, whatever they were for.
        dfc_type_a_reply(reply, data, 1, true);
        return;
    case CMD_READ_SIGNATURE:
        send_pages(card, PAGE_SIGNATURE, 8, reply);
        return;
    default:
        if(is_ultralight(card)) {
            if(!page_command(card, data, length, reply))
                ultralight_command(card, data, length, reply);
            return;
        }
        break;
    }
    // Without a login a Classic refuses these, and stays selected.
    static const uint8_t refused[] = {
        CMD_READ, CMD_READ_COUNTER, CMD_FAST_READ, CMD_CHECK_TEARING, CMD_WRITE, CMD_WRITE_PAGE};
    if(!is_ultralight(card) && memchr(refused, data[0], sizeof(refused))) {
        dfc_type_a_reply_short(reply, NAK);
        return;
    }
    if(data[0] == CMD_PASSWORD)
        refuse_and_drop(card, reply);
    else
        drop(card, reply);
}

void dfc_gen4_exchange(DfcGen4* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    DfcTypeASelection* selection = &card->classic.selection;
    dfc_random_operation_begin();
    dfc_type_a_silent(reply);
    if(card->frozen) return;
    if(selection->state == DfcTypeAUnselected) wake(card);
    if(selection->state != DfcTypeASelected && request->bits > 8 &&
       request->data[0] == CMD_SETTINGS)
        card->deaf = false;
    const DfcTypeAIdentity* identity = &card->classic.config.identity;
    if(dfc_type_a_receive(selection, identity, request, reply) != DfcTypeACommand) {
        if(selection->state != DfcTypeASelected) leave_session(card);
        return;
    }
    const uint8_t* data = request->data;
    size_t length = dfc_type_a_octets(request);
    bool asks_login = data[0] == CMD_AUTH_A || data[0] == CMD_AUTH_B;
    bool intact = length > 2 && dfc_type_a_parity_ok(request) && dfc_type_a_crc_ok(data, length);
    // A command it knows makes it forget that it was halted before.
    if(intact && (asks_login || data[0] == CMD_RATS)) selection->halted = false;
    if(card->classic.encrypted ||
       (asks_login && length == 4 && card->phase == DfcGen4PhaseCommand)) {
        card->iso = false;
        classic_exchange(card, request, reply);
        return;
    }
    if(card->phase == DfcGen4PhaseCommand && length > 1 && data[0] == CMD_SETTINGS)
        settings_command(card, request, reply);
    else if(!intact && !(length >= 2 && data[0] == CMD_HALT))
        drop(card, reply);
    else if(card->phase != DfcGen4PhaseCommand)
        continue_command(card, data, length, reply);
    else if(card->iso)
        iso_command(card, data, length, reply);
    else {
        card->deaf = false;
        run_command(card, data, length, reply);
    }
    if(reply->bits != 0 && selection->state == DfcTypeASelected) selection->halted = false;
}

#endif // DFC_ENABLE_MIFARE_GEN4
