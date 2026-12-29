/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_mfc.h"

#if DFC_ENABLE_CRYPTO1

#include <string.h>

#include "dfc_base.h"
#include "dfc_port.h"

// The card halts at 50 with anything behind it, up to this length.
#define HALT_LENGTH_MAX     12
#define CMD_AUTH_A          0x60
#define CMD_AUTH_B          0x61
#define CMD_AUTH_BACKDOOR_A 0x64
#define CMD_AUTH_BACKDOOR_B 0x65
#define CMD_READ            0x30
#define CMD_WRITE           0xA0
#define CMD_DECREMENT       0xC0
#define CMD_INCREMENT       0xC1
#define CMD_RESTORE         0xC2
#define CMD_TRANSFER        0xB0
#define CMD_SET_MOD         0x43
#define CMD_HALT            0x50
#define CMD_IGNORED         0xF0 // By a card with loose opcodes

// The two frames that open a Gen 1a card. The first has seven bits.
#define KNOCK_FIRST  0x40
#define KNOCK_SECOND 0x43

// Refusals. Bit 0 reports a damaged frame, and bit 2 an empty transfer buffer.
#define NAK_NO_TRANSFER 0x04
#define NAK_FRAME       0x05

#define KEY_A_OFFSET  0
#define ACCESS_OFFSET 6
#define KEY_B_OFFSET  10

#define HIDDEN_START        0x80
#define SMALL_SECTORS       32
#define SMALL_SECTOR_BLOCKS 4
#define LARGE_SECTOR_BLOCKS 16
#define LARGE_REGION_START  (SMALL_SECTORS * SMALL_SECTOR_BLOCKS)

#define MODULATION_OFFSET 11
#define MODULATION_STRONG 0x20

// Which keys may do what, one nibble pair for each access condition C1 C2 C3.
#define KEY_A  1u
#define KEY_B  2u
#define EITHER (KEY_A | KEY_B)

typedef struct {
    uint8_t read      : 2;
    uint8_t write     : 2;
    uint8_t increment : 2;
    uint8_t decrement : 2; // Also restore, and transfer into the block
} DataAccess;

static const DataAccess data_access[8] = {
    [0] = {EITHER, EITHER, EITHER, EITHER},
    [1] = {EITHER, 0, 0, EITHER},
    [2] = {EITHER, 0, 0, 0},
    [3] = {KEY_B, KEY_B, 0, 0},
    [4] = {EITHER, KEY_B, 0, 0},
    [5] = {KEY_B, 0, 0, 0},
    [6] = {EITHER, KEY_B, KEY_B, EITHER},
    [7] = {0, 0, 0, 0},
};

typedef struct {
    uint8_t write_keys   : 2;
    uint8_t read_access  : 2;
    uint8_t write_access : 2;
    uint8_t read_key_b   : 2; // Nonzero also means Key B is data, not a key
} TrailerAccess;

static const TrailerAccess trailer_access[8] = {
    [0] = {KEY_A, KEY_A, 0, KEY_A},
    [1] = {KEY_A, KEY_A, KEY_A, KEY_A},
    [2] = {0, KEY_A, 0, KEY_A},
    [3] = {KEY_B, EITHER, KEY_B, 0},
    [4] = {KEY_B, EITHER, 0, 0},
    [5] = {0, EITHER, KEY_B, 0},
    [6] = {0, EITHER, 0, 0},
    [7] = {0, EITHER, 0, 0},
};

size_t dfc_mfc_block_count(DfcMfcType type) {
    switch(type) {
#if DFC_ENABLE_MIFARE_MINI
    case DfcMfcMini:
        return 20;
#endif
#if DFC_ENABLE_MIFARE_CLASSIC
    case DfcMfc1K:
        return 64;
#endif
#if DFC_ENABLE_MIFARE_PLUS
    case DfcMfc2K:
        return 128;
#endif
#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_PLUS || DFC_ENABLE_MIFARE_GEN4
    case DfcMfc4K:
        return 256;
#endif
    default:
        return 0;
    }
}

// What this build can do beyond the behaviour of NXP's cards, and the switch for each.
#define ANY_COPY \
    (DFC_ENABLE_MIFARE_CLASSIC_CLONES || DFC_ENABLE_MIFARE_GEN1A || DFC_ENABLE_MIFARE_GEN4)
#define COPIED_BEHAVIORS(X)                                   \
    X(readable_key_b_has_access, ANY_COPY)                    \
    X(refuses_with_5, ANY_COPY)                               \
    X(gen1a_backdoor, DFC_ENABLE_MIFARE_GEN1A)                \
    X(gen4, DFC_ENABLE_MIFARE_GEN4)                           \
    X(refuses_failed_login, DFC_ENABLE_MIFARE_CLASSIC_CLONES) \
    X(challenge_past_end, DFC_ENABLE_MIFARE_CLASSIC_CLONES)   \
    X(silent_on_damage, DFC_ENABLE_MIFARE_CLASSIC_CLONES)     \
    X(refuses_in_clear, DFC_ENABLE_MIFARE_CLASSIC_CLONES)     \
    X(loose_opcodes, DFC_ENABLE_MIFARE_CLASSIC_CLONES)        \
    X(fm11rf32n, DFC_ENABLE_MIFARE_CLASSIC_CLONES)            \
    X(has_backdoor_key, DFC_ENABLE_MIFARE_CLASSIC_CLONES)
#define DECLARE_BUILT(flag, built) Built_##flag = (built),
enum {
    COPIED_BEHAVIORS(DECLARE_BUILT)
};
// False for a behaviour that is not built, so its code is left out.
#define BEHAVES(card, flag) (Built_##flag && (card)->config.behavior.flag)

static bool is_built(const DfcMfcConfig* config) {
#define CHECK_BUILT(flag, built) \
    if(!Built_##flag && config->behavior.flag) return false;
    COPIED_BEHAVIORS(CHECK_BUILT)
#undef CHECK_BUILT
    return (ANY_COPY || config->behavior.nonce != DfcMfcNonceStatic) &&
           (DFC_ENABLE_MIFARE_CLASSIC_CLONES ||
            (!config->hidden_sectors && !config->nested_seeds));
}

bool dfc_mfc_init(DfcMfc* card, const DfcMfcConfig* config) {
    if(!card) return false;
    memset(card, 0, sizeof(*card));
    if(!config || !config->memory || !dfc_type_a_identity_valid(&config->identity) ||
       !is_built(config))
        return false;
    size_t expected = dfc_mfc_block_count(config->type);
    bool originality = config->type == DfcMfc1K &&
                       config->block_count == expected + DFC_MFC_EXTRA_BLOCKS;
    if(expected == 0 || (config->block_count != expected && !originality) ||
       (config->hidden_sectors && !originality))
        return false;
    card->config = *config;
    return true;
}

static uint8_t* block_data(const DfcMfc* card, uint8_t block) {
    return card->config.memory + (size_t)block * DFC_MFC_BLOCK_LENGTH;
}

// Where a block the reader names is kept. Past the end when there is none.
static uint8_t locate(const DfcMfc* card, uint8_t block) {
    if(!DFC_ENABLE_MIFARE_CLASSIC_CLONES || !card->config.hidden_sectors) return block;
    uint8_t own = (uint8_t)(card->config.block_count - DFC_MFC_EXTRA_BLOCKS);
    if(block < own) return block;
    if(block < HIDDEN_START || block >= HIDDEN_START + DFC_MFC_EXTRA_BLOCKS) return UINT8_MAX;
    return (uint8_t)(own + block - HIDDEN_START);
}

uint8_t dfc_mfc_sector_of(uint8_t block) {
    return block < LARGE_REGION_START ?
               block / SMALL_SECTOR_BLOCKS :
               SMALL_SECTORS + (block - LARGE_REGION_START) / LARGE_SECTOR_BLOCKS;
}

uint8_t dfc_mfc_trailer_of(uint8_t block) {
    return block |
           (block < LARGE_REGION_START ? SMALL_SECTOR_BLOCKS - 1 : LARGE_SECTOR_BLOCKS - 1);
}

// C1 C2 C3 for a block. A large sector's data blocks share conditions in groups
// of five. False when the stored bits contradict their complements, which locks
// the sector.
static bool access_condition(const DfcMfc* card, uint8_t block, uint8_t* condition) {
    const uint8_t* access = block_data(card, dfc_mfc_trailer_of(block)) + ACCESS_OFFSET;
    uint8_t c1 = access[1] >> 4, c2 = access[2] & 0x0F, c3 = access[2] >> 4;
    if((access[0] & 0x0F) != (c1 ^ 0x0F) || (access[0] >> 4) != (c2 ^ 0x0F) ||
       (access[1] & 0x0F) != (c3 ^ 0x0F))
        return false;
    unsigned group = block < LARGE_REGION_START ? block % SMALL_SECTOR_BLOCKS :
                                                  block % LARGE_SECTOR_BLOCKS / 5;
    *condition =
        (uint8_t)(((c1 >> group) & 1) << 2 | ((c2 >> group) & 1) << 1 | ((c3 >> group) & 1));
    return true;
}

bool dfc_mfc_access_is_valid(const DfcMfc* card, uint8_t block) {
    uint8_t condition;
    return access_condition(card, block, &condition);
}

static bool key_b_is_readable(const DfcMfc* card, uint8_t block) {
    uint8_t condition;
    return access_condition(card, dfc_mfc_trailer_of(block), &condition) &&
           trailer_access[condition].read_key_b != 0;
}

// The access column a command uses, for the authenticated key. Zero refuses.
static bool permitted(const DfcMfc* card, uint8_t keys) {
    return (keys & (card->key_b ? KEY_B : KEY_A)) != 0;
}

void dfc_mfc_forget_session(DfcMfc* card) {
    dfc_secure_wipe(&card->cipher, sizeof(card->cipher));
    card->nonce = 0;
    card->phase = DfcMfcPhaseCommand;
    card->encrypted = false;
    card->nested = false;
    card->authenticated = false;
    card->key_backdoor = false;
    card->transfer_valid = false;
}

void dfc_mfc_field_off(DfcMfc* card) {
    dfc_mfc_forget_session(card);
    card->backdoor = DfcMfcBackdoorClosed;
    card->marked_sector = 0;
    dfc_type_a_reset(&card->selection);
    card->selection.skips_split_bit = BEHAVES(card, silent_on_damage);
    card->selection.counts_sent_bits = BEHAVES(card, refuses_in_clear);
}

static void drop_out(DfcMfc* card, DfcTypeAFrame* reply) {
    dfc_mfc_forget_session(card);
    dfc_type_a_release(&card->selection);
    dfc_type_a_silent(reply);
}

static void
    send(DfcMfc* card, const uint8_t* data, size_t length, bool crc, DfcTypeAFrame* reply) {
    dfc_type_a_reply(reply, data, length, crc);
    if(!card->encrypted) return;
    length = dfc_type_a_octets(reply);
    for(size_t i = 0; i < length; i++) {
        bool parity = dfc_type_a_parity_bit(reply, i);
        reply->data[i] ^= dfc_crypto1_byte(&card->cipher, 0, false);
        dfc_type_a_set_parity_bit(reply, i, parity ^ dfc_crypto1_peek(&card->cipher));
    }
}

void dfc_mfc_send(DfcMfc* card, const uint8_t* data, size_t length, DfcTypeAFrame* reply) {
    send(card, data, length, true, reply);
}

static void send_short(DfcMfc* card, uint8_t code, DfcTypeAFrame* reply) {
    if(card->encrypted) {
        for(unsigned i = 0; i < 4; i++)
            code ^= (uint8_t)(dfc_crypto1_bit(&card->cipher, 0, false) << i);
    }
    dfc_type_a_reply_short(reply, code);
}

// A frame arrived damaged, or with a length the card does not expect. `sound` says that
// only its CRC suffered. The card must be selected again.
static void
    take_damage(DfcMfc* card, uint8_t opcode, bool complete, bool sound, DfcTypeAFrame* reply) {
    bool command = card->phase == DfcMfcPhaseCommand;
    bool login = command && (opcode & 0xF0) == CMD_AUTH_A;
    bool answers = complete && !BEHAVES(card, gen4);
    uint8_t code = NAK_FRAME;
    if(card->phase == DfcMfcPhaseOperand || card->transfer_valid)
        code &= (uint8_t)~NAK_NO_TRANSFER;
    if(BEHAVES(card, silent_on_damage) && command)
        answers = answers && sound && (!login || BEHAVES(card, fm11rf32n));
    if(BEHAVES(card, refuses_in_clear)) {
        code = command ? NAK_FRAME : NAK_FRAME & ~NAK_NO_TRANSFER;
        if(login) card->encrypted = false;
    }
    if(answers) send_short(card, code, reply);
    dfc_mfc_forget_session(card);
    dfc_type_a_release(&card->selection);
}

// The card will not do what it was asked. That ends the session, and the
// reader must select the card again.
static void refuse(DfcMfc* card, DfcTypeAFrame* reply) {
    uint8_t code = BEHAVES(card, refuses_with_5) ? NAK_FRAME : NAK_NO_TRANSFER;
    if(card->transfer_valid && !BEHAVES(card, refuses_in_clear)) code &= (uint8_t)~NAK_NO_TRANSFER;
    send_short(card, code, reply);
    dfc_mfc_forget_session(card);
    dfc_type_a_release(&card->selection);
}

static bool choose_nonce(DfcMfc* card, bool key_b) {
    const DfcMfcBehavior* behavior = &card->config.behavior;
    // The generator of a card with a static challenge starts over at a plain login.
    if(ANY_COPY && behavior->nonce == DfcMfcNonceStatic && !card->nested) {
        if(card->encrypted) key_b &= card->key_b;
        card->nonce = key_b ? behavior->static_nonce_b : behavior->static_nonce;
        if(card->encrypted) card->nonce = dfc_crypto1_successor(card->nonce, 160);
        return true;
    }
    uint8_t random[4];
    size_t length = behavior->nonce == DfcMfcNonceRandom ? sizeof(random) : 2;
    if(!dfc_random_fill(random, length)) return false;
    if(behavior->nonce != DfcMfcNonceRandom) {
        // The generator never holds zero.
        uint32_t seed = (uint32_t)random[0] << 8 | random[1];
        card->nonce = dfc_crypto1_successor(seed ? seed : 1, 32);
    } else {
        card->nonce = (uint32_t)random[0] << 24 | (uint32_t)random[1] << 16 |
                      (uint32_t)random[2] << 8 | random[3];
    }
    return true;
}

static uint32_t cipher_uid(const DfcMfc* card) {
    // A double-size UID contributes its last four octets.
    const uint8_t* uid = card->config.identity.uid + card->config.identity.uid_length - 4;
    return (uint32_t)uid[0] << 24 | (uint32_t)uid[1] << 16 | (uint32_t)uid[2] << 8 | uid[3];
}

// The static encrypted nonce of an FM11RF08S: a sector's seed stirred with its key,
// in the 16-bit generator. Checked against five logins to one sector and two to
// another in batches 35 and 36.
static uint32_t nested_nonce(uint16_t seed, const uint8_t key[DFC_CRYPTO1_KEY_LENGTH]) {
    static const uint8_t mix[2][16] = {
        {0, 8, 9, 4, 6, 11, 1, 15, 12, 5, 2, 13, 10, 14, 3, 7},
        {0, 13, 1, 14, 4, 10, 15, 7, 5, 3, 8, 6, 9, 2, 12, 11}};
    uint32_t state = seed;
    for(size_t i = 0; i < DFC_CRYPTO1_KEY_LENGTH; i++) {
        state = dfc_crypto1_successor(state, 8);
        state ^= (uint32_t)mix[i & 1][key[i] >> 4] << 4 | mix[~i & 1][key[i] & 0x0F];
        state &= 0xFFFF;
    }
    return dfc_crypto1_successor(dfc_crypto1_successor(state, 14) & 0xFFFF, 16);
}

static void
    begin_login(DfcMfc* card, bool key_b, bool backdoor, uint8_t block, DfcTypeAFrame* reply) {
    bool present = block < card->config.block_count;
    if(!present && !BEHAVES(card, challenge_past_end) && !BEHAVES(card, silent_on_damage)) {
        if(BEHAVES(card, refuses_in_clear)) card->encrypted = false;
        refuse(card, reply);
        return;
    }
    if((!present && !BEHAVES(card, challenge_past_end)) || !choose_nonce(card, key_b)) {
        drop_out(card, reply);
        return;
    }
    if(DFC_ENABLE_MIFARE_CLASSIC_CLONES && present && card->encrypted &&
       card->config.nested_seeds) {
        // A backdoor login still gets the challenge of the key it stands in for.
        card->nonce = nested_nonce(
            card->config.nested_seeds[dfc_mfc_sector_of(block)],
            block_data(card, dfc_mfc_trailer_of(block)) + (key_b ? KEY_B_OFFSET : KEY_A_OFFSET));
    }
    // With no key to check against, the login below cannot succeed.
    static const uint8_t no_key[DFC_CRYPTO1_KEY_LENGTH] = {0};
    const uint8_t* key = backdoor ? card->config.behavior.backdoor_key :
                         present  ? block_data(card, dfc_mfc_trailer_of(block)) +
                                        (key_b ? KEY_B_OFFSET : KEY_A_OFFSET) :
                                    no_key;
    bool nested = card->encrypted;
    uint8_t nonce[4];
    for(unsigned i = 0; i < 4; i++)
        nonce[i] = (uint8_t)(card->nonce >> (24 - 8 * i));

    dfc_crypto1_init(&card->cipher, key);
    dfc_type_a_reply(reply, nonce, sizeof(nonce), false);
    uint32_t input = card->nonce ^ cipher_uid(card);
    for(unsigned i = 0; i < 4; i++) {
        uint8_t keystream =
            dfc_crypto1_byte(&card->cipher, (uint8_t)(input >> (24 - 8 * i)), false);
        if(!nested) continue;
        reply->data[i] ^= keystream;
        bool parity = dfc_type_a_parity_bit(reply, i);
        dfc_type_a_set_parity_bit(reply, i, parity ^ dfc_crypto1_peek(&card->cipher));
    }
    card->encrypted = true;
    card->nested = nested;
    card->authenticated = false;
    card->phase = DfcMfcPhaseLogin;
    card->key_b = key_b;
    card->key_backdoor = backdoor;
    card->block = block;
    card->sector = dfc_mfc_sector_of(block);
}

static void finish_login(DfcMfc* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    if(dfc_type_a_octets(request) != 8) {
        drop_out(card, reply);
        return;
    }
    // The reader's nonce is fed in as ciphertext. Its answer is keystream only.
    // Parity covers the plain octet, with the keystream bit that follows it.
    bool accepted = card->block < card->config.block_count;
    uint32_t expected = dfc_crypto1_successor(card->nonce, 64);
    for(unsigned i = 0; i < 8; i++) {
        bool reader_nonce = i < 4;
        uint8_t plain =
            request->data[i] ^
            dfc_crypto1_byte(&card->cipher, reader_nonce ? request->data[i] : 0, reader_nonce);
        if(!reader_nonce)
            accepted &= BEHAVES(card, gen4) || plain == (uint8_t)(expected >> (56 - 8 * i));
        accepted &= request->parity_unknown || BEHAVES(card, silent_on_damage) ||
                    dfc_type_a_parity_bit(request, i) ==
                        (dfc_type_a_odd_parity(plain) ^ dfc_crypto1_peek(&card->cipher));
    }
    if(!accepted) {
        if(BEHAVES(card, refuses_failed_login)) {
            send_short(card, NAK_FRAME, reply);
            dfc_mfc_forget_session(card);
            dfc_type_a_release(&card->selection);
        } else {
            drop_out(card, reply);
        }
        return;
    }
    card->authenticated = true;
    card->phase = DfcMfcPhaseCommand;
    uint32_t answer = dfc_crypto1_successor(card->nonce, 96);
    uint8_t octets[4];
    for(unsigned i = 0; i < 4; i++)
        octets[i] = (uint8_t)(answer >> (24 - 8 * i));
    send(card, octets, sizeof(octets), false, reply);
}

bool dfc_mfc_load(const DfcMfc* card, uint8_t block, uint8_t data[DFC_MFC_BLOCK_LENGTH]) {
    uint8_t condition;
    // The first of NXP's two originality sectors takes a login and then shows nothing.
    // Dump files carry access bits for it that no card has shown.
    if(card->config.type == DfcMfc1K && !card->config.hidden_sectors &&
       dfc_mfc_sector_of(block) == 16)
        return false;
    if(!access_condition(card, block, &condition)) return false;
    memcpy(data, block_data(card, block), DFC_MFC_BLOCK_LENGTH);
    if(block != dfc_mfc_trailer_of(block)) return permitted(card, data_access[condition].read);
    // A usable Key B that is also readable sees what Key A sees.
    const TrailerAccess* access = &trailer_access[condition];
    uint8_t shared = access->read_key_b != 0 ? KEY_B : 0;
    // Key A is never readable.
    memset(data + KEY_A_OFFSET, 0, DFC_CRYPTO1_KEY_LENGTH);
    if(!permitted(card, access->read_key_b | shared))
        memset(data + KEY_B_OFFSET, 0, DFC_CRYPTO1_KEY_LENGTH);
    return permitted(card, access->read_access | shared);
}

static void read_block(DfcMfc* card, uint8_t block, DfcTypeAFrame* reply) {
    uint8_t data[DFC_MFC_BLOCK_LENGTH];
    if(card->key_backdoor) {
        memcpy(data, block_data(card, block), sizeof(data));
        if(block == dfc_mfc_trailer_of(block)) {
            memset(data + KEY_A_OFFSET, 0, DFC_CRYPTO1_KEY_LENGTH);
            memset(data + KEY_B_OFFSET, 0, DFC_CRYPTO1_KEY_LENGTH);
        }
        send(card, data, sizeof(data), true, reply);
    } else if(dfc_mfc_load(card, block, data))
        send(card, data, sizeof(data), true, reply);
    else
        refuse(card, reply);
    dfc_secure_wipe(data, sizeof(data));
}

// A readable Key B that is usable has the rights of Key A.
static bool may_change_trailer(const DfcMfc* card, const TrailerAccess* access, uint8_t keys) {
    if(BEHAVES(card, readable_key_b_has_access) && access->read_key_b != 0 && (keys & KEY_A))
        keys |= KEY_B;
    return permitted(card, keys);
}

bool dfc_mfc_may_write(const DfcMfc* card, uint8_t block) {
    uint8_t condition;
    if(block == 0 && (!BEHAVES(card, gen4) || card->config.behavior.block0_locked)) return false;
    if(!access_condition(card, block, &condition)) return false;
    if(block != dfc_mfc_trailer_of(block)) return permitted(card, data_access[condition].write);
    const TrailerAccess* access = &trailer_access[condition];
    return may_change_trailer(card, access, access->write_keys | access->write_access);
}

static void write_block(DfcMfc* card, const uint8_t* data) {
    uint8_t* stored = block_data(card, card->block);
    uint8_t condition;
    if(card->block != dfc_mfc_trailer_of(card->block)) {
        memcpy(stored, data, DFC_MFC_BLOCK_LENGTH);
        return;
    }
    // Keys and access bits are granted separately. The card acknowledges the
    // write and keeps whatever part it may not change.
    if(!access_condition(card, card->block, &condition)) return;
    const TrailerAccess* access = &trailer_access[condition];
    if(may_change_trailer(card, access, access->write_keys)) {
        memcpy(stored + KEY_A_OFFSET, data + KEY_A_OFFSET, DFC_CRYPTO1_KEY_LENGTH);
        memcpy(stored + KEY_B_OFFSET, data + KEY_B_OFFSET, DFC_CRYPTO1_KEY_LENGTH);
    }
    if(may_change_trailer(card, access, access->write_access))
        memcpy(stored + ACCESS_OFFSET, data + ACCESS_OFFSET, KEY_B_OFFSET - ACCESS_OFFSET);
}

static uint32_t load_le32(const uint8_t* data) {
    return (uint32_t)data[0] | (uint32_t)data[1] << 8 | (uint32_t)data[2] << 16 |
           (uint32_t)data[3] << 24;
}

// value || ~value || value || address || ~address || address || ~address
static bool parse_value(const uint8_t* data, int32_t* value, uint8_t* address) {
    uint32_t raw = load_le32(data);
    if(load_le32(data + 4) != ~raw || load_le32(data + 8) != raw || data[14] != data[12] ||
       data[13] != (uint8_t)~data[12] || data[15] != data[13])
        return false;
    memcpy(value, &raw, sizeof(raw));
    *address = data[12];
    return true;
}

static void store_value(uint8_t* data, int32_t value, uint8_t address) {
    uint32_t raw;
    memcpy(&raw, &value, sizeof(raw));
    for(unsigned i = 0; i < 4; i++) {
        data[i] = data[8 + i] = (uint8_t)(raw >> (8 * i));
        data[4 + i] = (uint8_t)~data[i];
    }
    data[12] = data[14] = address;
    data[13] = data[15] = (uint8_t)~address;
}

static bool can_use_value(const DfcMfc* card, uint8_t command, uint8_t block) {
    uint8_t condition;
    if((block == 0 && !BEHAVES(card, gen4)) || block == dfc_mfc_trailer_of(block) ||
       !access_condition(card, block, &condition))
        return false;
    return permitted(
        card,
        command == CMD_INCREMENT ? data_access[condition].increment :
                                   data_access[condition].decrement);
}

// The operand completes the operation in silence. Only a refusal answers.
static void apply_operand(DfcMfc* card, const uint8_t* operand, DfcTypeAFrame* reply) {
    int32_t value;
    uint8_t address;
    if(!parse_value(block_data(card, card->block), &value, &address)) {
        refuse(card, reply);
        return;
    }
    if(card->command != CMD_RESTORE) {
        uint32_t raw = load_le32(operand);
        raw &= INT32_MAX;
        int32_t change;
        memcpy(&change, &raw, sizeof(change));
        int64_t result = card->command == CMD_INCREMENT ? (int64_t)value + change :
                                                          (int64_t)value - change;
        // A decrement of a negative value by zero counts as one too.
        bool negative_less_zero = card->command == CMD_DECREMENT && !raw && value < 0;
        if(result > INT32_MAX || result < INT32_MIN || negative_less_zero) {
            card->transfer_valid = false;
            refuse(card, reply);
            return;
        }
        value = (int32_t)result;
    }
    card->phase = DfcMfcPhaseCommand;
    card->transfer_valid = true;
    card->transfer_value = value;
    card->transfer_address = address;
}

static void set_modulation(DfcMfc* card, uint8_t setting, DfcTypeAFrame* reply) {
    if(!card->config.behavior.set_mod_type || card->sector != 0 || card->key_b || setting > 1) {
        refuse(card, reply);
        return;
    }
    block_data(card, 0)[MODULATION_OFFSET] = setting ? MODULATION_STRONG : 0;
    send_short(card, DFC_TYPE_A_ACK, reply);
}

// The command that a card with loose opcodes takes one for, or zero. The low digit
// still counts for a login and a value command.
static uint8_t loose_command(uint8_t opcode) {
    switch(opcode & 0xF0) {
    case CMD_AUTH_A:
        return opcode & CMD_AUTH_BACKDOOR_B;
    case CMD_DECREMENT:
        return opcode & 2 ? CMD_RESTORE : opcode & CMD_INCREMENT;
    case CMD_READ:
    case CMD_WRITE:
    case CMD_TRANSFER:
    case CMD_HALT:
    case CMD_IGNORED:
        return opcode & 0xF0;
    default:
        return 0;
    }
}

static void run_command(DfcMfc* card, uint8_t opcode, uint8_t block, DfcTypeAFrame* reply) {
    uint8_t command = BEHAVES(card, loose_opcodes) ? loose_command(opcode) : opcode;
    if(command != CMD_SET_MOD) block = locate(card, block);
    if(BEHAVES(card, loose_opcodes) && block < card->config.block_count) {
        if(command == CMD_IGNORED) {
            drop_out(card, reply);
            return;
        }
        if(command == CMD_HALT) {
            dfc_mfc_forget_session(card);
            dfc_type_a_halt(&card->selection);
            return;
        }
    }
    if(BEHAVES(card, fm11rf32n) && (command & 0xF0) == CMD_AUTH_A) {
        uint8_t sector = dfc_mfc_sector_of(block) + 1;
        bool odd = opcode & 2 && command < CMD_AUTH_BACKDOOR_A && !card->encrypted;
        card->sector_refuses = odd && sector == card->marked_sector;
        if(!(opcode & 2)) card->marked_sector = sector;
    } else if(card->sector_refuses && card->authenticated) {
        refuse(card, reply);
        return;
    }
    if(command == CMD_AUTH_A || command == CMD_AUTH_B) {
        if(BEHAVES(card, gen4) && block > card->config.behavior.last_block) {
            refuse(card, reply);
            return;
        }
        begin_login(card, command == CMD_AUTH_B, false, block, reply);
        return;
    }
    if(BEHAVES(card, has_backdoor_key) &&
       (command == CMD_AUTH_BACKDOOR_A || command == CMD_AUTH_BACKDOOR_B)) {
        begin_login(card, command == CMD_AUTH_BACKDOOR_B, true, block, reply);
        return;
    }
    if(card->authenticated && card->key_backdoor) {
        if(command == CMD_READ && block < card->config.block_count)
            read_block(card, block, reply);
        else
            refuse(card, reply);
        return;
    }
    if(command == CMD_SET_MOD && card->authenticated) {
        set_modulation(card, block, reply);
        return;
    }
    bool usable = card->authenticated && block < card->config.block_count &&
                  dfc_mfc_sector_of(block) == card->sector &&
                  (!card->key_b || BEHAVES(card, readable_key_b_has_access) ||
                   !key_b_is_readable(card, block));
    if(usable) {
        int32_t value;
        uint8_t address;
        switch(command) {
        case CMD_READ:
            read_block(card, block, reply);
            return;
        case CMD_WRITE:
            if(!dfc_mfc_may_write(card, block)) break;
            card->phase = DfcMfcPhaseWrite;
            card->command = opcode;
            card->block = block;
            send_short(card, DFC_TYPE_A_ACK, reply);
            return;
        case CMD_INCREMENT:
        case CMD_DECREMENT:
        case CMD_RESTORE:
            if(!can_use_value(card, command, block) ||
               !parse_value(block_data(card, block), &value, &address))
                break;
            card->phase = DfcMfcPhaseOperand;
            card->command = command;
            card->block = block;
            send_short(card, DFC_TYPE_A_ACK, reply);
            return;
        case CMD_TRANSFER:
            if(!card->transfer_valid || !can_use_value(card, command, block)) break;
            if(opcode != command) {
                drop_out(card, reply);
                return;
            }
            store_value(block_data(card, block), card->transfer_value, card->transfer_address);
            card->transfer_valid = BEHAVES(card, fm11rf32n);
            send_short(card, DFC_TYPE_A_ACK, reply);
            return;
        default:
            break;
        }
    }
    refuse(card, reply);
}

// Reads and writes past every key and access bit. The recorded card repeats its
// 64 blocks across the whole address range.
static void run_backdoor(DfcMfc* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    DfcMfcBackdoor state = card->backdoor;
    size_t length = dfc_type_a_octets(request);
    dfc_type_a_silent(reply);
    card->backdoor = DfcMfcBackdoorClosed;
    if(length < 3 || !dfc_type_a_parity_ok(request) || !dfc_type_a_crc_ok(request->data, length))
        return;
    if(state == DfcMfcBackdoorWrite) {
        // Whatever arrives is the data, its CRC included when it falls short.
        if(length > DFC_MFC_BLOCK_LENGTH + 2) return;
        uint8_t data[DFC_MFC_BLOCK_LENGTH] = {0};
        memcpy(data, request->data, length < sizeof(data) ? length : sizeof(data));
        uint8_t* stored = block_data(card, card->block);
        if(card->block == 0) {
            // The card acknowledges a new SAK and ATQA, and keeps the old ones.
            memcpy(data + 5, stored + 5, 3);
            DfcTypeAIdentity* identity = &card->config.identity;
            if(identity->uid_length == 4) memcpy(identity->uid, data, 4);
        }
        memcpy(stored, data, sizeof(data));
        dfc_type_a_reply_short(reply, DFC_TYPE_A_ACK);
        card->backdoor = DfcMfcBackdoorOpen;
        return;
    }
    if(length != 4) return;
    uint8_t block = (uint8_t)(request->data[1] % dfc_mfc_block_count(card->config.type));
    if(request->data[0] == CMD_READ) {
        dfc_type_a_reply(reply, block_data(card, block), DFC_MFC_BLOCK_LENGTH, true);
        card->backdoor = DfcMfcBackdoorOpen;
    } else if(request->data[0] == CMD_WRITE) {
        card->block = block;
        dfc_type_a_reply_short(reply, DFC_TYPE_A_ACK);
        card->backdoor = DfcMfcBackdoorWrite;
    }
}

// True when the frame belonged to the backdoor.
static bool backdoor_receives(DfcMfc* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    if(!BEHAVES(card, gen1a_backdoor) || card->selection.state != DfcTypeAUnselected) return false;
    // Selection sends the check octet as block 0 has it.
    const uint8_t* id = card->config.memory;
    card->selection.check_error = id[0] ^ id[1] ^ id[2] ^ id[3] ^ id[4];
    if(request->bits == 7 && request->data[0] == KNOCK_FIRST) {
        card->backdoor = DfcMfcBackdoorKnocked;
    } else if(
        card->backdoor == DfcMfcBackdoorKnocked && request->bits == 8 &&
        request->data[0] == KNOCK_SECOND) {
        card->backdoor = DfcMfcBackdoorOpen;
    } else if(card->backdoor > DfcMfcBackdoorKnocked && request->bits != 7) {
        run_backdoor(card, request, reply);
        return true;
    } else {
        card->backdoor = DfcMfcBackdoorClosed;
        return false;
    }
    dfc_type_a_reply_short(reply, DFC_TYPE_A_ACK);
    return true;
}

void dfc_mfc_exchange(DfcMfc* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    dfc_random_operation_begin();
    if(backdoor_receives(card, request, reply)) return;
    if(dfc_type_a_receive(&card->selection, &card->config.identity, request, reply) !=
       DfcTypeACommand) {
        if(card->selection.state != DfcTypeASelected) dfc_mfc_forget_session(card);
        return;
    }
    if(card->phase == DfcMfcPhaseLogin) {
        finish_login(card, request, reply);
        return;
    }

    size_t length = dfc_type_a_octets(request);
    uint8_t plain[DFC_TYPE_A_FRAME_MAX];
    bool intact = length != 0;
    size_t sound = 0; // Octets before the first with wrong parity
    for(size_t i = 0; i < length; i++) {
        plain[i] = request->data[i];
        uint8_t parity = dfc_type_a_parity_bit(request, i);
        if(card->encrypted) {
            plain[i] ^= dfc_crypto1_byte(&card->cipher, 0, false);
            parity ^= dfc_crypto1_peek(&card->cipher);
        }
        bool overlooked = BEHAVES(card, gen4) && card->encrypted &&
                          card->phase == DfcMfcPhaseCommand && i == 3;
        intact &= request->parity_unknown || overlooked ||
                  parity == dfc_type_a_odd_parity(plain[i]);
        if(intact) sound++;
    }
    size_t body = card->phase == DfcMfcPhaseWrite   ? DFC_MFC_BLOCK_LENGTH :
                  card->phase == DfcMfcPhaseOperand ? 4 :
                                                      2;
    bool halts = card->phase == DfcMfcPhaseCommand && intact && length > 4 &&
                 length <= HALT_LENGTH_MAX && plain[0] == CMD_HALT &&
                 dfc_type_a_crc_ok(plain, length);
    if(halts) body = length - 2;
    if(!intact || length != body + 2 || !dfc_type_a_crc_ok(plain, length)) {
        take_damage(card, plain[0], length == body + 2, sound >= body, reply);
    } else if(card->phase == DfcMfcPhaseWrite && card->command != CMD_WRITE) {
        // Acknowledged as a write, and then dropped.
        drop_out(card, reply);
    } else if(card->phase == DfcMfcPhaseWrite) {
        write_block(card, plain);
        card->phase = DfcMfcPhaseCommand;
        send_short(card, DFC_TYPE_A_ACK, reply);
    } else if(card->phase == DfcMfcPhaseOperand) {
        apply_operand(card, plain, reply);
    } else if(!BEHAVES(card, loose_opcodes) && !BEHAVES(card, gen4) && plain[0] == CMD_HALT) {
        dfc_mfc_forget_session(card);
        dfc_type_a_halt(&card->selection);
    } else {
        run_command(card, plain[0], plain[1], reply);
    }
    dfc_secure_wipe(plain, sizeof(plain));
}

#endif // DFC_ENABLE_CRYPTO1
