/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * Original MIFARE Plus, card side. See dfc_mfp.h.
 *
 * NXP's AN12706 supplies the frames, session keys, MACs and chaining values.
 * The status octets come from reader software, and no card has confirmed which
 * one each mistake earns. Every refusal here ends the login or session, which is
 * an assumption too.
 */
#include "dfc_mfp.h"

#if DFC_ENABLE_MIFARE_PLUS

#include <string.h>

#include "dfc_aes_session.h"
#include "dfc_base.h"
#include "dfc_challenge.h"
#include "dfc_iso_dep.h"
#include "dfc_port.h"

#define CMD_READ_ENCRYPTED  0x31 // MAC on the command and on the reply
#define CMD_READ_PLAIN      0x33 // The same
#define CMD_FIRST_LOGIN     0x70
#define CMD_LOGIN_ANSWER    0x72
#define CMD_NEXT_LOGIN      0x76
#define CMD_WRITE_ENCRYPTED 0xA1
#define CMD_WRITE_PERSO     0xA8
#define CMD_COMMIT_PERSO    0xAA

#define STATUS_OK        0x90
#define STATUS_DENIED    0x06
#define STATUS_EXHAUSTED 0x07
#define STATUS_MAC       0x08
#define STATUS_BLOCK     0x09
#define STATUS_STATE     0x0B
#define STATUS_LENGTH    0x0C

// No answer at all, when the random source fails.
#define NO_ANSWER 0

#define SAK_LEVEL1_2K 0x08
#define SAK_LEVEL1_4K 0x18
#define SAK_ISO_DEP   0x20

// The octet of a level 3 trailer that says which blocks may travel in plain.
#define PLAIN_OFFSET  5
#define PLAIN_ALLOWED 0x0F

#define BLOCK_LENGTH DFC_MFC_BLOCK_LENGTH

static const uint8_t captured_ats[] =
    {0x0C, 0x75, 0x77, 0x80, 0x02, 0xC1, 0x05, 0x2F, 0x2F, 0x00, 0x35, 0xC7};

static uint16_t load_le16(const uint8_t* data) {
    return (uint16_t)(data[0] | data[1] << 8);
}

static void forget_session(DfcMfp* card) {
    card->challenged = false;
    card->authenticated = false;
    dfc_secure_wipe(card->random_b, sizeof(card->random_b));
    dfc_secure_wipe(card->cipher_key, sizeof(card->cipher_key));
    dfc_secure_wipe(card->mac_key, sizeof(card->mac_key));
}

// Every command below writes its answer over the command and returns the length.
static size_t refuse(DfcMfp* card, uint8_t status, uint8_t* message) {
    forget_session(card);
    message[0] = status;
    return 1;
}

static size_t accept(uint8_t* message) {
    message[0] = STATUS_OK;
    return 1;
}

static bool
    aes(bool encrypt,
        const uint8_t* key,
        const uint8_t* chaining,
        const uint8_t* input,
        uint8_t* output,
        size_t length) {
    uint8_t iv[DFC_AES_KEY_LENGTH] = {0};
    if(chaining) memcpy(iv, chaining, sizeof(iv));
    return dfc_cipher_cbc(
        DfcCipherAes, encrypt, key, DFC_MFP_KEY_LENGTH, iv, input, output, length);
}

// ------------------------------------------------------------------ login ---

// The key a login may use here, or NULL. Level 3 lets every sector key in. Its
// card keys are refused, because no such login has been seen.
static const uint8_t* login_key(const DfcMfp* card, uint16_t number) {
    if(card->level == 3) {
        uint16_t index = (uint16_t)(number - DFC_MFP_SECTOR_KEY_BASE);
        size_t sectors = dfc_mfc_sector_of((uint8_t)(card->config.block_count - 1)) + 1u;
        return index < 2 * sectors ? card->config.record->sector_keys[index] : NULL;
    }
    // Level 1 logs in without ISO-DEP, and switches level within it.
    DfcMfpCardKey key = card->link.active ? DfcMfpKeyLevel3 : DfcMfpKeyLevel1Login;
    return number == DFC_MFP_CARD_KEY_BASE + key ? card->config.record->card_keys[key] : NULL;
}

static size_t begin_login(DfcMfp* card, uint8_t* message, size_t length) {
    bool first = message[0] == CMD_FIRST_LOGIN;
    forget_session(card);
    // A later login in level 3 keeps the transaction going. How it treats the
    // counters is unknown.
    if(card->level == 0 || (card->level == 3 && !first) ||
       (card->level == 1 && card->link.active && card->config.has_level2) ||
       (card->level == 1 && !card->link.active && first))
        return refuse(card, STATUS_STATE, message);
    if(first ? length < 4 || message[3] > DFC_MFP_CAPABILITIES || length != 4u + message[3] :
               length != 3)
        return refuse(card, STATUS_LENGTH, message);
    uint16_t number = load_le16(message + 1);
    const uint8_t* key = login_key(card, number);
    if(!key) return refuse(card, STATUS_BLOCK, message);
    memset(card->reader_capabilities, 0, sizeof(card->reader_capabilities));
    if(first) memcpy(card->reader_capabilities, message + 4, message[3]);
    if(!dfc_random_fill(card->random_b, sizeof(card->random_b)) ||
       !aes(true, key, NULL, card->random_b, message + 1, sizeof(card->random_b)))
        return NO_ANSWER;
    card->challenged = true;
    card->first_login = first;
    card->login_key = number;
    message[0] = STATUS_OK;
    return 1 + sizeof(card->random_b);
}

// One session key: five octets of each challenge, five of both mixed, and a
// label.
static bool derive_key(
    const uint8_t* key,
    const uint8_t* random_a,
    const uint8_t* random_b,
    size_t taken,
    size_t mixed,
    uint8_t label,
    uint8_t* output) {
    uint8_t seed[DFC_MFP_KEY_LENGTH];
    memcpy(seed, random_a + taken, 5);
    memcpy(seed + 5, random_b + taken, 5);
    for(size_t i = 0; i < 5; i++)
        seed[10 + i] = random_a[mixed + i] ^ random_b[mixed + i];
    seed[15] = label;
    bool success = aes(true, key, NULL, seed, output, sizeof(seed));
    dfc_secure_wipe(seed, sizeof(seed));
    return success;
}

static bool open_session(DfcMfp* card, const uint8_t* key, const uint8_t* random_a) {
    if(!derive_key(key, random_a, card->random_b, 11, 4, 0x11, card->cipher_key) ||
       !derive_key(key, random_a, card->random_b, 7, 0, 0x22, card->mac_key) ||
       !dfc_random_fill(card->transaction_id, sizeof(card->transaction_id)))
        return false;
    card->session_key = (uint8_t)(card->login_key - DFC_MFP_SECTOR_KEY_BASE);
    card->classic.key_b = (card->session_key & 1) != 0;
    card->reads = card->writes = 0;
    return true;
}

static size_t finish_login(DfcMfp* card, uint8_t* message, size_t length) {
    if(!card->challenged) return refuse(card, STATUS_STATE, message);
    if(length != 1 + 2 * DFC_MFP_CHALLENGE) return refuse(card, STATUS_LENGTH, message);
    const uint8_t* key = login_key(card, card->login_key);
    uint8_t clear[2 * DFC_MFP_CHALLENGE], iv[DFC_AES_KEY_LENGTH] = {0};
    size_t answer = NO_ANSWER;
    if(!key || dfc_challenge_open_token(
                   DfcCipherAes,
                   key,
                   DFC_MFP_KEY_LENGTH,
                   iv,
                   card->random_b,
                   DFC_MFP_CHALLENGE,
                   message + 1,
                   clear) != DfcChallengeAccepted) {
        answer = refuse(card, STATUS_DENIED, message);
    } else if(!card->first_login) {
        dfc_rotate_left(clear, DFC_MFP_CHALLENGE);
        if(aes(true, key, NULL, clear, message + 1, DFC_MFP_CHALLENGE))
            answer = 1 + DFC_MFP_CHALLENGE;
    } else if(open_session(card, key, clear)) {
        // Transaction identifier, the reader's challenge, then what each side
        // can do. This card has nothing to announce.
        dfc_rotate_left(clear, DFC_MFP_CHALLENGE);
        memmove(clear + DFC_MFP_TRANSACTION_ID, clear, DFC_MFP_CHALLENGE);
        memcpy(clear, card->transaction_id, DFC_MFP_TRANSACTION_ID);
        uint8_t* capabilities = clear + DFC_MFP_TRANSACTION_ID + DFC_MFP_CHALLENGE;
        memset(capabilities, 0, DFC_MFP_CAPABILITIES);
        memcpy(
            capabilities + DFC_MFP_CAPABILITIES, card->reader_capabilities, DFC_MFP_CAPABILITIES);
        if(aes(true, key, NULL, clear, message + 1, sizeof(clear))) answer = 1 + sizeof(clear);
    }
    dfc_secure_wipe(clear, sizeof(clear));
    if(answer <= 1) return answer;

    message[0] = STATUS_OK;
    card->challenged = false;
    if(card->level == 3) {
        card->authenticated = true;
    } else if(card->link.active) {
        // The next wake-up finds a level 3 card. Reader software reports that
        // the switch itself opens every sector to plain data.
        DfcMfpRecord* record = card->config.record;
        for(size_t block = 0; block < card->config.block_count; block++) {
            if(dfc_mfc_trailer_of((uint8_t)block) == block)
                card->config.memory[block * BLOCK_LENGTH + PLAIN_OFFSET] = PLAIN_ALLOWED;
        }
        record->level = 3;
    }
    return answer;
}

// ----------------------------------------------------------------- blocks ---

// Whether the session may touch these blocks. They must lie in one sector. A
// trailer goes alone, because reading across one has not been seen.
static uint8_t check_blocks(const DfcMfp* card, uint16_t first, size_t count) {
    if(count == 0 || first >= card->config.block_count) return STATUS_BLOCK;
    size_t trailer = dfc_mfc_trailer_of((uint8_t)first);
    if(first + count > trailer && !(first == trailer && count == 1)) return STATUS_BLOCK;
    // One login covers every sector that has the same key in the same place.
    const DfcMfpRecord* record = card->config.record;
    size_t index = 2u * dfc_mfc_sector_of((uint8_t)first) + (card->session_key & 1);
    return dfc_ct_equal(
               record->sector_keys[index],
               record->sector_keys[card->session_key],
               DFC_MFP_KEY_LENGTH) ?
               STATUS_OK :
               STATUS_DENIED;
}

// Both counters, three times over, with the transaction identifier after them for
// a reply and before them for a command.
static void chaining_value(const DfcMfp* card, bool reply, uint8_t* output) {
    memcpy(output + (reply ? 12 : 0), card->transaction_id, DFC_MFP_TRANSACTION_ID);
    uint8_t* counters = output + (reply ? 0 : DFC_MFP_TRANSACTION_ID);
    for(size_t i = 0; i < 12; i += 4) {
        counters[i] = (uint8_t)card->reads;
        counters[i + 1] = (uint8_t)(card->reads >> 8);
        counters[i + 2] = (uint8_t)card->writes;
        counters[i + 3] = (uint8_t)(card->writes >> 8);
    }
}

// Checks the MAC that ends a command, over the counter that command uses.
static bool
    command_mac_ok(const DfcMfp* card, uint16_t counter, const uint8_t* message, size_t length) {
    uint8_t expected[DFC_WIRE_MAC_LENGTH];
    size_t body = length - 1 - sizeof(expected);
    return dfc_aes_session_mac(
               card->mac_key,
               message[0],
               counter,
               card->transaction_id,
               message + 1,
               body,
               NULL,
               0,
               expected) &&
           dfc_ct_equal(expected, message + 1 + body, sizeof(expected));
}

static bool plain_allowed(const DfcMfp* card, uint8_t block) {
    // Only the value that opens the whole sector has been seen.
    size_t trailer = dfc_mfc_trailer_of(block);
    return card->config.memory[trailer * BLOCK_LENGTH + PLAIN_OFFSET] == PLAIN_ALLOWED;
}

static size_t read_blocks(DfcMfp* card, uint8_t* message, size_t length) {
    if(length != 4 + DFC_WIRE_MAC_LENGTH) return refuse(card, STATUS_LENGTH, message);
    if(card->reads == UINT16_MAX) return refuse(card, STATUS_EXHAUSTED, message);
    if(!command_mac_ok(card, card->reads, message, length))
        return refuse(card, STATUS_MAC, message);
    bool plain = message[0] == CMD_READ_PLAIN;
    uint8_t header[3];
    memcpy(header, message + 1, sizeof(header));
    uint16_t first = load_le16(header);
    size_t count = header[2];
    uint8_t status = check_blocks(card, first, count);
    if(status != STATUS_OK) return refuse(card, status, message);
    if(plain && !plain_allowed(card, (uint8_t)first)) return refuse(card, STATUS_DENIED, message);

    size_t size = count * BLOCK_LENGTH;
    for(size_t i = 0; i < count; i++) {
        uint8_t block = (uint8_t)(first + i);
        uint8_t* data = message + 1 + i * BLOCK_LENGTH;
        if(!dfc_mfc_load(&card->classic, block, data)) {
            dfc_secure_wipe(message, 1 + size);
            return refuse(card, STATUS_DENIED, message);
        }
        if(block == dfc_mfc_trailer_of(block))
            data[PLAIN_OFFSET] = card->config.memory[block * BLOCK_LENGTH + PLAIN_OFFSET];
    }
    card->reads++;
    message[0] = STATUS_OK;
    uint8_t iv[DFC_AES_KEY_LENGTH];
    chaining_value(card, true, iv);
    if((!plain && !aes(true, card->cipher_key, iv, message + 1, message + 1, size)) ||
       !dfc_aes_session_mac(
           card->mac_key,
           STATUS_OK,
           card->reads,
           card->transaction_id,
           header,
           sizeof(header),
           message + 1,
           size,
           message + 1 + size)) {
        dfc_secure_wipe(message, 1 + size);
        return NO_ANSWER;
    }
    return 1 + size + DFC_WIRE_MAC_LENGTH;
}

static size_t write_blocks(DfcMfp* card, uint8_t* message, size_t length) {
    // Code, block number, one to three blocks and a MAC.
    size_t size = length - 3 - DFC_WIRE_MAC_LENGTH;
    if(length < 3 + BLOCK_LENGTH + DFC_WIRE_MAC_LENGTH || size > 3 * BLOCK_LENGTH ||
       size % BLOCK_LENGTH != 0)
        return refuse(card, STATUS_LENGTH, message);
    if(card->writes == UINT16_MAX) return refuse(card, STATUS_EXHAUSTED, message);
    if(!command_mac_ok(card, card->writes, message, length))
        return refuse(card, STATUS_MAC, message);
    uint16_t first = load_le16(message + 1);
    size_t count = size / BLOCK_LENGTH;
    uint8_t status = check_blocks(card, first, count);
    // Writing a trailer has not been seen.
    if(status == STATUS_OK && dfc_mfc_trailer_of((uint8_t)first) == first) status = STATUS_BLOCK;
    for(size_t i = 0; status == STATUS_OK && i < count; i++) {
        if(!dfc_mfc_may_write(&card->classic, (uint8_t)(first + i))) status = STATUS_DENIED;
    }
    if(status != STATUS_OK) return refuse(card, status, message);

    uint8_t iv[DFC_AES_KEY_LENGTH];
    chaining_value(card, false, iv);
    if(!aes(false, card->cipher_key, iv, message + 3, message + 3, size)) return NO_ANSWER;
    memcpy(card->config.memory + (size_t)first * BLOCK_LENGTH, message + 3, size);
    dfc_secure_wipe(message, length);
    card->writes++;
    message[0] = STATUS_OK;
    return dfc_aes_session_mac(
               card->mac_key,
               STATUS_OK,
               card->writes,
               card->transaction_id,
               NULL,
               0,
               NULL,
               0,
               message + 1) ?
               1 + DFC_WIRE_MAC_LENGTH :
               NO_ANSWER;
}

// -------------------------------------------------------- personalization ---

static uint8_t* personal_block(DfcMfp* card, uint16_t number) {
    DfcMfpRecord* record = card->config.record;
    if(number > 0 && number < card->config.block_count)
        return card->config.memory + (size_t)number * BLOCK_LENGTH;
    size_t sectors = dfc_mfc_sector_of((uint8_t)(card->config.block_count - 1)) + 1u;
    uint16_t offset = number & 0x0FFF;
    switch(number & 0xF000) {
    case DFC_MFP_SECTOR_KEY_BASE:
        return offset < 2 * sectors ? record->sector_keys[offset] : NULL;
    case DFC_MFP_CARD_KEY_BASE:
        return offset < DFC_MFP_CARD_KEYS ? record->card_keys[offset] : NULL;
    case DFC_MFP_SETTING_BASE:
        return offset < DFC_MFP_SETTING_BLOCKS ? record->settings[offset] : NULL;
    default:
        return NULL;
    }
}

static size_t personalize(DfcMfp* card, uint8_t* message, size_t length) {
    if(card->level != 0) return refuse(card, STATUS_STATE, message);
    if(length != 3 + BLOCK_LENGTH) return refuse(card, STATUS_LENGTH, message);
    uint16_t number = load_le16(message + 1);
    uint8_t* block = personal_block(card, number);
    if(!block) return refuse(card, STATUS_BLOCK, message);
    memcpy(block, message + 3, BLOCK_LENGTH);
    if((number & 0xF000) == DFC_MFP_CARD_KEY_BASE)
        card->config.record->personalized |= (uint8_t)(1 << (number & 0x0FFF));
    return accept(message);
}

static size_t commit(DfcMfp* card, uint8_t* message, size_t length) {
    uint8_t needed = 1 << DfcMfpKeyMaster | 1 << DfcMfpKeyConfiguration | 1 << DfcMfpKeyLevel3;
    if(card->config.has_level2) needed |= 1 << DfcMfpKeyLevel2;
    if(length != 1) return refuse(card, STATUS_LENGTH, message);
    if(card->level != 0 || (card->config.record->personalized & needed) != needed)
        return refuse(card, STATUS_STATE, message);
    card->config.record->level = 1;
    return accept(message);
}

static size_t run_command(DfcMfp* card, uint8_t* message, size_t length) {
    switch(message[0]) {
    case CMD_FIRST_LOGIN:
    case CMD_NEXT_LOGIN:
        return begin_login(card, message, length);
    case CMD_LOGIN_ANSWER:
        return finish_login(card, message, length);
    case CMD_READ_ENCRYPTED:
    case CMD_READ_PLAIN:
        if(!card->authenticated) break;
        return read_blocks(card, message, length);
    case CMD_WRITE_ENCRYPTED:
        if(!card->authenticated) break;
        return write_blocks(card, message, length);
    case CMD_WRITE_PERSO:
        return personalize(card, message, length);
    case CMD_COMMIT_PERSO:
        return commit(card, message, length);
    default:
        break;
    }
    return refuse(card, STATUS_STATE, message);
}

// ----------------------------------------------------------------- frames ---

static void drop(DfcMfp* card, DfcTypeAFrame* reply) {
    forget_session(card);
    dfc_iso_dep_card_reset(&card->link);
    dfc_mfc_field_off(&card->classic);
    dfc_type_a_silent(reply);
}

// `body` excludes the CRC.
static void
    exchange_block(DfcMfp* card, const uint8_t* body, size_t length, DfcTypeAFrame* reply) {
    uint8_t output[DFC_ISO_DEP_CARD_FRAME_MAX];
    size_t output_length;
    DfcIsoDepOutcome outcome =
        dfc_iso_dep_card_receive(&card->link, body, length, output, &output_length);
    if(outcome == DfcIsoDepMessage) {
        size_t answer = run_command(card, card->link.message, card->link.length);
        if(answer == NO_ANSWER) {
            drop(card, reply);
            return;
        }
        output_length = dfc_iso_dep_card_answer(&card->link, answer, output);
    } else if(outcome == DfcIsoDepDeselected) {
        forget_session(card);
        dfc_type_a_halt(&card->classic.selection);
    }
    if(output_length) dfc_type_a_reply(reply, output, output_length, true);
    dfc_secure_wipe(output, sizeof(output));
}

// The commands a card takes without a block prologue. False leaves the frame to
// the Classic engine in level 1, and to the caller otherwise.
static bool exchange_raw(DfcMfp* card, const uint8_t* body, size_t length, DfcTypeAFrame* reply) {
    if(length == 2 && dfc_iso_dep_is_rats(body, length)) {
        dfc_iso_dep_card_activate(&card->link, body[1], card->config.ats);
        dfc_type_a_reply(reply, card->config.ats, card->config.ats[0], true);
        return true;
    }
    bool known = card->level == 0 ? body[0] == CMD_WRITE_PERSO || body[0] == CMD_COMMIT_PERSO :
                 card->level == 1 ? body[0] == CMD_NEXT_LOGIN ||
                                        (body[0] == CMD_LOGIN_ANSWER && card->challenged) :
                                    false;
    // The longest is the second half of a login.
    uint8_t message[1 + 2 * DFC_MFP_CHALLENGE];
    if(!known || length > sizeof(message)) return false;
    memcpy(message, body, length);
    size_t answer = run_command(card, message, length);
    if(answer == NO_ANSWER)
        drop(card, reply);
    else
        dfc_type_a_reply(reply, message, answer, true);
    dfc_secure_wipe(message, sizeof(message));
    return true;
}

void dfc_mfp_exchange(DfcMfp* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    dfc_random_operation_begin();
    DfcTypeASelection* selection = &card->classic.selection;
    if(selection->state == DfcTypeAUnselected) {
        // A change of level shows from the next wake-up.
        card->level = card->config.record->level;
        card->classic.config.identity.sak = card->level != 1                ? SAK_ISO_DEP :
                                            card->config.block_count == 128 ? SAK_LEVEL1_2K :
                                                                              SAK_LEVEL1_4K;
    }
    bool selected = selection->state == DfcTypeASelected && request->bits != 7;
    size_t octets = dfc_type_a_octets(request);
    bool intact = octets > 2 && dfc_type_a_parity_ok(request) &&
                  dfc_type_a_crc_ok(request->data, octets);
    if(selected && card->link.active) {
        // A damaged block goes unanswered, and the reader asks again.
        dfc_type_a_silent(reply);
        if(intact) exchange_block(card, request->data, octets - 2, reply);
        return;
    }
    if(selected && intact && !card->classic.encrypted) {
        dfc_type_a_silent(reply);
        if(exchange_raw(card, request->data, octets - 2, reply)) return;
    }
    forget_session(card);
    if(card->level == 1 && !card->link.active) {
        dfc_mfc_exchange(&card->classic, request, reply);
        return;
    }
    dfc_iso_dep_card_reset(&card->link);
    if(dfc_type_a_receive(selection, &card->classic.config.identity, request, reply) !=
       DfcTypeACommand)
        return;
    if(dfc_type_a_is_halt(request->data, octets))
        dfc_type_a_halt(selection);
    else
        dfc_type_a_release(selection);
}

void dfc_mfp_field_off(DfcMfp* card) {
    forget_session(card);
    dfc_iso_dep_card_reset(&card->link);
    dfc_mfc_field_off(&card->classic);
}

bool dfc_mfp_init(DfcMfp* card, const DfcMfpConfig* config) {
    if(!card) return false;
    memset(card, 0, sizeof(*card));
    if(!config || !config->record || config->record->level > 3 || config->record->level == 2 ||
       config->ats[0] > DFC_MFP_ATS_MAX)
        return false;
    const DfcMfcConfig classic = {
        .identity = config->identity,
        .type = config->block_count == 256 ? DfcMfc4K : DfcMfc2K,
        .behavior = config->classic,
        .memory = config->memory,
        .block_count = config->block_count,
    };
    if(!dfc_mfc_init(&card->classic, &classic)) return false;
    card->config = *config;
    // Too short to state a frame size.
    if(card->config.ats[0] < 2) memcpy(card->config.ats, captured_ats, sizeof(captured_ats));
    return true;
}

#endif // DFC_ENABLE_MIFARE_PLUS
