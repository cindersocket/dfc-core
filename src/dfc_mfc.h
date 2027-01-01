/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * MIFARE Classic and MIFARE Mini, card side.
 *
 * The caller owns the card's memory and hands it to the emulator, which writes
 * committed blocks straight into it.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "dfc_build_config.h"
#include "dfc_crypto1.h"
#include "dfc_type_a.h"

#define DFC_MFC_BLOCK_LENGTH 16
#define DFC_MFC_EXTRA_BLOCKS 8 // The two sectors past the end of some 1K cards

// Sectors of four blocks, and from this block on of sixteen. The last block of each is its
// trailer, with both keys and the access bits.
#define DFC_MFC_LARGE_SECTORS_START 128

static inline uint8_t dfc_mfc_sector_of(uint8_t block) {
    return block < DFC_MFC_LARGE_SECTORS_START ?
               block / 4 :
               (uint8_t)(32 + (block - DFC_MFC_LARGE_SECTORS_START) / 16);
}
static inline uint8_t dfc_mfc_trailer_of(uint8_t block) {
    return block | (block < DFC_MFC_LARGE_SECTORS_START ? 3 : 15);
}

// A block that holds a value: value || ~value || value, least octet first, then an
// address octet, ~address, address and ~address.
static inline bool dfc_mfc_parse_value(const uint8_t data[16], int32_t* value, uint8_t* address) {
    uint32_t raw = 0;
    for(unsigned i = 4; i-- != 0;) {
        if(data[i] != data[8 + i] || data[i] != (uint8_t)~data[4 + i]) return false;
        raw = raw << 8 | data[i];
    }
    if(data[14] != data[12] || data[13] != (uint8_t)~data[12] || data[15] != data[13])
        return false;
    memcpy(value, &raw, sizeof(raw));
    *address = data[12];
    return true;
}
static inline void dfc_mfc_format_value(uint8_t data[16], int32_t value, uint8_t address) {
    uint32_t raw;
    memcpy(&raw, &value, sizeof(raw));
    for(unsigned i = 0; i < 4; i++) {
        data[i] = data[8 + i] = (uint8_t)(raw >> (8 * i));
        data[4 + i] = (uint8_t)~data[i];
    }
    data[12] = data[14] = address;
    data[13] = data[15] = (uint8_t)~address;
}

typedef enum {
    DfcMfcMini,
    DfcMfc1K,
    DfcMfc4K,
    DfcMfc2K, // Only as level 1 of a MIFARE Plus
} DfcMfcType;

typedef enum {
    DfcMfcNonceRandom, // All 32 bits vary, as on NXP EV1 silicon
    DfcMfcNonceWeak, // One of 65,535 values from the 16-bit generator
    DfcMfcNonceStatic, // `static_nonce` every time
} DfcMfcNonce;

// Where silicon differs. Zero is the behaviour of NXP Classic EV1, as recorded in batch
// 20261229-43. That card refuses a damaged frame of the right length with 5, or with 1
// while a value waits for its transfer or operand, and one of any other length in
// silence. Either ends the session. It ignores the top bit of a value operand, and
// takes a decrement of a negative value by zero for an overflow. That card also takes
// `set_mod_type`, which the original Classic did not have.
//
// A build has what is not NXP's only with DFC_ENABLE_MIFARE_CLASSIC_CLONES,
// DFC_ENABLE_MIFARE_GEN1A or DFC_ENABLE_MIFARE_GEN4. Without it, dfc_mfc_init refuses.
typedef struct {
    DfcMfcNonce nonce;
    // For a login with Key A. The first login inside a session gets a challenge 160 steps
    // later in the generator. Those after it get one that cannot be foreseen.
    uint32_t static_nonce;
    uint32_t static_nonce_b; // With Key B. One specimen keeps a second value
    // Key B stays usable when the access bits make it readable. NXP cards
    // accept that login and then refuse every command. Here it reads and writes the
    // trailer as Key A does.
    bool readable_key_b_has_access;
    // Answer a failed login with an encrypted refusal. Other cards stay silent.
    bool refuses_failed_login;
    // Offer a challenge for a block past the end of memory, then fail the login.
    bool challenge_past_end;
    // SET_MOD_TYPE, which writes the load modulation byte in block 0.
    bool set_mod_type;
    // Answer every refusal with 5, where NXP cards send 4.
    bool refuses_with_5;
    // The Gen 1a magic card: a seven-bit 40 and then 43, sent before selection,
    // open every block to plain reads and writes. Writing block 0 changes the UID.
    bool gen1a_backdoor;
    // Wrong parity in a command itself, any damage to a login, and a login past the end
    // of memory all end the session in silence. The card also overlooks the parity of a
    // login answer, and leaves a bit out of the parity after a split anticollision octet.
    bool silent_on_damage;
    // A login that is damaged, or for a block that does not exist, is refused in the
    // clear even inside a session, and damaged data with 1. The parity after a split
    // anticollision octet covers only the bits the card sends.
    bool refuses_in_clear;
    // The first digit of an opcode selects the command, once its block is known to
    // exist. So 31 reads, 5F halts, and every F0 to FF goes unanswered.
    bool loose_opcodes;
    // The Fudan FM11RF32N, a 4K card, on top of loose opcodes and silence on
    // damage. It refuses a login with a damaged CRC like any command. A login code with
    // bit 1 set, such as 62, opens a sector that refuses every command if the latest
    // login without that bit was for the same sector. One inside a session is exempt.
    // A value stays in its buffer after a transfer.
    bool fm11rf32n;
    // The SAK of the first cascade level of a seven-octet UID is the card's own with the
    // cascade bit set, 0C for 08, as a Gen 3 magic card sends it. NXP cards send 04.
    bool sak_in_cascade;
    // Logins 64 and 65 take `backdoor_key` for any block. That session reads the
    // whole card, whatever the access bits say, and changes nothing.
    bool has_backdoor_key;
    uint8_t backdoor_key[DFC_CRYPTO1_KEY_LENGTH];
    // The Gen 4 magic card, which dfc_gen4.h drives. Damage ends the session in
    // silence, save for the last parity bit of a command, which it overlooks. Of a login
    // answer it checks nothing but the parity, so one wrong key in 256 gets in.
    // Block 0 is like any other. `last_block` is the last that takes a
    // login, and `block0_locked` keeps block 0 from being written.
    bool gen4;
    uint8_t last_block;
    bool block0_locked;
} DfcMfcBehavior;

typedef struct {
    DfcTypeAIdentity identity;
    DfcMfcType type;
    DfcMfcBehavior behavior;
    // A 1K card may carry two more sectors after its own: the EV1 originality
    // sectors, addressed 64 to 71, or with `hidden_sectors` the ones a Fudan
    // FM11RF08S addresses as 128 to 135.
    uint8_t* memory;
    size_t block_count;
    bool hidden_sectors;
    // One for each sector in `memory`, for a card whose nested challenge depends
    // only on this and the sector's key. NULL draws one like any other login. Must
    // outlive the card.
    const uint16_t* nested_seeds;
} DfcMfcConfig;

typedef enum {
    DfcMfcPhaseCommand,
    DfcMfcPhaseLogin, // Waiting for the reader's answer to a challenge
    DfcMfcPhaseWrite, // Waiting for the data of `block`
    DfcMfcPhaseOperand, // Waiting for the operand of `command`
} DfcMfcPhase;

typedef enum {
    DfcMfcBackdoorClosed,
    DfcMfcBackdoorKnocked, // Heard the first of the two frames that open it
    DfcMfcBackdoorOpen,
    DfcMfcBackdoorWrite, // Waiting for the data of `block`
} DfcMfcBackdoor;

typedef struct {
    DfcMfcConfig config; // The backdoor can change its UID
    DfcTypeASelection selection;
    DfcCrypto1 cipher;
    uint32_t nonce;
    DfcMfcPhase phase;
    DfcMfcBackdoor backdoor;
    bool encrypted; // The cipher is running, from the first challenge on
    bool nested; // The latest login came inside a session
    bool authenticated;
    bool key_b;
    bool key_backdoor; // Logged in with the backdoor key
    uint8_t sector;
    // For an FM11RF32N, the sector of the latest login without bit 1, plus one.
    uint8_t marked_sector;
    bool sector_refuses;
    uint8_t command;
    uint8_t block;
    // The transfer buffer, which survives a login to another sector.
    bool transfer_valid;
    uint8_t transfer_address;
    int32_t transfer_value;
} DfcMfc;

// The number of blocks a card type addresses, or zero when it is not built.
size_t dfc_mfc_block_count(DfcMfcType type);

// False when the type is not built, the memory does not match it, or the
// identity is not usable. Nothing is retained on failure.
bool dfc_mfc_init(DfcMfc* card, const DfcMfcConfig* config);

// One reader frame, and the card's answer. Silence is a reply of zero bits.
void dfc_mfc_exchange(DfcMfc* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply);

// Loss of field. Committed memory stays.
void dfc_mfc_field_off(DfcMfc* card);

// Ends a login and leaves the card selected.
void dfc_mfc_forget_session(DfcMfc* card);

// Sends data with its CRC, encrypted when a login is under way.
void dfc_mfc_send(DfcMfc* card, const uint8_t* data, size_t length, DfcTypeAFrame* reply);

// The access rules alone, for a card that applies them under another login. The
// card's `key_b` says which key is in use. `block` must exist.
//
// Reads a block as that key sees it: a trailer hides what the key may not see.
// False when the key may not read the block, and `data` is then unspecified.
bool dfc_mfc_load(const DfcMfc* card, uint8_t block, uint8_t data[DFC_MFC_BLOCK_LENGTH]);
bool dfc_mfc_may_write(const DfcMfc* card, uint8_t block);
// Whether the access bits of a block's sector agree with their complements.
bool dfc_mfc_access_is_valid(const DfcMfc* card, uint8_t block);
