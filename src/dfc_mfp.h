/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * Original MIFARE Plus (S, X and SE), card side, in security levels 0, 1 and 3.
 *
 * Level 1 is the MIFARE Classic engine over the same memory. Only commands with
 * a published example or a trace behind them are carried out. The card refuses
 * the rest, including every level 2 command.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_build_config.h"
#include "dfc_iso_dep_card.h"
#include "dfc_mfc.h"

#define DFC_MFP_KEY_LENGTH     16
#define DFC_MFP_CARD_KEYS      5
#define DFC_MFP_SECTOR_KEYS    80
#define DFC_MFP_SETTING_BLOCKS 4
#define DFC_MFP_CHALLENGE      16
#define DFC_MFP_TRANSACTION_ID 4
#define DFC_MFP_CAPABILITIES   6
#define DFC_MFP_ATS_MAX        20

// Numbers of the keys and settings that sit outside block memory.
#define DFC_MFP_SECTOR_KEY_BASE 0x4000 // Two for each sector, key A first
#define DFC_MFP_CARD_KEY_BASE   0x9000
#define DFC_MFP_SETTING_BASE    0xB000

typedef enum {
    DfcMfpKeyMaster,
    DfcMfpKeyConfiguration,
    DfcMfpKeyLevel2,
    DfcMfpKeyLevel3,
    DfcMfpKeyLevel1Login,
} DfcMfpCardKey;

// What the card keeps besides its blocks. The card writes to it.
typedef struct {
    uint8_t level; // 0, 1 or 3
    uint8_t personalized; // One bit for each card key written in level 0
    uint8_t card_keys[DFC_MFP_CARD_KEYS][DFC_MFP_KEY_LENGTH];
    uint8_t sector_keys[DFC_MFP_SECTOR_KEYS][DFC_MFP_KEY_LENGTH];
    uint8_t settings[DFC_MFP_SETTING_BLOCKS][DFC_MFC_BLOCK_LENGTH];
} DfcMfpRecord;

typedef struct {
    DfcTypeAIdentity identity; // The security level decides the SAK
    DfcMfcBehavior classic; // Level 1
    // Plus X has a level 2 and must pass through it on the way to level 3.
    // Level 2 is not emulated, so such a card stays in level 1.
    bool has_level2;
    uint8_t* memory;
    size_t block_count; // 128 or 256
    DfcMfpRecord* record;
    uint8_t ats[DFC_MFP_ATS_MAX]; // All zero selects the captured level 3 ATS
} DfcMfpConfig;

typedef struct {
    DfcMfpConfig config;
    DfcMfc classic; // Also owns the selection state for every level
    DfcIsoDepCard link;
    uint8_t level; // As of the last wake-up
    // Login in progress
    bool challenged;
    bool first_login;
    uint16_t login_key;
    uint8_t random_b[DFC_MFP_CHALLENGE];
    uint8_t reader_capabilities[DFC_MFP_CAPABILITIES];
    // Level 3 session
    bool authenticated;
    uint8_t session_key; // Index into sector_keys
    uint16_t reads;
    uint16_t writes;
    uint8_t transaction_id[DFC_MFP_TRANSACTION_ID];
    uint8_t cipher_key[DFC_MFP_KEY_LENGTH];
    uint8_t mac_key[DFC_MFP_KEY_LENGTH];
} DfcMfp;

// False when the memory, identity, record or ATS is not usable.
bool dfc_mfp_init(DfcMfp* card, const DfcMfpConfig* config);

// One reader frame, and the card's answer. Silence is a reply of zero bits.
void dfc_mfp_exchange(DfcMfp* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply);

// Loss of field. Memory and the record stay.
void dfc_mfp_field_off(DfcMfp* card);
