/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * MIFARE Ultralight, Ultralight C, Ultralight EV1 and Ultralight AES, card side.
 *
 * One page engine serves all four. The caller owns the card's pages, laid out
 * as the datasheets number them, with keys and passwords in their own pages.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_aes_session.h"
#include "dfc_build_config.h"
#include "dfc_type_a.h"

#define DFC_MFU_PAGE_LENGTH     4
#define DFC_MFU_PAGES_MAX       DFC_MFU_PAGES_AES
#define DFC_MFU_KEY_LENGTH      16
#define DFC_MFU_COUNTERS        3
#define DFC_MFU_VERSION_LENGTH  8
#define DFC_MFU_SIGNATURE_EV1   32
#define DFC_MFU_SIGNATURE_AES   48
// Pages of each kind. An EV1 comes in two sizes.
#define DFC_MFU_PAGES_ORIGINAL  16
#define DFC_MFU_PAGES_C         48
#define DFC_MFU_PAGES_EV1_SMALL 20
#define DFC_MFU_PAGES_EV1_LARGE 41
#define DFC_MFU_PAGES_AES       60
#define DFC_MFU_COUNTER_MAX     0xFFFFFFu

typedef enum {
    DfcMfuOriginal, // 16 pages
    DfcMfuC, // 48 pages
    DfcMfuEv1, // 20 or 41 pages
    DfcMfuAes, // 60 pages
} DfcMfuType;

// Where copies differ from NXP's cards. Each has been captured both ways. A build has them
// only with DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES, and dfc_mfu_init refuses them without it.
typedef struct {
    // Stay silent for a command an Ultralight C does not have, where NXP's refuses
    // it. The mark of clones: Giantec GT23SC4489, Feiju FJ8010 and USCUID-UL. The
    // other types from NXP all stay silent, and do not need this.
    bool ignores_unknown_commands;
    // Refuse a wrong EV1 password, where NXP cards stay silent.
    bool refuses_failed_login;
    // Two more marks of the USCUID-UL when it is set up as an Ultralight C. It
    // refuses READ_SIG all the same, and accepts a zero step on a full counter.
    bool refuses_read_signature;
    bool full_counter_takes_zero;
} DfcMfuBehavior;

typedef enum {
    DfcMfuSignatureUnlocked,
    DfcMfuSignatureLocked,
    DfcMfuSignatureFrozen, // Locked for good
} DfcMfuSignatureLock;

// What an EV1 or AES card keeps outside its pages. Survives loss of field.
typedef struct {
    uint8_t version[DFC_MFU_VERSION_LENGTH];
    uint8_t signature[DFC_MFU_SIGNATURE_AES]; // An EV1 uses only the start
    uint8_t signature_lock; // DfcMfuSignatureLock, AES only
    uint32_t counters[DFC_MFU_COUNTERS];
    bool counter_torn[DFC_MFU_COUNTERS]; // EV1 only
    uint16_t failed_logins[2]; // For each AES key. EV1 uses the first.
} DfcMfuRecord;

typedef struct {
    DfcTypeAIdentity identity; // Always the real, seven-octet UID
    DfcMfuType type;
    DfcMfuBehavior behavior;
    uint8_t* memory;
    size_t page_count;
    DfcMfuRecord* record; // Unused by the original card and by Ultralight C
} DfcMfuConfig;

typedef enum {
    DfcMfuPhaseCommand,
    DfcMfuPhaseLogin, // Waiting for the reader's token
    DfcMfuPhaseWrite, // Waiting for the data of a compatibility write
} DfcMfuPhase;

typedef enum {
    DfcMfuAccessNone,
    DfcMfuAccessIdentity, // Logged in with the UID retrieval key
    DfcMfuAccessFull,
} DfcMfuAccess;

typedef struct {
    DfcMfuConfig config;
    DfcTypeASelection selection;
    DfcMfuPhase phase;
    DfcMfuAccess access;
    uint8_t page; // Of a compatibility write
    // Settings a card reads at power-up or activation, not when they are written.
    uint8_t auth0;
    bool read_protected;
    bool config_locked;
    uint8_t locks[5]; // Static, then dynamic
#if DFC_ENABLE_MIFARE_ULTRALIGHT_C || DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    uint8_t keys[DFC_ENABLE_MIFARE_ULTRALIGHT_AES ? 2 : 1][DFC_MFU_KEY_LENGTH];
    uint8_t login_key;
    uint8_t random_b[16];
    uint8_t iv[16];
#endif
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    bool messaging_enabled;
    bool messaging; // Commands and replies carry a MAC
    uint8_t mac_key[DFC_AES_KEY_LENGTH];
    uint16_t message_counter;
    bool random_id_enabled;
    bool random_id_drawn;
    DfcTypeAIdentity random_id;
#endif
} DfcMfu;

// False when the type is not built, the page count does not suit it, the UID is
// not seven octets, or a record is missing where the card needs one.
bool dfc_mfu_init(DfcMfu* card, const DfcMfuConfig* config);

// One reader frame, and the card's answer. Silence is a reply of zero bits.
void dfc_mfu_exchange(DfcMfu* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply);

// Loss of field. Written pages and the record stay. Call it as well after
// changing the memory from outside, so the settings are read again.
void dfc_mfu_field_off(DfcMfu* card);
