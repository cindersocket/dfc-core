/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * A MIFARE card as a credential file holds it: Classic, Mini, the Ultralight
 * family, Plus and the Ultimate Magic Card. docs/credential-schema-v8.md lists the fields.
 *
 * Reading a file needs none of the cards in the build. Starting one does.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_build_config.h"
#include "dfc_file.h"
#include "dfc_gen4.h"
#include "dfc_mfp.h"
#include "dfc_mfu.h"
#include "dfc_mifare.h"

#define DFC_MIFARE_SECTORS_MAX 40
#define DFC_MIFARE_UNITS_MAX   256 // Blocks or pages
#define DFC_MIFARE_MEMORY_MAX  4096
// Holds the memory, record or second memory, and extensions of any card.
#define DFC_MIFARE_STORAGE_MAX (2 * DFC_MIFARE_MEMORY_MAX + DFC_EXTENSION_MAX)

// How a specimen differs from the usual silicon. DfcMfcBehavior, DfcMfuBehavior
// and DfcMfpConfig say what each one does. The values are those a file stores.
#define DFC_MIFARE_WEAK_NONCE                0x0001u
#define DFC_MIFARE_STATIC_NONCE              0x0002u
#define DFC_MIFARE_READABLE_KEY_B_HAS_ACCESS 0x0004u
#define DFC_MIFARE_CHALLENGE_PAST_END        0x0008u
#define DFC_MIFARE_SET_MOD_TYPE              0x0010u
#define DFC_MIFARE_REFUSES_FAILED_LOGIN      0x0020u
#define DFC_MIFARE_IGNORES_UNKNOWN_COMMANDS  0x0040u
#define DFC_MIFARE_HAS_LEVEL2                0x0080u
#define DFC_MIFARE_REFUSES_READ_SIGNATURE    0x0100u
#define DFC_MIFARE_FULL_COUNTER_TAKES_ZERO   0x0200u
#define DFC_MIFARE_REFUSES_WITH_5            0x0400u
#define DFC_MIFARE_GEN1A_BACKDOOR            0x0800u
#define DFC_MIFARE_SILENT_ON_DAMAGE          0x1000u
#define DFC_MIFARE_HAS_BACKDOOR_KEY          0x2000u
#define DFC_MIFARE_HIDDEN_SECTORS            0x4000u
#define DFC_MIFARE_LOOSE_OPCODES             0x8000u
#define DFC_MIFARE_REFUSES_IN_CLEAR          0x10000u
#define DFC_MIFARE_FM11RF32N                 0x20000u // With the two marks it builds on
#define DFC_MIFARE_SAK_IN_CASCADE            0x40000u
#define DFC_MIFARE_BEHAVIOR_COUNT            19

typedef struct {
    uint8_t card_type; // DfcCardType
    DfcUidProvenance uid_provenance;
    DfcTypeAIdentity identity; // SAK zero for a Plus, whose level decides it. That of an
    // Ultimate Magic Card is the one dfc_gen4_identity finds
    uint32_t behavior; // DFC_MIFARE_*
    uint32_t static_nonce; // For a login with Key A
    uint32_t static_nonce_b; // With Key B, usually the same
    uint8_t backdoor_key[DFC_CRYPTO1_KEY_LENGTH];
    uint8_t ats[DFC_MFP_ATS_MAX]; // Plus only. All zero selects a default
    // One for each sector of a Classic card with constant nested challenges.
    uint16_t nested_seeds[DFC_MIFARE_SECTORS_MAX];
    uint8_t nested_seed_count;
    // All blocks or pages in order, keys in place. Not owned.
    uint8_t* memory;
    size_t memory_length;
    // A partial dump. One bit for each block or page, the first in the most
    // significant bit. An unknown one is zero in `memory`.
    bool partial;
    uint8_t known[DFC_MIFARE_UNITS_MAX / 8];
    DfcMfuRecord ultralight; // Ultralight EV1 and AES
    DfcMfpRecord* plus; // Plus only. Not owned
    uint8_t settings[DFC_GEN4_SETTINGS_LENGTH]; // Ultimate Magic Card only
    // What the shadow mode of an Ultimate Magic Card keeps in store, as long as the
    // memory. Not owned. NULL when a file has nothing in store that `memory` does not
    // show. A card started without one loses what is written to it.
    uint8_t* store;
    // From a newer writer, saved again as they came. Not owned.
    const uint8_t* extensions;
    size_t extensions_length;
} DfcMifareFile;

// Octets in a block or page of a card type, or zero when it is not a MIFARE card
// of this kind.
size_t dfc_mifare_unit_length(uint8_t card_type);
size_t dfc_mifare_classic_sectors(size_t blocks);
// Octets of the originality signature a file holds, or zero.
size_t dfc_mifare_signature_length(uint8_t card_type);

static inline bool dfc_mifare_unit_is_known(const DfcMifareFile* file, size_t unit) {
    return file->known[unit / 8] & 0x80 >> unit % 8;
}
static inline void dfc_mifare_unit_set_known(DfcMifareFile* file, size_t unit) {
    file->known[unit / 8] |= (uint8_t)(0x80 >> unit % 8);
}

// Every rule a file must meet.
DfcModelStatus dfc_mifare_file_validate(const DfcMifareFile* file);

#if DFC_ENABLE_MIFARE_EMULATOR

// The card type a DfcMifareType has in a file.
DfcCardType dfc_mifare_card_type(DfcMifareType type);

// The DFC_MIFARE_* marks that this build can follow on a card of that type. What only
// clones and magic cards do has to be switched on, see dfc_build_config.h.
uint32_t dfc_mifare_behaviors(DfcCardType type);

// Starts the card. It writes to `file` and what that points to, all of which must
// outlive it. Unsupported when this build leaves the card, or a mark it has, out.
DfcModelStatus dfc_mifare_file_open(DfcMifareFile* file, DfcMifare* card);

// Takes over what a running card changed outside `file`, before saving.
void dfc_mifare_file_sync(DfcMifareFile* file, const DfcMifare* card);

#endif

// What an Ultralight EV1 or AES keeps besides pages and signature, as a file holds
// it. Numbers are little-endian: version (8), signature lock (1), three counters
// (3 each), their torn flags (1 each), failed logins for each AES key (2 each).
#define DFC_MIFARE_ULTRALIGHT_STATE_LENGTH 25
bool dfc_mifare_ultralight_state_load(
    DfcMfuRecord* record,
    const uint8_t data[DFC_MIFARE_ULTRALIGHT_STATE_LENGTH]);
void dfc_mifare_ultralight_state_store(
    const DfcMfuRecord* record,
    uint8_t data[DFC_MIFARE_ULTRALIGHT_STATE_LENGTH]);

#if DFC_ENABLE_MIFARE_FILES && DFC_ENABLE_DER_DECODER
// Reads a .dfcb. `file` points into `data`, which must outlive it. It is zeroed on
// failure. Unsupported for a DESFire card.
DfcModelStatus dfc_mifare_der_decode(DfcMifareFile* file, uint8_t* data, size_t length);
#endif

#if DFC_ENABLE_MIFARE_FILES && DFC_ENABLE_DER_ENCODER
// Writes a .dfcb. With `out` NULL and no capacity it only sets `*length`.
DfcModelStatus
    dfc_mifare_der_encode(const DfcMifareFile* file, uint8_t* out, size_t capacity, size_t* length);
#endif
