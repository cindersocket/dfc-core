/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The Ultimate Magic Card, also sold as Gen 4 GTU, card side. It poses as a MIFARE
 * Classic or an Ultralight of any size, and takes its settings from commands that
 * start with CF and a password.
 *
 * Follows version 03A0 as captured, faults included. As a DESFire card it has only
 * the SAK and an ATS, and answers every command 6D00.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "dfc_build_config.h"
#include "dfc_mfc.h"
#include "dfc_type_a.h"

#define DFC_GEN4_BLOCKS          256
#define DFC_GEN4_MEMORY_LENGTH   (DFC_GEN4_BLOCKS * DFC_MFC_BLOCK_LENGTH)
#define DFC_GEN4_SETTINGS_LENGTH 30
#define DFC_GEN4_PASSWORD_LENGTH 4
#define DFC_GEN4_ATS_MAX         16

// The settings, as the card reports them and takes them in one command.
enum {
    DfcGen4Ultralight = 0, // 1 for an Ultralight, anything else for a Classic
    DfcGen4UidLength = 1, // 0, 1 and 2 for 4, 7 and 10 octets
    DfcGen4Password = 2,
    DfcGen4Shadow = 6, // DFC_GEN4_SHADOW_*, all others as 4
    DfcGen4AtsLength = 7, // Zero refuses RATS
    DfcGen4Ats = 8,
    DfcGen4Atqa = 24, // In transmission order
    DfcGen4Sak = 26,
    DfcGen4UltralightMode = 27, // DFC_GEN4_MODE_*
    DfcGen4LastBlock = 28, // The last block or page a reader may use
    DfcGen4LockBlock0 = 29, // 1 refuses to write block 0 after a login
};

#define DFC_GEN4_COMMAND 0xCF // The password and one of these follow
typedef enum {
    DfcGen4SetShadow = 0x32,
    DfcGen4SetAts = 0x34,
    DfcGen4SetAtqaSak = 0x35,
    DfcGen4SetUidLength = 0x68,
    DfcGen4SetType = 0x69,
    DfcGen4SetUltralightMode = 0x6A,
    DfcGen4SetLastBlock = 0x6B,
    DfcGen4GetSettings = 0xC6,
    DfcGen4GetVersion = 0xCC,
    DfcGen4WriteBlock = 0xCD,
    DfcGen4ReadBlock = 0xCE,
    DfcGen4SetBlock0Lock = 0xCF,
    DfcGen4SetSettings = 0xF0,
    DfcGen4SetPassword = 0xFE,
} DfcGen4Function;

// The card keeps every block twice, once to show and once in store. The modes differ in
// what a write reaches. The settings commands always reach what is shown.
#define DFC_GEN4_SHADOW_KEEP      0 // Both, as in mode 2
#define DFC_GEN4_SHADOW_READ_ONCE 1 // The store. The next read shows it, and only that one
#define DFC_GEN4_SHADOW_DEFAULT   2 // Both. Setting it shows what is in store
#define DFC_GEN4_SHADOW_RESTORE   3 // What is shown
#define DFC_GEN4_SHADOW_HIDE      4 // The store, unseen until mode 2

// Ultralight modes 0, 1 and 3 behave alike: Ultralight EV1, NTAG and Ultralight.
#define DFC_GEN4_MODE_ULTRALIGHT_C 2

typedef struct {
    // All blocks. An Ultralight page takes the first four octets of a block.
    uint8_t* memory; // DFC_GEN4_MEMORY_LENGTH octets
    uint8_t* settings; // DFC_GEN4_SETTINGS_LENGTH octets, written by the reader too
    // The store, as long as the memory. NULL makes do without: writes that would only
    // reach it are lost, and mode 2 brings nothing back.
    uint8_t* store;
} DfcGen4Config;

typedef enum {
    DfcGen4PhaseCommand,
    DfcGen4PhaseWrite, // Waiting for the data of a compatibility write
    DfcGen4PhaseLogin, // Waiting for the second message of an Ultralight C login
} DfcGen4Phase;

typedef struct {
    DfcGen4Config config;
    DfcMfc classic; // The session of a Classic login, and the selection of every mode
    // Type, UID length, ATQA, SAK, ATS and limit count from the next wake-up on.
    uint8_t active[DFC_GEN4_SETTINGS_LENGTH];
    DfcGen4Phase phase;
    uint8_t target; // Of a compatibility write
    // The page written last, and whether that shows only once the card is selected again.
    bool has_written;
    bool pending;
    uint8_t page;
    uint8_t written[4];
    uint8_t iv[8]; // Of an Ultralight C login
    bool frozen; // Hears nothing until the field goes
    bool deaf; // Overlooks one settings command, after a login or a page read
    bool iso; // RATS was answered
    bool read_once; // `once` is still to be shown from the store
    uint8_t once;
    // Past the end of a short settings command the card takes what an earlier one left.
    uint8_t received[DFC_GEN4_ATS_MAX + 7];
} DfcGen4;

// False for missing memory or settings that describe no card.
bool dfc_gen4_init(DfcGen4* card, const DfcGen4Config* config);

// One reader frame, and the card's answer. Silence is a reply of zero bits.
void dfc_gen4_exchange(DfcGen4* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply);

// Loss of field. The memory and settings stay.
void dfc_gen4_field_off(DfcGen4* card);

// The identity that settings and memory add up to. False for settings that describe no
// card. Here because reading a credential file needs it, with or without the card.
static inline bool dfc_gen4_identity(
    const uint8_t settings[DFC_GEN4_SETTINGS_LENGTH],
    const uint8_t* memory,
    DfcTypeAIdentity* identity) {
    memset(identity, 0, sizeof(*identity));
    size_t length = 4 + 3 * (size_t)settings[DfcGen4UidLength];
    if(length > sizeof(identity->uid)) return false;
    identity->uid_length = (uint8_t)length;
    memcpy(identity->uid, memory, length);
    // Page 0 of an Ultralight ends in a check octet, and page 1 is the next block.
    if(settings[DfcGen4Ultralight] == 1 && length == 7)
        memcpy(identity->uid + 3, memory + DFC_MFC_BLOCK_LENGTH, 4);
    memcpy(identity->atqa, settings + DfcGen4Atqa, sizeof(identity->atqa));
    identity->sak = settings[DfcGen4Sak];
    return settings[DfcGen4AtsLength] <= DFC_GEN4_ATS_MAX;
}
