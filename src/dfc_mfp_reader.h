/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * Original MIFARE Plus, reader side: setting a card up in level 0, moving it to level 3,
 * and reading and writing there. In level 1 the card is a Classic, for dfc_mfc_reader.h.
 *
 * Steps give and take whole messages. In level 3, and to move there, they go through
 * ISO/IEC 14443-4: dfc_iso_dep_reader.h or the front end's own. In level 0, and for the
 * login of level 1, a card also takes them as plain frames with a CRC.
 *
 * Follows AN12706. No card has been tried with it yet.
 */
#pragma once

#include "dfc_mfp.h"

#if DFC_ENABLE_MIFARE_PLUS && DFC_ENABLE_READER

#include "dfc_reader_status.h"

#define DFC_MFP_READ_BLOCKS_MAX    15 // A large sector without its trailer
#define DFC_MFP_WRITE_BLOCKS_MAX   3
#define DFC_MFP_READER_MESSAGE_MAX 59

typedef struct {
    uint8_t phase;
    bool authenticated;
    bool first; // The kind of login under way
    bool plain;
    uint8_t refusal; // The card's status after DfcReaderCardError
    uint8_t blocks;
    uint8_t message[DFC_MFP_READER_MESSAGE_MAX];
    uint8_t message_length;
    uint8_t key[DFC_MFP_KEY_LENGTH];
    uint8_t random_a[DFC_MFP_CHALLENGE];
    uint8_t random_b[DFC_MFP_CHALLENGE];
    uint8_t transaction_id[DFC_MFP_TRANSACTION_ID];
    uint8_t card_capabilities[DFC_MFP_CAPABILITIES];
    uint16_t reads;
    uint16_t writes;
    uint8_t cipher_key[DFC_MFP_KEY_LENGTH];
    uint8_t mac_key[DFC_MFP_KEY_LENGTH];
    size_t length; // Of `data`
    uint8_t data[DFC_MFP_READ_BLOCKS_MAX * DFC_MFC_BLOCK_LENGTH]; // What a read brought
} DfcMfpReader;

// The number of a sector's key, for dfc_mfp_reader_begin_login.
static inline uint16_t dfc_mfp_sector_key_number(uint8_t sector, bool key_b) {
    return (uint16_t)(DFC_MFP_SECTOR_KEY_BASE + 2u * sector + key_b);
}

void dfc_mfp_reader_init(DfcMfpReader* reader);

// Level 0. Writes a block, a key or a setting by its number, then moves to level 1.
DfcReaderStatus dfc_mfp_reader_begin_personalize(
    DfcMfpReader* reader,
    uint16_t number,
    const uint8_t data[DFC_MFC_BLOCK_LENGTH]);
DfcReaderStatus dfc_mfp_reader_begin_commit(DfcMfpReader* reader);

// `first` opens a session in level 3. In level 1 it moves the card to level 3, for good,
// when given the key for that: DFC_MFP_CARD_KEY_BASE + DfcMfpKeyLevel3. Without `first`
// it only proves both keys, as the login of level 1 does.
DfcReaderStatus dfc_mfp_reader_begin_login(
    DfcMfpReader* reader,
    bool first,
    uint16_t number,
    const uint8_t key[DFC_MFP_KEY_LENGTH],
    const uint8_t random[DFC_MFP_CHALLENGE]);
// Blocks of one sector, a trailer only alone. `plain` leaves out the encryption, where the
// sector allows it. Every message is authenticated both ways.
DfcReaderStatus
    dfc_mfp_reader_begin_read(DfcMfpReader* reader, uint16_t block, uint8_t count, bool plain);
DfcReaderStatus dfc_mfp_reader_begin_write(
    DfcMfpReader* reader,
    uint16_t block,
    uint8_t count,
    const uint8_t* data);

DfcReaderStatus dfc_mfp_reader_step(
    DfcMfpReader* reader,
    const uint8_t* answer,
    size_t answer_length,
    uint8_t request[DFC_MFP_READER_MESSAGE_MAX],
    size_t* request_length);

// Forgets the session and wipes the keys and data.
void dfc_mfp_reader_forget(DfcMfpReader* reader);

#endif // DFC_ENABLE_MIFARE_PLUS && DFC_ENABLE_READER
