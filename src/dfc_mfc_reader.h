/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * MIFARE Classic and Mini, reader side. It also serves a MIFARE Plus in level 1, and an
 * Ultimate Magic Card that poses as a Classic.
 *
 *     dfc_mfc_reader_init(&reader, &identity);              // From dfc_type_a_reader.h
 *     dfc_mfc_reader_begin_login(&reader, DfcMfcLoginA, 4, key, random);
 *     answer = silence;
 *     while((status = dfc_mfc_reader_step(&reader, &answer, &request)) == DfcReaderPending)
 *         transmit(&request, &answer);
 *
 * One operation runs at a time. The radio must send and report parity as it is in the
 * frame, because this card encrypts it. After any refusal the card waits to be selected
 * again, and the reader forgets the session: start over with dfc_mfc_reader_init.
 */
#pragma once

#include "dfc_mfc.h"
#include "dfc_type_a_reader.h"

#if DFC_ENABLE_CRYPTO1 && DFC_ENABLE_READER

// The instruction of each login.
typedef enum {
    DfcMfcLoginA = 0x60,
    DfcMfcLoginB = 0x61,
    // With the one key that opens any sector of some Fudan cards, for reading only
    DfcMfcLoginBackdoorA = 0x64,
    DfcMfcLoginBackdoorB = 0x65,
} DfcMfcLogin;

// What an operation does to the card's transfer buffer.
typedef enum {
    DfcMfcDecrement = 0xC0,
    DfcMfcIncrement = 0xC1,
    DfcMfcRestore = 0xC2, // Takes the value over as it is
} DfcMfcValueStep;

typedef struct {
    uint8_t uid[4]; // The part the cipher uses
    DfcCrypto1 cipher;
    bool encrypted;
    bool authenticated;
    bool unlocked; // By the Gen 1a backdoor, so that commands go in plain
    bool unsent;
    uint8_t phase;
    uint8_t command[2];
    uint8_t block; // Of the latest login
    // After DfcReaderCardError, the card's four-bit code or DFC_READER_SILENCE. A wrong
    // key earns silence from most cards.
    uint8_t refusal;
    uint8_t key[DFC_CRYPTO1_KEY_LENGTH];
    uint8_t random[4];
    uint32_t nonce; // The card's latest challenge
    uint8_t data[DFC_MFC_BLOCK_LENGTH]; // What a read brought, or what is being written
} DfcMfcReader;

void dfc_mfc_reader_init(DfcMfcReader* reader, const DfcTypeAIdentity* identity);

// Each starts one operation. DfcReaderInvalid when the session does not allow it.
//
// A login inside a session moves it to another sector or key. `random` is the reader's
// challenge, four octets nobody can predict.
DfcReaderStatus dfc_mfc_reader_begin_login(
    DfcMfcReader* reader,
    DfcMfcLogin login,
    uint8_t block,
    const uint8_t key[DFC_CRYPTO1_KEY_LENGTH],
    const uint8_t random[4]);
// Leaves the block in `data`.
DfcReaderStatus dfc_mfc_reader_begin_read(DfcMfcReader* reader, uint8_t block);
DfcReaderStatus dfc_mfc_reader_begin_write(
    DfcMfcReader* reader,
    uint8_t block,
    const uint8_t data[DFC_MFC_BLOCK_LENGTH]);
// Changes nothing in the block until a transfer stores the result, there or elsewhere in
// the sector. The card says nothing when it accepts, so allow it its full time to refuse.
DfcReaderStatus dfc_mfc_reader_begin_value(
    DfcMfcReader* reader,
    DfcMfcValueStep step,
    uint8_t block,
    uint32_t amount);
DfcReaderStatus dfc_mfc_reader_begin_transfer(DfcMfcReader* reader, uint8_t block);
// SET_MOD_TYPE of a Classic EV1: how strongly it answers. Needs key A of sector 0.
DfcReaderStatus dfc_mfc_reader_begin_modulation(DfcMfcReader* reader, bool strong);
DfcReaderStatus dfc_mfc_reader_begin_halt(DfcMfcReader* reader);
// Opens a Gen 1a card that was halted or just powered, not selected. Reads and writes
// then reach every block without a key.
DfcReaderStatus dfc_mfc_reader_begin_unlock(DfcMfcReader* reader);

DfcReaderStatus
    dfc_mfc_reader_step(DfcMfcReader* reader, const DfcTypeAFrame* answer, DfcTypeAFrame* request);

// Forgets the session and wipes the key.
void dfc_mfc_reader_forget(DfcMfcReader* reader);

#endif // DFC_ENABLE_CRYPTO1 && DFC_ENABLE_READER
