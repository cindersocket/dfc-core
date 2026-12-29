/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The MIFARE Ultralight family, reader side.
 *
 * Works like dfc_mfc_reader.h: begin an operation, then step until it is no longer
 * pending. It starts with a selected card. A refusal unselects the card and ends its
 * session, so the reader forgets the session too.
 */
#pragma once

#include "dfc_challenge.h"
#include "dfc_mfu.h"
#include "dfc_type_a_reader.h"

#if DFC_ENABLE_ULTRALIGHT_FAMILY && DFC_ENABLE_READER

typedef struct {
    DfcMfuType type;
    uint8_t phase;
    bool unsent;
    // After DfcReaderCardError, the card's four-bit code or DFC_READER_SILENCE.
    uint8_t refusal;
    // What the card sent, inside the answer given to the step that finished. NULL for an
    // operation that brings nothing.
    const uint8_t* data;
    size_t length;
    size_t expected;
    uint8_t message[21];
    uint8_t message_length;
#if DFC_ENABLE_MIFARE_ULTRALIGHT_C || DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    uint8_t key[DFC_MFU_KEY_LENGTH];
    uint8_t random_a[DFC_CHALLENGE_MAX];
    uint8_t random_b[DFC_CHALLENGE_MAX];
    uint8_t iv[DFC_CHALLENGE_MAX];
#endif
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    bool wants_messaging;
    bool messaging; // Every command and answer carries a MAC
    uint16_t message_counter;
    uint8_t mac_key[DFC_MFU_KEY_LENGTH];
#endif
} DfcMfuReader;

void dfc_mfu_reader_init(DfcMfuReader* reader, DfcMfuType type);

// Each starts one operation. DfcReaderInvalid while another runs or when an argument is
// out of range, DfcReaderUnsupported when the card type has no such command.
//
// Four pages from this one on. The card starts over at page 0 when it runs out.
DfcReaderStatus dfc_mfu_reader_begin_read(DfcMfuReader* reader, uint8_t page);
// EV1 and AES: every page from `first` to `last`.
DfcReaderStatus dfc_mfu_reader_begin_fast_read(DfcMfuReader* reader, uint8_t first, uint8_t last);
DfcReaderStatus
    dfc_mfu_reader_begin_write(DfcMfuReader* reader, uint8_t page, const uint8_t data[4]);
// The Classic way to write, which only differs on air. The AES card does not know it.
DfcReaderStatus dfc_mfu_reader_begin_compatible_write(
    DfcMfuReader* reader,
    uint8_t page,
    const uint8_t data[4]);
#if DFC_ENABLE_MIFARE_ULTRALIGHT_C || DFC_ENABLE_MIFARE_ULTRALIGHT_AES
// Ultralight C takes a 2K3DES key and an 8-octet challenge, and has key 0 only. The AES
// card has keys 0 and 1 and a 16-octet challenge. Its settings say whether `messaging`
// follows a login. `random` must be unpredictable.
DfcReaderStatus dfc_mfu_reader_begin_login(
    DfcMfuReader* reader,
    uint8_t number,
    const uint8_t key[DFC_MFU_KEY_LENGTH],
    const uint8_t* random,
    bool messaging);
// The four pages that give the card this key, for writes from its first key page on.
void dfc_mfu_reader_key_pages(
    DfcMfuType type,
    const uint8_t key[DFC_MFU_KEY_LENGTH],
    uint8_t pages[DFC_MFU_KEY_LENGTH]);
#endif
// EV1. The answer is the two octets the card has for this. A wrong password earns silence.
DfcReaderStatus dfc_mfu_reader_begin_password(DfcMfuReader* reader, const uint8_t password[4]);
// EV1 and AES.
DfcReaderStatus dfc_mfu_reader_begin_version(DfcMfuReader* reader);
DfcReaderStatus dfc_mfu_reader_begin_read_signature(DfcMfuReader* reader);
DfcReaderStatus dfc_mfu_reader_begin_read_counter(DfcMfuReader* reader, uint8_t counter);
DfcReaderStatus
    dfc_mfu_reader_begin_increment(DfcMfuReader* reader, uint8_t counter, uint32_t step);
DfcReaderStatus dfc_mfu_reader_begin_select_virtual_card(
    DfcMfuReader* reader,
    const uint8_t installation[16],
    const uint8_t capabilities[4]);
// EV1: whether a counter was torn while it was written. BD says it was not.
DfcReaderStatus dfc_mfu_reader_begin_check_tearing(DfcMfuReader* reader, uint8_t counter);
// AES: the originality signature, twelve parts of four octets, and its lock.
DfcReaderStatus
    dfc_mfu_reader_begin_write_signature(DfcMfuReader* reader, uint8_t part, const uint8_t data[4]);
DfcReaderStatus
    dfc_mfu_reader_begin_lock_signature(DfcMfuReader* reader, DfcMfuSignatureLock lock);
DfcReaderStatus dfc_mfu_reader_begin_halt(DfcMfuReader* reader);

DfcReaderStatus
    dfc_mfu_reader_step(DfcMfuReader* reader, const DfcTypeAFrame* answer, DfcTypeAFrame* request);

// Forgets the session and wipes the keys.
void dfc_mfu_reader_forget(DfcMfuReader* reader);

#endif // DFC_ENABLE_ULTRALIGHT_FAMILY && DFC_ENABLE_READER
