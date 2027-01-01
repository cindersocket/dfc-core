/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * ISO/IEC 14443-4, reader side: activation and the block layer that carries whole
 * messages to a DESFire or MIFARE Plus. PC/SC readers and most NFC stacks have their own.
 * This is for a front end that only sends and receives frames.
 *
 * Frames here carry no CRC, as in dfc_iso_dep_card.h. dfc_type_a_reply adds one.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_build_config.h"

#if DFC_ENABLE_READER

#include "dfc_reader_status.h"

#define DFC_ISO_DEP_READER_FRAME_MAX 253 // With the CRC and a front end's status, 256
#define DFC_ISO_DEP_ATS_MAX          32

typedef struct {
    uint8_t phase;
    bool active;
    uint8_t sequence; // The number of the next block we send
    uint8_t retries;
    // The most octets the card takes in one block.
    uint8_t max_inf;
    uint8_t card_number; // Given in RATS
    bool sends_cid; // Whether blocks carry it
    uint8_t rates; // PPS1
    uint8_t ats[DFC_ISO_DEP_ATS_MAX]; // Starts with its length. Longer ones are cut
    // After a step that is pending: how many times its usual limit the card asked to have
    // for the next answer. Zero when it asked for nothing. It may ask without end, so the
    // caller decides how long is too long.
    uint8_t extra_time;
    const uint8_t* message;
    size_t message_length;
    size_t offset;
    size_t part;
    uint8_t* answer;
    size_t capacity;
    size_t answer_length; // Complete once a step returns DfcReaderOk
} DfcIsoDepReader;

// RATS to a card just selected. `size_code` says which frames the front end can take: 5
// for 64 octets, 8 for 256.
void dfc_iso_dep_reader_begin(DfcIsoDepReader* link, uint8_t size_code);
// Gives the card a number other than 0, 1 through 14, which every block then carries if
// the card's ATS says that it takes one. Call between begin and the first step.
DfcReaderStatus dfc_iso_dep_reader_set_cid(DfcIsoDepReader* link, uint8_t cid);
// PPS: asks for other bit rates, `dsi` for the card's and `dri` for the reader's, each 0
// for 106 kbit/s up to 3 for 848. Only right after activation. The front end changes its
// rate once the step returns DfcReaderOk.
DfcReaderStatus dfc_iso_dep_reader_begin_pps(DfcIsoDepReader* link, uint8_t dsi, uint8_t dri);
// Sends a message and collects the answer. Both buffers must last until that is done.
DfcReaderStatus dfc_iso_dep_reader_begin_message(
    DfcIsoDepReader* link,
    const uint8_t* message,
    size_t message_length,
    uint8_t* answer,
    size_t capacity);
// Halts the card and ends the activation.
DfcReaderStatus dfc_iso_dep_reader_begin_deselect(DfcIsoDepReader* link);

// Give a step no octets when the card was silent or its frame damaged. It asks again, and
// gives up after the third time with DfcReaderCardError.
DfcReaderStatus dfc_iso_dep_reader_step(
    DfcIsoDepReader* link,
    const uint8_t* frame,
    size_t length,
    uint8_t output[DFC_ISO_DEP_READER_FRAME_MAX],
    size_t* output_length);

#endif // DFC_ENABLE_READER
