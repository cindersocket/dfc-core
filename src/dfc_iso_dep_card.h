/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * ISO 14443-4 block layer for cards that keep whole messages in one buffer.
 *
 * The block rules are those measured on DESFire EV3, listed in
 * dfc_virtual_picc.c. DESFire has its own implementation because its messages
 * live in the emulator's buffers and can be replayed after a failed exchange.
 *
 * Frames here carry no CRC. The Type A layer adds and checks it.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DFC_ISO_DEP_CARD_FRAME_MAX   62
#define DFC_ISO_DEP_CARD_MESSAGE_MAX 256

typedef struct {
    bool active;
    bool sending; // `message` holds a reply that is not fully sent
    bool started; // A block has arrived since RATS, so PPS is over
    bool use_cid;
    uint8_t cid;
    uint8_t max_inf;
    uint8_t sequence; // The number of the next block the card sends
    size_t length;
    size_t offset;
    size_t last_length;
    uint8_t last[DFC_ISO_DEP_CARD_FRAME_MAX];
    uint8_t message[DFC_ISO_DEP_CARD_MESSAGE_MAX];
} DfcIsoDepCard;

typedef enum {
    DfcIsoDepSilent,
    DfcIsoDepReply, // `output` holds the block to send
    DfcIsoDepMessage, // `message` holds a whole command. Answer it.
    DfcIsoDepDeselected, // As Reply, and the activation is over
} DfcIsoDepOutcome;

// Forgets the activation and wipes the message.
void dfc_iso_dep_card_reset(DfcIsoDepCard* link);

// Starts an activation from a RATS frame, with the card's ATS.
void dfc_iso_dep_card_activate(DfcIsoDepCard* link, uint8_t parameter, const uint8_t* ats);

DfcIsoDepOutcome dfc_iso_dep_card_receive(
    DfcIsoDepCard* link,
    const uint8_t* frame,
    size_t length,
    uint8_t output[DFC_ISO_DEP_CARD_FRAME_MAX],
    size_t* output_length);

// Sends the first block of the answer now in `message`.
size_t dfc_iso_dep_card_answer(
    DfcIsoDepCard* link,
    size_t message_length,
    uint8_t output[DFC_ISO_DEP_CARD_FRAME_MAX]);
