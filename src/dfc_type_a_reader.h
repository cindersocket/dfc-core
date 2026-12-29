/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * ISO/IEC 14443-3 Type A, reader side: waking a card, reading its UID and selecting it.
 *
 * Like every reader here it owns no radio. Each step takes the card's answer to the last
 * frame, empty at first, and gives the next frame to send for as long as it returns
 * DfcReaderPending. Frames are those of dfc_type_a.h, so a step can feed an emulated
 * card directly. Set `parity_unknown` in an answer whose parity the radio checks itself.
 *
 * A front end that selects cards on its own can skip all this. The readers of each card
 * type start with a selected card.
 */
#pragma once

#include "dfc_build_config.h"

#if DFC_ENABLE_MIFARE_READER

#include "dfc_reader_status.h"
#include "dfc_type_a.h"

// In `refusal` of the readers below: the card said nothing at all.
#define DFC_READER_SILENCE 0xFF

typedef struct {
    DfcTypeAIdentity identity; // Complete once a step returns DfcReaderOk
    uint8_t phase;
    uint8_t level;
    bool known;
} DfcTypeAReader;

// Looks for a card. `halted` also wakes one that was halted. Cards that answer together
// make their answers collide, which shows as a wrong check octet or wrong parity.
void dfc_type_a_reader_begin(DfcTypeAReader* reader, bool halted);
// Selects the card with this UID, and no other.
void dfc_type_a_reader_begin_known(DfcTypeAReader* reader, const uint8_t* uid, uint8_t length);
// DfcReaderCardError when no card answers. One that was selected before drops out in
// silence and answers the next call, so look twice before giving up on it.
DfcReaderStatus dfc_type_a_reader_step(
    DfcTypeAReader* reader,
    const DfcTypeAFrame* answer,
    DfcTypeAFrame* request);

// HLTA, which a card obeys in silence.
void dfc_type_a_build_halt(DfcTypeAFrame* request);

// What the readers of each card type make of an answer.
typedef enum {
    DfcTypeAAnswerSilent,
    DfcTypeAAnswerShort, // Four bits, in `code`
    DfcTypeAAnswerData, // `length` octets with the right CRC and parity before it
    DfcTypeAAnswerDamaged,
} DfcTypeAAnswer;
DfcTypeAAnswer dfc_type_a_read_answer(const DfcTypeAFrame* answer, uint8_t* code, size_t* length);

#endif // DFC_ENABLE_MIFARE_READER
