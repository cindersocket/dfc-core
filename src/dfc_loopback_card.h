/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The card half of the loopback interface (dfc_loopback_line.h): one emulated
 * card of whichever family the build has, driven through its public API.
 *
 * Built only with DFC_ENABLE_LOOPBACK and the emulator. A build without the .dfcb codec,
 * such as the desfire_engine plugin, drives an attached card. There, opening a card from
 * bytes is not offered and the `encode` operation answers Unsupported.
 */
#pragma once

#include "dfc_loopback_line.h"

#if DFC_ENABLE_DESFIRE_EMULATOR
#include "dfc_virtual_picc.h"
#endif
#if DFC_ENABLE_MIFARE_EMULATOR
#include "dfc_mifare_file.h"
#endif

// A response buffer of this size takes any answer of any card in the build.
#if DFC_ENABLE_DESFIRE_EMULATOR && DFC_EMULATOR_CHAIN_BUFFER_SIZE > DFC_LOOPBACK_FRAME_MAX
#define DFC_LOOPBACK_RESPONSE_MAX DFC_EMULATOR_CHAIN_BUFFER_SIZE
#else
#define DFC_LOOPBACK_RESPONSE_MAX DFC_LOOPBACK_FRAME_MAX
#endif
// Octets of scripted randomness that can wait to be drawn.
#define DFC_LOOPBACK_RANDOM_MAX 64

#if DFC_ENABLE_LOOPBACK && DFC_ENABLE_EMULATOR

typedef struct DfcLoopbackCard DfcLoopbackCard;

// Every function of this table takes a DfcLoopbackCard.
extern const DfcLoopbackCardOps dfc_loopback_card_ops;

#if DFC_ENABLE_DER_DECODER
// Opens the card that the .dfcb bytes hold, which are copied. The field is on and
// the card not yet selected. Format, Version, Unsupported (a card this build
// lacks) or Memory on failure, with `*card` NULL.
DfcLoopbackStatus
    dfc_loopback_card_open(const uint8_t* dfcb, size_t length, DfcLoopbackCard** card);
#endif

// Drives a card the host already has, so that its changes stay with the host and
// no second copy is needed. What is passed in must outlive the handle and stays
// the host's to free. NULL without memory.
#if DFC_ENABLE_DESFIRE_EMULATOR
DfcLoopbackCard* dfc_loopback_card_attach_desfire(DfcVirtualPiccSession* session);
#endif
#if DFC_ENABLE_MIFARE_EMULATOR
// `file` is the one that `mifare` was opened from.
DfcLoopbackCard* dfc_loopback_card_attach_mifare(DfcMifare* mifare, DfcMifareFile* file);
#endif

// Wipes and frees the handle, and what it opened itself. NULL is allowed.
void dfc_loopback_card_free(DfcLoopbackCard* card);

// Call after the card was saved: `dirty` in its info is then false.
void dfc_loopback_card_saved(DfcLoopbackCard* card);

// The port's dfc_random_fill asks here first, so that the `random` line can
// script the card's challenges:
//
//     bool ok;
//     if(dfc_loopback_random_take(buffer, length, &ok)) return ok;
//
// False while nothing is scripted. Otherwise `*ok` says whether the queue held
// `length` octets. A draw that fails consumes nothing.
bool dfc_loopback_random_take(uint8_t* buffer, size_t length, bool* ok);
// Whether the script ran short in the running operation. The port adds this to
// what dfc_random_failure_is_retryable reports, and the card then keeps its
// state as it does for any source that can be refilled.
bool dfc_loopback_random_failed(void);

#endif // DFC_ENABLE_LOOPBACK && DFC_ENABLE_EMULATOR
