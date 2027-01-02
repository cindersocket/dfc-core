// The reader's half of a conformance vector.
//
// Copyright (c) 2026 CinderSocket
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_emulator.h"

typedef struct {
    // Commands that the library's reader builds octet for octet as recorded, and whose
    // recorded reply it accepts.
    unsigned followed;
    // Those that were part of a session, so that the reply was authenticated.
    unsigned secured;
    unsigned logins;
    // Replies refused, as they must be, after one bit was changed.
    unsigned refused;
    unsigned sdm_messages;
    unsigned transaction_macs;
    // Commands that no reader would send, such as those of a wrong length.
    unsigned not_followed;
} VectorReaderTotals;

// Forgets the vector before. Call it for each vector.
void vector_reader_begin(void);
// The card is selected again, or lost its power.
void vector_reader_activate(void);
// The session went on in a way that the reader does not see.
void vector_reader_interrupt(void);
// Call with every command before the card has it, and again with the recorded reply.
void vector_reader_command(DfcEmulator* emulator, const uint8_t* command, size_t length);
// False when the reader does not accept what the card sent. Then `reason` says why.
bool vector_reader_reply(
    DfcEmulator* emulator,
    const uint8_t* reply,
    size_t length,
    const char** reason);

// The random that the recorded reply implies although the vector does not inject it, for
// the case that the emulated card asks for one now. Call with every exchange before the
// card has it. Returns the number of octets written, at most DFC_EV2_RANDOM_LENGTH.
size_t vector_reader_implied_random(
    DfcEmulator* emulator,
    const uint8_t* command,
    size_t command_length,
    const uint8_t* reply,
    size_t reply_length,
    uint8_t* random);

// What the recorded rounds of the next proximity check show of the card's random, if that is
// not all of it. Call before the command that prepares the check.
void vector_reader_expect_rounds(const uint8_t* octets, size_t length);

VectorReaderTotals vector_reader_totals(void);
