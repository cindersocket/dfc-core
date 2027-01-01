/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The CRYPTO1 stream cipher and the nonce generator that goes with it.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define DFC_CRYPTO1_KEY_LENGTH 6

// The 48-bit register, split into its odd and even halves. Every call that
// takes a non-const cipher advances it, so call order is part of the protocol.
typedef struct {
    uint32_t odd;
    uint32_t even;
} DfcCrypto1;

void dfc_crypto1_init(DfcCrypto1* cipher, const uint8_t key[DFC_CRYPTO1_KEY_LENGTH]);
// The next keystream bit, without advancing. It also covers a parity bit.
uint8_t dfc_crypto1_peek(const DfcCrypto1* cipher);
// Advances by one bit, feeding in `input`. When the input is ciphertext, its
// keystream is fed in as well. Returns the keystream bit.
uint8_t dfc_crypto1_bit(DfcCrypto1* cipher, uint8_t input, bool encrypted);
uint8_t dfc_crypto1_byte(DfcCrypto1* cipher, uint8_t input, bool encrypted);
// Four octets, most significant first.
uint32_t dfc_crypto1_word(DfcCrypto1* cipher, uint32_t input, bool encrypted);

// The generator's value `count` steps after `value`.
uint32_t dfc_crypto1_successor(uint32_t value, uint32_t count);
