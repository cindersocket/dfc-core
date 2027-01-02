/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The CRYPTO1 stream cipher and the nonce generator that goes with it.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "dfc_type_a.h"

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

// Encrypts the parity bit of an octet once the octet itself went through the cipher. The
// keystream bit for it is the first of the next octet.
void dfc_crypto1_hide_parity(const DfcCrypto1* cipher, DfcTypeAFrame* frame, size_t index);
// Encrypts a frame of whole octets with its parity, or a reply of four bits. Both ends
// do the same to what they send.
void dfc_crypto1_seal(DfcCrypto1* cipher, DfcTypeAFrame* frame);
// Decrypts one. False when the parity of an octet is wrong. The cipher advances anyway.
bool dfc_crypto1_open(DfcCrypto1* cipher, DfcTypeAFrame* frame);
