/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_crypto1.h"

#include "dfc_build_config.h"

#if DFC_ENABLE_CRYPTO1

#define FEEDBACK_ODD  0x29CE5Cu
#define FEEDBACK_EVEN 0x870804u

static uint32_t parity32(uint32_t value) {
    value ^= value >> 16;
    value ^= value >> 8;
    value ^= value >> 4;
    return (0x6996u >> (value & 0x0F)) & 1;
}

static uint32_t swap_octets(uint32_t value) {
    value = ((value >> 8) & 0x00FF00FFu) | ((value & 0x00FF00FFu) << 8);
    return value >> 16 | value << 16;
}

void dfc_crypto1_init(DfcCrypto1* cipher, const uint8_t key[DFC_CRYPTO1_KEY_LENGTH]) {
    cipher->odd = 0;
    cipher->even = 0;
    // Key octets enter in order, each least significant bit first.
    for(unsigned bit = 0; bit < 48; bit += 2) {
        cipher->even |= (uint32_t)((key[bit / 8] >> (bit % 8)) & 1) << (23 - bit / 2);
        cipher->odd |= (uint32_t)((key[bit / 8] >> (bit % 8 + 1)) & 1) << (23 - bit / 2);
    }
}

uint8_t dfc_crypto1_peek(const DfcCrypto1* cipher) {
    uint32_t x = cipher->odd;
    uint32_t index = (0xF22C0u >> (x & 0x0F)) & 16;
    index |= (0x6C9C0u >> ((x >> 4) & 0x0F)) & 8;
    index |= (0x3C8B0u >> ((x >> 8) & 0x0F)) & 4;
    index |= (0x1E458u >> ((x >> 12) & 0x0F)) & 2;
    index |= (0x0D938u >> ((x >> 16) & 0x0F)) & 1;
    return (0xEC57E80Au >> index) & 1;
}

uint8_t dfc_crypto1_bit(DfcCrypto1* cipher, uint8_t input, bool encrypted) {
    uint8_t output = dfc_crypto1_peek(cipher);
    uint32_t feedback = (cipher->odd & FEEDBACK_ODD) ^ (cipher->even & FEEDBACK_EVEN);
    uint32_t next = parity32(feedback) ^ (input & 1) ^ (encrypted ? output : 0);
    uint32_t shifted = (cipher->even << 1 | next) & 0xFFFFFFu;
    cipher->even = cipher->odd;
    cipher->odd = shifted;
    return output;
}

uint8_t dfc_crypto1_byte(DfcCrypto1* cipher, uint8_t input, bool encrypted) {
    uint8_t output = 0;
    for(unsigned i = 0; i < 8; i++)
        output |= (uint8_t)(dfc_crypto1_bit(cipher, (uint8_t)(input >> i), encrypted) << i);
    return output;
}

uint32_t dfc_crypto1_word(DfcCrypto1* cipher, uint32_t input, bool encrypted) {
    uint32_t output = 0;
    for(unsigned shift = 32; shift != 0; shift -= 8)
        output = output << 8 |
                 dfc_crypto1_byte(cipher, (uint8_t)(input >> (shift - 8)), encrypted);
    return output;
}

uint32_t dfc_crypto1_successor(uint32_t value, uint32_t count) {
    value = swap_octets(value);
    while(count--)
        value = value >> 1 | (value >> 16 ^ value >> 18 ^ value >> 19 ^ value >> 21) << 31;
    return swap_octets(value);
}

#endif // DFC_ENABLE_CRYPTO1
