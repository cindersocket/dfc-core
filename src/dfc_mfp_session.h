/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * What both ends of a MIFARE Plus login compute: commands, session keys and chaining.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DFC_MFP_READ_ENCRYPTED  0x31 // MAC on the command and on the reply
#define DFC_MFP_READ_PLAIN      0x33 // The same
#define DFC_MFP_FIRST_LOGIN     0x70
#define DFC_MFP_LOGIN_ANSWER    0x72
#define DFC_MFP_NEXT_LOGIN      0x76
#define DFC_MFP_WRITE_ENCRYPTED 0xA1
#define DFC_MFP_WRITE_PERSO     0xA8
#define DFC_MFP_COMMIT_PERSO    0xAA
#define DFC_MFP_STATUS_OK       0x90

// AES-128 CBC. A NULL chaining value stands for zeros.
bool dfc_mfp_aes(
    bool encrypt,
    const uint8_t key[16],
    const uint8_t* chaining,
    const uint8_t* input,
    uint8_t* output,
    size_t length);
bool dfc_mfp_session_keys(
    const uint8_t key[16],
    const uint8_t random_a[16],
    const uint8_t random_b[16],
    uint8_t cipher_key[16],
    uint8_t mac_key[16]);
// Both counters, three times over, with the transaction identifier after them for a reply
// and before them for a command.
void dfc_mfp_chaining_value(
    const uint8_t transaction_id[4],
    uint16_t reads,
    uint16_t writes,
    bool reply,
    uint8_t output[16]);
