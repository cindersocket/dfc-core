/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * What the emulated MIFARE Classic, Ultralight and magic cards share with their readers:
 * command codes and how keys are laid out. MIFARE Plus has dfc_mfp_session.h.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define DFC_MF_READ 0x30
#define DFC_MF_HALT 0x50

#define DFC_MFC_AUTH_A          0x60
#define DFC_MFC_AUTH_B          0x61
#define DFC_MFC_AUTH_BACKDOOR_A 0x64
#define DFC_MFC_AUTH_BACKDOOR_B 0x65
#define DFC_MFC_WRITE           0xA0
#define DFC_MFC_TRANSFER        0xB0
#define DFC_MFC_SET_MODULATION  0x43
// How a Gen 1a card is opened. The first has seven bits.
#define DFC_MFC_KNOCK_FIRST     0x40
#define DFC_MFC_KNOCK_SECOND    0x43

#define DFC_MFU_AUTHENTICATE     0x1A
#define DFC_MFU_PASSWORD         0x1B
#define DFC_MFU_READ_COUNTER     0x39
#define DFC_MFU_FAST_READ        0x3A
#define DFC_MFU_READ_SIGNATURE   0x3C
#define DFC_MFU_CHECK_TEARING    0x3E
#define DFC_MFU_VIRTUAL_CARD     0x4B
#define DFC_MFU_GET_VERSION      0x60
#define DFC_MFU_COMPATIBLE_WRITE 0xA0
#define DFC_MFU_WRITE            0xA2
#define DFC_MFU_INCREMENT        0xA5
#define DFC_MFU_WRITE_SIGNATURE  0xA9
#define DFC_MFU_LOCK_SIGNATURE   0xAC
#define DFC_MFU_CONTINUE         0xAF

// Names the MAC key in the derivation of an Ultralight AES session.
#define DFC_MFU_MAC_KEY_LABEL 0x5AA5

// Where octet `index` of a key is in the pages: each eight octets of a 3DES key, and all
// sixteen of an AES key, are stored last octet first. It is its own inverse.
static inline size_t dfc_mfu_key_place(size_t index, size_t part) {
    return index ^ (part - 1);
}
