/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * ISO/IEC 14443-3 Type A: frames with parity and short replies, for both ends, and the
 * card's side of selection up to the point where a card-specific command arrives.
 * dfc_type_a_reader.h has the reader's.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_build_config.h"

// The longest frame any enabled card exchanges, CRC included. FAST_READ of the
// whole memory sets it for the two newer Ultralights.
#if DFC_ENABLE_MIFARE_GEN4 || (DFC_ENABLE_DESFIRE && DFC_ENABLE_READER)
#define DFC_TYPE_A_FRAME_MAX 258 // 64 pages. An ISO-DEP block takes up to 256
#elif DFC_ENABLE_MIFARE_ULTRALIGHT_AES
#define DFC_TYPE_A_FRAME_MAX 250 // 60 pages and a MAC
#elif DFC_ENABLE_MIFARE_ULTRALIGHT_EV1
#define DFC_TYPE_A_FRAME_MAX 166 // 41 pages
#elif DFC_ENABLE_MIFARE_PLUS
#define DFC_TYPE_A_FRAME_MAX 64 // The frame size its ATS announces
#elif DFC_ENABLE_MIFARE_ULTRALIGHT_C
#define DFC_TYPE_A_FRAME_MAX 19 // Second login message
#else
#define DFC_TYPE_A_FRAME_MAX 18 // Sixteen data octets
#endif
#define DFC_TYPE_A_ACK         0x0A
#define DFC_TYPE_A_WUPA        0x52
#define DFC_TYPE_A_CASCADE_TAG 0x88

// Only a magic card takes a UID of ten octets. A file may hold one in any build.
#if DFC_ENABLE_MIFARE_GEN4 || DFC_ENABLE_MIFARE_FILES
#define DFC_TYPE_A_UID_MAX 10
#else
#define DFC_TYPE_A_UID_MAX 7
#endif

typedef struct {
    uint8_t data[DFC_TYPE_A_FRAME_MAX];
    // One bit for each whole octet, first octet in the most significant bit.
    // The values are those on air, so an encrypted frame carries encrypted parity.
    uint8_t parity[(DFC_TYPE_A_FRAME_MAX + 7) / 8];
    // Set for a request whose parity the radio did not report. It then counts as
    // right, encrypted or not.
    bool parity_unknown;
    // Data bits, parity excluded. Zero means the card stays silent. Bits that do
    // not fill an octet are the lowest of the last octet in a request. In a reply
    // they are the lowest of the first: the rest of the octet that anticollision
    // stopped in, whose parity bit is still that of the whole octet.
    uint16_t bits;
} DfcTypeAFrame;

typedef struct {
    uint8_t uid[DFC_TYPE_A_UID_MAX];
    uint8_t uid_length; // 4, 7 or 10
    uint8_t atqa[2]; // In transmission order
    uint8_t sak;
} DfcTypeAIdentity;

typedef enum {
    DfcTypeAUnselected, // IDLE, or HALT when `halted` is set
    DfcTypeALevel1, // READY, first cascade level
    DfcTypeALevel2, // READY, second cascade level
    DfcTypeALevel3, // READY, third cascade level
    DfcTypeASelected, // ACTIVE
} DfcTypeAState;

typedef struct {
    DfcTypeAState state;
    // The card was halted in this field, so an error returns it to HALT.
    bool halted;
    // Added to the check octet of a four-octet UID. A magic card sends the octet
    // it has stored, right or wrong. Every other card leaves this at zero.
    uint8_t check_error;
    // The card overlooks a wrong CRC, or wrong parity over it, when it is selected.
    bool overlooks_crc;
    // The card stays silent when anticollision stops inside its check octet.
    bool keeps_check_whole;
    // The parity after a split octet leaves out the last bit the reader sent.
    bool skips_split_bit;
    // That parity covers only the bits the card sends, not the whole octet.
    bool counts_sent_bits;
    // The SAK of an incomplete level is the card's own with the cascade bit set, where NXP
    // cards send that bit alone.
    bool sak_in_cascade;
    // The magic card of dfc_gen4.h. The count octet alone tells it how much of the UID
    // the reader knows, so a select without a UID will do. It never looks at the CRC,
    // counts only the bits it sends in the parity after a split octet, and also wakes
    // to a whole octet.
    bool trusts_count;
} DfcTypeASelection;

typedef enum {
    DfcTypeAHandled, // The reply is complete, and may be silence
    DfcTypeACommand, // The card is selected and this frame is for its commands
} DfcTypeAOutcome;

bool dfc_type_a_identity_valid(const DfcTypeAIdentity* identity);

// The four octets of the UID that go by at one cascade level, from 0, and their check
// octet.
void dfc_type_a_level_octets(const DfcTypeAIdentity* identity, size_t level, uint8_t output[5]);

uint8_t dfc_type_a_odd_parity(uint8_t value);
bool dfc_type_a_parity_bit(const DfcTypeAFrame* frame, size_t index);
void dfc_type_a_set_parity_bit(DfcTypeAFrame* frame, size_t index, bool value);

// Whole octets in the frame, or zero when it ends inside one.
size_t dfc_type_a_octets(const DfcTypeAFrame* frame);
bool dfc_type_a_parity_ok(const DfcTypeAFrame* frame);
// The same for the first octets alone, which may be all a card checks.
bool dfc_type_a_parity_ok_up_to(const DfcTypeAFrame* frame, size_t length);
// Whether the last two octets are the CRC_A of the ones before them.
bool dfc_type_a_crc_ok(const uint8_t* data, size_t length);

void dfc_type_a_silent(DfcTypeAFrame* reply);
// A plain reply, with the CRC appended when asked for.
void dfc_type_a_reply(DfcTypeAFrame* reply, const uint8_t* data, size_t length, bool crc);
// A four-bit acknowledgement or refusal.
void dfc_type_a_reply_short(DfcTypeAFrame* reply, uint8_t code);

// Loss of field.
void dfc_type_a_reset(DfcTypeASelection* selection);
// The card met an error and no longer answers until it is woken again.
void dfc_type_a_release(DfcTypeASelection* selection);
void dfc_type_a_halt(DfcTypeASelection* selection);
bool dfc_type_a_is_halt(const uint8_t* data, size_t length);

DfcTypeAOutcome dfc_type_a_receive(
    DfcTypeASelection* selection,
    const DfcTypeAIdentity* identity,
    const DfcTypeAFrame* request,
    DfcTypeAFrame* reply);
