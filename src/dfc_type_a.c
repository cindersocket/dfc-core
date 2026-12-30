/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_type_a.h"

#if DFC_ENABLE_TYPE_A

#include <string.h>

#include "dfc_base.h"

#define REQA           0x26
#define WUPA           DFC_TYPE_A_WUPA
#define SELECT_LEVEL1  0x93
#define NVB_SELECT     0x70
#define SAK_INCOMPLETE 0x04
#define SELECT_LENGTH  9 // CRC included

bool dfc_type_a_identity_valid(const DfcTypeAIdentity* identity) {
    return identity && identity->uid_length <= DFC_TYPE_A_UID_MAX &&
           identity->uid_length % 3 == 1 && identity->uid_length != 1;
}

uint8_t dfc_type_a_odd_parity(uint8_t value) {
    value ^= value >> 4;
    value ^= value >> 2;
    value ^= value >> 1;
    return (value ^ 1) & 1;
}

bool dfc_type_a_parity_bit(const DfcTypeAFrame* frame, size_t index) {
    return (frame->parity[index / 8] >> (7 - index % 8)) & 1;
}

void dfc_type_a_set_parity_bit(DfcTypeAFrame* frame, size_t index, bool value) {
    uint8_t mask = (uint8_t)(0x80 >> (index % 8));
    if(value)
        frame->parity[index / 8] |= mask;
    else
        frame->parity[index / 8] &= (uint8_t)~mask;
}

size_t dfc_type_a_octets(const DfcTypeAFrame* frame) {
    return frame->bits % 8 == 0 && frame->bits / 8 <= DFC_TYPE_A_FRAME_MAX ? frame->bits / 8 : 0;
}

bool dfc_type_a_parity_ok_up_to(const DfcTypeAFrame* frame, size_t length) {
    for(size_t i = 0; i < length && !frame->parity_unknown; i++) {
        if(dfc_type_a_parity_bit(frame, i) != dfc_type_a_odd_parity(frame->data[i])) return false;
    }
    return length != 0;
}

bool dfc_type_a_parity_ok(const DfcTypeAFrame* frame) {
    return dfc_type_a_parity_ok_up_to(frame, dfc_type_a_octets(frame));
}

bool dfc_type_a_crc_ok(const uint8_t* data, size_t length) {
    if(length < 2) return false;
    uint16_t crc = dfc_crc16_iso14443(data, length - 2);
    return data[length - 2] == (uint8_t)crc && data[length - 1] == (uint8_t)(crc >> 8);
}

void dfc_type_a_silent(DfcTypeAFrame* reply) {
    memset(reply, 0, sizeof(*reply));
}

void dfc_type_a_reply(DfcTypeAFrame* reply, const uint8_t* data, size_t length, bool crc) {
    // Only what describes the frame: clearing every octet of the largest frame costs
    // more than building a short answer does.
    reply->bits = 0;
    reply->parity_unknown = false;
    memset(reply->parity, 0, sizeof(reply->parity));
    if(length + (crc ? 2 : 0) > DFC_TYPE_A_FRAME_MAX) return;
    memcpy(reply->data, data, length);
    if(crc) {
        uint16_t value = dfc_crc16_iso14443(data, length);
        reply->data[length++] = (uint8_t)value;
        reply->data[length++] = (uint8_t)(value >> 8);
    }
    for(size_t i = 0; i < length; i++)
        dfc_type_a_set_parity_bit(reply, i, dfc_type_a_odd_parity(reply->data[i]));
    reply->bits = (uint16_t)(length * 8);
}

void dfc_type_a_reply_short(DfcTypeAFrame* reply, uint8_t code) {
    dfc_type_a_silent(reply);
    reply->data[0] = code & 0x0F;
    reply->bits = 4;
}

void dfc_type_a_level_octets(const DfcTypeAIdentity* identity, size_t level, uint8_t output[5]) {
    const uint8_t* uid = identity->uid + 3 * level;
    if(identity->uid_length == 4 + 3 * level) {
        memcpy(output, uid, 4);
    } else {
        output[0] = DFC_TYPE_A_CASCADE_TAG;
        memcpy(output + 1, uid, 3);
    }
    output[4] = output[0] ^ output[1] ^ output[2] ^ output[3];
}

bool dfc_type_a_is_halt(const uint8_t* data, size_t length) {
    return length == 4 && data[0] == 0x50 && data[1] == 0x00 && dfc_type_a_crc_ok(data, length);
}

#if DFC_ENABLE_EMULATOR
void dfc_type_a_reset(DfcTypeASelection* selection) {
    memset(selection, 0, sizeof(*selection));
}

void dfc_type_a_release(DfcTypeASelection* selection) {
    selection->state = DfcTypeAUnselected;
}

void dfc_type_a_halt(DfcTypeASelection* selection) {
    selection->state = DfcTypeAUnselected;
    selection->halted = true;
}

// Every level but the last carries three octets of the UID behind a cascade tag.
static size_t level_of(const DfcTypeASelection* selection) {
    return (size_t)(selection->state - DfcTypeALevel1);
}

static bool is_last_level(const DfcTypeASelection* selection, const DfcTypeAIdentity* identity) {
    return identity->uid_length == 4 + 3 * level_of(selection);
}

static void level_octets(
    const DfcTypeASelection* selection,
    const DfcTypeAIdentity* identity,
    uint8_t output[5]) {
    dfc_type_a_level_octets(identity, level_of(selection), output);
    if(identity->uid_length == 4) output[4] ^= selection->check_error;
}

static void answer_select(
    DfcTypeASelection* selection,
    const DfcTypeAIdentity* identity,
    DfcTypeAFrame* reply) {
    bool complete = is_last_level(selection, identity);
    uint8_t sak = identity->sak;
    if(!complete) {
        sak = SAK_INCOMPLETE;
        if(DFC_ENABLE_MIFARE_CLASSIC_CLONES && selection->sak_in_cascade) sak |= identity->sak;
    }
    selection->state = complete ? DfcTypeASelected : (DfcTypeAState)(selection->state + 1);
    dfc_type_a_reply(reply, &sak, 1, true);
}

#if DFC_ENABLE_MIFARE_GEN4
static bool answer_count(
    DfcTypeASelection* selection,
    const DfcTypeAIdentity* identity,
    const DfcTypeAFrame* request,
    DfcTypeAFrame* reply) {
    uint8_t uid[6] = {0}; // A zero follows the check octet
    level_octets(selection, identity, uid);
    uint8_t count = request->data[1];
    size_t split = count & 0x0F;
    if(count < 0x20 || count > 0x77 || split > 7 ||
       !dfc_type_a_parity_ok_up_to(request, request->bits / 8))
        return false;
    size_t known = 8 * ((size_t)(count >> 4) - 2) + split;
    for(size_t i = 0; i < known && i + 16 < request->bits; i++) {
        if((request->data[2 + i / 8] ^ uid[i / 8]) >> (i % 8) & 1) return false;
    }
    if(count == NVB_SELECT) {
        answer_select(selection, identity, reply);
        return true;
    }
    size_t first = known / 8;
    dfc_type_a_reply(reply, uid + first, (first < 5 ? 5 : 6) - first, false);
    if(split != 0) {
        reply->data[0] >>= split;
        dfc_type_a_set_parity_bit(reply, 0, dfc_type_a_odd_parity(reply->data[0]));
        reply->bits -= (uint16_t)split;
    }
    return true;
}
#endif

// Answers a select or anticollision frame. False means the card drops out.
static bool answer_level(
    DfcTypeASelection* selection,
    const DfcTypeAIdentity* identity,
    const DfcTypeAFrame* request,
    DfcTypeAFrame* reply) {
    size_t length = request->bits / 8, split = request->bits % 8;
    const uint8_t* data = request->data;
    uint8_t command = (uint8_t)(SELECT_LEVEL1 + 2 * level_of(selection));
    if(length < 2 || data[0] != command) return false;
#if DFC_ENABLE_MIFARE_GEN4
    if(selection->trusts_count) return answer_count(selection, identity, request, reply);
#endif

    uint8_t uid[5];
    level_octets(selection, identity, uid);
    if(data[1] == NVB_SELECT) {
        if(length != SELECT_LENGTH || split != 0 || memcmp(data + 2, uid, sizeof(uid)) != 0)
            return false;
        if(selection->overlooks_crc ?
               !dfc_type_a_parity_ok_up_to(request, SELECT_LENGTH - 2) :
               !dfc_type_a_parity_ok(request) || !dfc_type_a_crc_ok(data, length))
            return false;
        answer_select(selection, identity, reply);
        return true;
    }
    // Anticollision. The count of octets and further bits covers the two command
    // octets. The card sends the rest of its own from the very bit on.
    size_t known = length - 2;
    if(data[1] != (uint8_t)(length << 4 | split) || known >= sizeof(uid) ||
       !dfc_type_a_parity_ok_up_to(request, length) || memcmp(data + 2, uid, known) != 0)
        return false;
    if(((data[length] ^ uid[known]) & ((1u << split) - 1)) != 0) return false;
    if(selection->keeps_check_whole && known == sizeof(uid) - 1 && split != 0) return false;
    dfc_type_a_reply(reply, uid + known, sizeof(uid) - known, false);
    if((selection->skips_split_bit || selection->counts_sent_bits) && split != 0) {
        uint8_t left_out = selection->counts_sent_bits ? (1u << split) - 1 : 1u << (split - 1);
        uint8_t covered = reply->data[0] & (uint8_t)~left_out;
        dfc_type_a_set_parity_bit(reply, 0, dfc_type_a_odd_parity(covered));
    }
    reply->data[0] >>= split;
    reply->bits -= (uint16_t)split;
    return true;
}

DfcTypeAOutcome dfc_type_a_receive(
    DfcTypeASelection* selection,
    const DfcTypeAIdentity* identity,
    const DfcTypeAFrame* request,
    DfcTypeAFrame* reply) {
    dfc_type_a_silent(reply);
    bool wake = (request->bits == 7 || (request->bits >= 6 && request->bits <= 8 &&
                                        DFC_ENABLE_MIFARE_GEN4 && selection->trusts_count)) &&
                (request->data[0] == WUPA || (request->data[0] == REQA && !selection->halted));
    if(selection->state == DfcTypeAUnselected) {
        if(wake) {
            selection->state = DfcTypeALevel1;
            dfc_type_a_reply(reply, identity->atqa, sizeof(identity->atqa), false);
        }
        return DfcTypeAHandled;
    }
    // A selected card does not answer a wake-up. It drops out, and the next one
    // finds it.
    if(request->bits == 7) {
        dfc_type_a_release(selection);
        return DfcTypeAHandled;
    }
    if(selection->state == DfcTypeASelected) return DfcTypeACommand;
    if(!answer_level(selection, identity, request, reply)) dfc_type_a_release(selection);
    return DfcTypeAHandled;
}

#endif // DFC_ENABLE_EMULATOR
#endif // DFC_ENABLE_TYPE_A
