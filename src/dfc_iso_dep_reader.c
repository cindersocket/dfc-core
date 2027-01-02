/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_iso_dep_reader.h"

#if DFC_ENABLE_READER

#include <string.h>

#include "dfc_iso_dep.h"

#define S_WAIT          0xF2
#define WAIT_MULTIPLIER 0x3F
#define R_BLOCK_MASK    0xEE // Leaves out the number and whether it is a NAK
#define SIZE_DEFAULT    2 // 32 octets, when the ATS does not say
#define RETRIES         2
#define ATS_HAS_TA      0x10
#define ATS_HAS_TB      0x20
#define ATS_HAS_TC      0x40
#define ATS_TC_CID      0x02
#define CID_MAXIMUM     14
#define RATE_MAXIMUM    3

enum {
    PhaseIdle,
    PhaseRats,
    PhaseAts,
    PhaseSend,
    PhaseSent,
    PhaseReceiving,
    PhaseDeselect,
    PhaseDeselected,
    PhasePps,
    PhasePpsSent
};

void dfc_iso_dep_reader_begin(DfcIsoDepReader* link, uint8_t size_code) {
    memset(link, 0, sizeof(*link));
    link->phase = PhaseRats;
    link->ats[0] = size_code > 8 ? 8 : size_code;
}

DfcReaderStatus dfc_iso_dep_reader_set_cid(DfcIsoDepReader* link, uint8_t cid) {
    if(link->phase != PhaseRats || cid > CID_MAXIMUM) return DfcReaderInvalid;
    link->card_number = cid;
    return DfcReaderOk;
}

DfcReaderStatus dfc_iso_dep_reader_begin_pps(DfcIsoDepReader* link, uint8_t dsi, uint8_t dri) {
    // No block has gone out since the activation.
    if(!link->active || link->phase != PhaseIdle || link->sequence || link->message ||
       dsi > RATE_MAXIMUM || dri > RATE_MAXIMUM)
        return DfcReaderInvalid;
    link->rates = (uint8_t)(dsi << 2 | dri);
    link->phase = PhasePps;
    return DfcReaderOk;
}

DfcReaderStatus dfc_iso_dep_reader_begin_message(
    DfcIsoDepReader* link,
    const uint8_t* message,
    size_t message_length,
    uint8_t* answer,
    size_t capacity) {
    if(!link->active || link->phase != PhaseIdle || !message || message_length == 0 || !answer)
        return DfcReaderInvalid;
    link->message = message;
    link->message_length = message_length;
    link->offset = 0;
    link->answer = answer;
    link->capacity = capacity;
    link->answer_length = 0;
    link->phase = PhaseSend;
    link->retries = 0;
    return DfcReaderOk;
}

DfcReaderStatus dfc_iso_dep_reader_begin_deselect(DfcIsoDepReader* link) {
    if(!link->active || link->phase != PhaseIdle) return DfcReaderInvalid;
    link->phase = PhaseDeselect;
    link->retries = 0;
    return DfcReaderOk;
}

static DfcReaderStatus fail(DfcIsoDepReader* link, DfcReaderStatus status) {
    link->phase = PhaseIdle;
    link->active = false;
    return status;
}

static DfcReaderStatus send_part(DfcIsoDepReader* link, uint8_t* output, size_t* output_length) {
    size_t rest = link->message_length - link->offset;
    bool more = rest > link->max_inf;
    link->part = more ? link->max_inf : rest;
    output[0] = DFC_ISO_DEP_I_BLOCK | link->sequence | (more ? DFC_ISO_DEP_MORE : 0);
    memcpy(output + 1, link->message + link->offset, link->part);
    *output_length = 1 + link->part;
    link->phase = PhaseSent;
    return DfcReaderPending;
}

// TC1 of an ATS says whether the card takes a card number; without it, it does.
static bool ats_takes_cid(const uint8_t* ats, size_t length) {
    if(length < 2) return true;
    const uint8_t format = ats[1];
    size_t at = 2u + !!(format & ATS_HAS_TA) + !!(format & ATS_HAS_TB);
    return !(format & ATS_HAS_TC) || at >= length || (ats[at] & ATS_TC_CID);
}

static DfcReaderStatus take_ats(DfcIsoDepReader* link, const uint8_t* ats, size_t length) {
    if(length == 0) return fail(link, DfcReaderCardError);
    if(ats[0] != length) return fail(link, DfcReaderProtocolError);
    memset(link->ats, 0, sizeof(link->ats));
    memcpy(link->ats, ats, length < sizeof(link->ats) ? length : sizeof(link->ats));
    link->max_inf = dfc_iso_dep_max_inf(length > 1 ? ats[1] & 0x0F : SIZE_DEFAULT);
    if(link->max_inf > DFC_ISO_DEP_READER_FRAME_MAX - 1)
        link->max_inf = DFC_ISO_DEP_READER_FRAME_MAX - 1;
    link->sends_cid = link->card_number && ats_takes_cid(ats, length);
    if(link->sends_cid) link->max_inf--;
    link->active = true;
    link->phase = PhaseIdle;
    return DfcReaderOk;
}

static DfcReaderStatus ask_again(DfcIsoDepReader* link, uint8_t* output, size_t* output_length) {
    if(link->retries++ >= RETRIES) return fail(link, DfcReaderCardError);
    // In the middle of its answer the card repeats a block for the same R(ACK).
    if(link->phase == PhaseDeselected)
        output[0] = DFC_ISO_DEP_S_BLOCK;
    else
        output[0] = DFC_ISO_DEP_R_BLOCK | link->sequence |
                    (link->phase == PhaseReceiving ? 0 : DFC_ISO_DEP_R_NAK);
    *output_length = 1;
    return DfcReaderPending;
}

static DfcReaderStatus step_blocks(
    DfcIsoDepReader* link,
    const uint8_t* frame,
    size_t length,
    uint8_t output[DFC_ISO_DEP_READER_FRAME_MAX],
    size_t* output_length) {
    *output_length = 0;
    link->extra_time = 0;
    if(!frame) length = 0;
    switch(link->phase) {
    case PhaseRats:
        output[0] = DFC_ISO_DEP_RATS;
        output[1] = (uint8_t)(link->ats[0] << 4 | link->card_number);
        *output_length = 2;
        link->phase = PhaseAts;
        return DfcReaderPending;
    case PhaseAts:
        return take_ats(link, frame, length);
    case PhaseSend:
        return send_part(link, output, output_length);
    case PhasePps:
        output[0] = (uint8_t)(DFC_ISO_DEP_PPS | link->card_number);
        output[1] = DFC_ISO_DEP_PPS0;
        output[2] = link->rates;
        *output_length = 3;
        link->phase = PhasePpsSent;
        return DfcReaderPending;
    case PhasePpsSent:
        // A card that does not answer keeps the rate it has.
        link->phase = PhaseIdle;
        return length == 1 && frame[0] == (DFC_ISO_DEP_PPS | link->card_number) ?
                   DfcReaderOk :
                   DfcReaderCardError;
    case PhaseDeselect:
        output[0] = DFC_ISO_DEP_S_BLOCK;
        *output_length = 1;
        link->phase = PhaseDeselected;
        return DfcReaderPending;
    case PhaseSent:
    case PhaseReceiving:
    case PhaseDeselected:
        break;
    default:
        return DfcReaderInvalid;
    }

    if(length == 0) return ask_again(link, output, output_length);
    uint8_t code = frame[0], number = code & DFC_ISO_DEP_SEQUENCE_BIT;
    if(link->phase == PhaseDeselected) {
        if(length == 1 && code == DFC_ISO_DEP_S_BLOCK) return fail(link, DfcReaderOk);
        return ask_again(link, output, output_length);
    }
    if(code == S_WAIT) {
        if(length != 2 || (frame[1] & WAIT_MULTIPLIER) == 0)
            return ask_again(link, output, output_length);
        link->extra_time = frame[1] & WAIT_MULTIPLIER;
        output[0] = S_WAIT;
        output[1] = link->extra_time;
        *output_length = 2;
        return DfcReaderPending;
    }
    if((code & R_BLOCK_MASK) == DFC_ISO_DEP_R_BLOCK && length == 1) {
        if(code & DFC_ISO_DEP_R_NAK || link->phase != PhaseSent)
            return fail(link, DfcReaderProtocolError);
        if(number != link->sequence) {
            // The card never had our last block.
            if(link->retries++ >= RETRIES) return fail(link, DfcReaderCardError);
            return send_part(link, output, output_length);
        }
        if(link->offset + link->part == link->message_length)
            return fail(link, DfcReaderProtocolError);
        link->offset += link->part;
        link->sequence ^= DFC_ISO_DEP_SEQUENCE_BIT;
        link->retries = 0;
        return send_part(link, output, output_length);
    }
    // We ask for no card number and no node address, so neither may come.
    if((code & (uint8_t)~(DFC_ISO_DEP_MORE | DFC_ISO_DEP_SEQUENCE_BIT)) != DFC_ISO_DEP_I_BLOCK)
        return fail(link, DfcReaderProtocolError);
    if(number != link->sequence || link->offset + link->part != link->message_length)
        return fail(link, DfcReaderProtocolError);
    // One that goes on without bringing anything could go on for ever.
    if((code & DFC_ISO_DEP_MORE) && length == 1) return fail(link, DfcReaderProtocolError);
    if(length - 1 > link->capacity - link->answer_length)
        return fail(link, DfcReaderBufferTooSmall);
    memcpy(link->answer + link->answer_length, frame + 1, length - 1);
    link->answer_length += length - 1;
    link->sequence ^= DFC_ISO_DEP_SEQUENCE_BIT;
    link->retries = 0;
    if((code & DFC_ISO_DEP_MORE) == 0) {
        link->phase = PhaseIdle;
        return DfcReaderOk;
    }
    link->phase = PhaseReceiving;
    output[0] = DFC_ISO_DEP_R_BLOCK | link->sequence;
    *output_length = 1;
    return DfcReaderPending;
}

// The card number travels after the first octet of every block, in both directions. The
// block layer itself works without it.
DfcReaderStatus dfc_iso_dep_reader_step(
    DfcIsoDepReader* link,
    const uint8_t* frame,
    size_t length,
    uint8_t output[DFC_ISO_DEP_READER_FRAME_MAX],
    size_t* output_length) {
    uint8_t plain[DFC_ISO_DEP_READER_FRAME_MAX];
    const bool blocks = link->phase == PhaseSent || link->phase == PhaseReceiving ||
                        link->phase == PhaseDeselected;
    if(link->sends_cid && blocks && frame && length) {
        // A frame for another card number is not ours to read.
        if(length >= 2 && length <= sizeof(plain) && (frame[0] & DFC_ISO_DEP_CID) &&
           frame[1] == link->card_number) {
            plain[0] = (uint8_t)(frame[0] & ~DFC_ISO_DEP_CID);
            memcpy(plain + 1, frame + 2, length - 2);
            frame = plain;
            length--;
        } else {
            length = 0;
        }
    }
    const DfcReaderStatus status = step_blocks(link, frame, length, output, output_length);
    const bool block_out = link->phase == PhaseSent || link->phase == PhaseReceiving ||
                           link->phase == PhaseDeselected;
    if(link->sends_cid && block_out && status == DfcReaderPending && *output_length) {
        memmove(output + 2, output + 1, *output_length - 1);
        output[0] |= DFC_ISO_DEP_CID;
        output[1] = link->card_number;
        ++*output_length;
    }
    return status;
}

#endif // DFC_ENABLE_READER
