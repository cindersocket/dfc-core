/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_iso_dep_card.h"

#include "dfc_build_config.h"

#if DFC_ENABLE_MIFARE_PLUS

#include <string.h>

#include "dfc_base.h"
#include "dfc_iso_dep.h"

#define PPS       0xD0
#define PPS_MASK  0xF0
#define CODE_MASK 0x0F

void dfc_iso_dep_card_reset(DfcIsoDepCard* link) {
    dfc_secure_wipe(link, sizeof(*link));
}

void dfc_iso_dep_card_activate(DfcIsoDepCard* link, uint8_t parameter, const uint8_t* ats) {
    dfc_iso_dep_card_reset(link);
    uint8_t reader = dfc_iso_dep_max_inf(parameter >> 4);
    uint8_t card = dfc_iso_dep_max_inf(ats[1] & CODE_MASK);
    if(card > DFC_ISO_DEP_CARD_FRAME_MAX - 1) card = DFC_ISO_DEP_CARD_FRAME_MAX - 1;
    link->active = true;
    link->cid = parameter & CODE_MASK;
    link->max_inf = reader < card ? reader : card;
    // As if an empty block numbered 1 had been sent.
    link->last[0] = DFC_ISO_DEP_I_BLOCK | DFC_ISO_DEP_SEQUENCE_BIT;
    link->last_length = 1;
}

// Every block that is not a repeat goes out here, and advances the number.
static size_t send_block(
    DfcIsoDepCard* link,
    uint8_t code,
    const uint8_t* data,
    size_t length,
    uint8_t* output) {
    size_t header = 1;
    link->last[0] = code | link->sequence;
    if(link->use_cid) {
        link->last[0] |= DFC_ISO_DEP_CID;
        link->last[header++] = link->cid;
    }
    if(length) memcpy(link->last + header, data, length);
    link->last_length = header + length;
    link->sequence ^= DFC_ISO_DEP_SEQUENCE_BIT;
    memcpy(output, link->last, link->last_length);
    return link->last_length;
}

static size_t send_part(DfcIsoDepCard* link, uint8_t* output) {
    size_t limit = link->max_inf - (link->use_cid ? 1u : 0u);
    size_t part = link->length - link->offset;
    uint8_t code = DFC_ISO_DEP_I_BLOCK;
    if(part > limit) {
        part = limit;
        code |= DFC_ISO_DEP_MORE;
    }
    const uint8_t* data = link->message + link->offset;
    link->offset += part;
    size_t sent = send_block(link, code, data, part, output);
    link->sending = (code & DFC_ISO_DEP_MORE) != 0;
    if(!link->sending) {
        dfc_secure_wipe(link->message, link->length);
        link->length = 0;
    }
    return sent;
}

size_t dfc_iso_dep_card_answer(
    DfcIsoDepCard* link,
    size_t message_length,
    uint8_t output[DFC_ISO_DEP_CARD_FRAME_MAX]) {
    link->length = message_length;
    link->offset = 0;
    return send_part(link, output);
}

static DfcIsoDepOutcome receive_i_block(
    DfcIsoDepCard* link,
    const uint8_t* frame,
    size_t length,
    uint8_t* output,
    size_t* output_length) {
    // Only an R-block moves a chained reply on.
    if((frame[0] & DFC_ISO_DEP_NAD) || link->sending) return DfcIsoDepSilent;
    bool more = (frame[0] & DFC_ISO_DEP_MORE) != 0;
    size_t header = frame[0] & DFC_ISO_DEP_CID ? 2 : 1;
    size_t part = length - header;
    link->use_cid = header == 2;
    if(part > sizeof(link->message) - link->length) {
        dfc_secure_wipe(link->message, link->length);
        link->length = 0;
        return DfcIsoDepSilent;
    }
    if(part) memcpy(link->message + link->length, frame + header, part);
    link->length += part;
    if(!more && link->length) return DfcIsoDepMessage;
    *output_length =
        send_block(link, more ? DFC_ISO_DEP_R_BLOCK : DFC_ISO_DEP_I_BLOCK, NULL, 0, output);
    return DfcIsoDepReply;
}

DfcIsoDepOutcome dfc_iso_dep_card_receive(
    DfcIsoDepCard* link,
    const uint8_t* frame,
    size_t length,
    uint8_t output[DFC_ISO_DEP_CARD_FRAME_MAX],
    size_t* output_length) {
    *output_length = 0;
    if(!link->active || length == 0) return DfcIsoDepSilent;
    if((frame[0] & PPS_MASK) == PPS) {
        if(link->started || length < 2 || (frame[0] & CODE_MASK) != link->cid)
            return DfcIsoDepSilent;
        link->started = true;
        output[0] = frame[0];
        *output_length = 1;
        return DfcIsoDepReply;
    }
    link->started = true;
    if(!dfc_iso_dep_cid_matches(link->cid, frame, length)) return DfcIsoDepSilent;
    if(dfc_iso_dep_is_i_block(frame[0]))
        return receive_i_block(link, frame, length, output, output_length);
    if(dfc_iso_dep_is_deselect(frame[0])) {
        size_t header = frame[0] & DFC_ISO_DEP_CID ? 2 : 1;
        memcpy(output, frame, header);
        *output_length = header;
        dfc_iso_dep_card_reset(link);
        return DfcIsoDepDeselected;
    }
    if(!dfc_iso_dep_is_r_block(frame[0])) return DfcIsoDepSilent;

    uint8_t last = link->sequence ^ DFC_ISO_DEP_SEQUENCE_BIT;
    if((frame[0] & DFC_ISO_DEP_SEQUENCE_BIT) == last) {
        memcpy(output, link->last, link->last_length);
        *output_length = link->last_length;
    } else if(frame[0] & DFC_ISO_DEP_R_NAK) {
        // Says which block was last, and is not itself one to repeat.
        output[(*output_length)++] = DFC_ISO_DEP_R_BLOCK | last | (frame[0] & DFC_ISO_DEP_CID);
        if(frame[0] & DFC_ISO_DEP_CID) output[(*output_length)++] = link->cid;
    } else if(link->sending) {
        *output_length = send_part(link, output);
    } else {
        return DfcIsoDepSilent;
    }
    return DfcIsoDepReply;
}

#endif // DFC_ENABLE_MIFARE_PLUS
