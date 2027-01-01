/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_type_a_reader.h"

#if DFC_ENABLE_MIFARE_READER

#include <string.h>

#define REQA        0x26
#define SELECT      0x93 // 95 and 97 at the next two levels
#define FIND        0x20 // Knows nothing of the UID yet
#define WHOLE       0x70 // Knows all of it
#define UID_GOES_ON 0x04 // In the SAK

enum {
    PhaseWake,
    PhaseAtqa,
    PhaseUid,
    PhaseSak,
    PhaseDone
};

static uint8_t levels_of(uint8_t uid_length) {
    return (uint8_t)((uid_length + 2) / 3 - 1);
}

void dfc_type_a_reader_begin(DfcTypeAReader* reader, bool halted) {
    memset(reader, 0, sizeof(*reader));
    reader->phase = PhaseWake;
    reader->level = halted;
}

void dfc_type_a_reader_begin_known(DfcTypeAReader* reader, const uint8_t* uid, uint8_t length) {
    dfc_type_a_reader_begin(reader, true);
    reader->known = true;
    if((length == 4 || length == 7 || length == 10) && length <= DFC_TYPE_A_UID_MAX) {
        reader->identity.uid_length = length;
        memcpy(reader->identity.uid, uid, length);
    } else {
        reader->phase = PhaseDone;
    }
}

static DfcReaderStatus find(DfcTypeAReader* reader, DfcTypeAFrame* request) {
    const uint8_t command[] = {(uint8_t)(SELECT + 2 * reader->level), FIND};
    dfc_type_a_reply(request, command, sizeof(command), false);
    reader->phase = PhaseUid;
    return DfcReaderPending;
}

static DfcReaderStatus
    choose(DfcTypeAReader* reader, const uint8_t octets[5], DfcTypeAFrame* request) {
    uint8_t command[7] = {(uint8_t)(SELECT + 2 * reader->level), WHOLE};
    memcpy(command + 2, octets, 5);
    dfc_type_a_reply(request, command, sizeof(command), true);
    reader->phase = PhaseSak;
    return DfcReaderPending;
}

static DfcReaderStatus next_level(DfcTypeAReader* reader, DfcTypeAFrame* request) {
    if(!reader->known) return find(reader, request);
    uint8_t octets[5];
    dfc_type_a_level_octets(&reader->identity, reader->level, octets);
    return choose(reader, octets, request);
}

static DfcReaderStatus
    take_uid(DfcTypeAReader* reader, const uint8_t octets[5], DfcTypeAFrame* request) {
    if((octets[0] ^ octets[1] ^ octets[2] ^ octets[3]) != octets[4])
        return DfcReaderIntegrityError;
    DfcTypeAIdentity* identity = &reader->identity;
    bool goes_on = octets[0] == DFC_TYPE_A_CASCADE_TAG && reader->level < 2;
    size_t count = goes_on ? 3 : 4;
    if(identity->uid_length + count > sizeof(identity->uid)) return DfcReaderUnsupported;
    memcpy(identity->uid + identity->uid_length, octets + (goes_on ? 1 : 0), count);
    identity->uid_length = (uint8_t)(identity->uid_length + count);
    return choose(reader, octets, request);
}

DfcReaderStatus dfc_type_a_reader_step(
    DfcTypeAReader* reader,
    const DfcTypeAFrame* answer,
    DfcTypeAFrame* request) {
    uint8_t phase = reader->phase;
    reader->phase = PhaseDone;
    dfc_type_a_silent(request);
    if(phase == PhaseDone) return DfcReaderInvalid;
    if(phase == PhaseWake) {
        request->data[0] = reader->level ? DFC_TYPE_A_WUPA : REQA;
        request->bits = 7;
        reader->level = 0;
        reader->phase = PhaseAtqa;
        return DfcReaderPending;
    }
    if(!answer || answer->bits == 0) return DfcReaderCardError;
    size_t length = dfc_type_a_octets(answer);
    if(!dfc_type_a_parity_ok(answer)) return DfcReaderIntegrityError;
    if(phase == PhaseAtqa) {
        if(length != 2) return DfcReaderProtocolError;
        memcpy(reader->identity.atqa, answer->data, 2);
        return next_level(reader, request);
    }
    if(phase == PhaseUid) {
        if(length != 5) return DfcReaderProtocolError;
        return take_uid(reader, answer->data, request);
    }
    if(length != 3) return DfcReaderProtocolError;
    if(!dfc_type_a_crc_ok(answer->data, length)) return DfcReaderIntegrityError;
    reader->identity.sak = answer->data[0];
    bool more = answer->data[0] & UID_GOES_ON;
    if(reader->known ? more != (reader->level + 1 < levels_of(reader->identity.uid_length)) :
                       more != (reader->identity.uid_length == 3 * (reader->level + 1)))
        return DfcReaderProtocolError;
    if(!more) return DfcReaderOk;
    reader->level++;
    return next_level(reader, request);
}

void dfc_type_a_build_halt(DfcTypeAFrame* request) {
    static const uint8_t halt[] = {0x50, 0x00};
    dfc_type_a_reply(request, halt, sizeof(halt), true);
}

DfcTypeAAnswer dfc_type_a_read_answer(const DfcTypeAFrame* answer, uint8_t* code, size_t* length) {
    *length = 0;
    *code = DFC_READER_SILENCE;
    if(!answer || answer->bits == 0) return DfcTypeAAnswerSilent;
    if(answer->bits == 4) {
        *code = answer->data[0] & 0x0F;
        return DfcTypeAAnswerShort;
    }
    size_t octets = dfc_type_a_octets(answer);
    if(octets < 3 || !dfc_type_a_parity_ok(answer) || !dfc_type_a_crc_ok(answer->data, octets))
        return DfcTypeAAnswerDamaged;
    *length = octets - 2;
    return DfcTypeAAnswerData;
}

#endif // DFC_ENABLE_MIFARE_READER
