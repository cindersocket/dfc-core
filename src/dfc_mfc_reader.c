/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_mfc_reader.h"

#if DFC_ENABLE_CRYPTO1 && DFC_ENABLE_READER

#include <string.h>

#include "dfc_base.h"
#include "dfc_mifare_protocol.h"

enum {
    PhaseIdle,
    PhaseChallenge,
    PhaseProof,
    PhaseRead,
    PhaseWrite, // Acknowledged, then sends `data`
    PhaseOperand, // The same with four octets
    PhaseAccepted, // Silence is consent
    PhaseAcknowledged,
    PhaseHalt,
    PhaseKnock,
    PhaseKnockAgain,
    PhaseOpen,
};

void dfc_mfc_reader_forget(DfcMfcReader* reader) {
    dfc_secure_wipe(&reader->cipher, sizeof(reader->cipher));
    dfc_secure_wipe(reader->key, sizeof(reader->key));
    dfc_secure_wipe(reader->random, sizeof(reader->random));
    dfc_secure_wipe(reader->data, sizeof(reader->data));
    reader->encrypted = reader->authenticated = reader->unlocked = false;
    reader->phase = PhaseIdle;
}

void dfc_mfc_reader_init(DfcMfcReader* reader, const DfcTypeAIdentity* identity) {
    memset(reader, 0, sizeof(*reader));
    if(identity && dfc_type_a_identity_valid(identity))
        memcpy(reader->uid, identity->uid + identity->uid_length - 4, sizeof(reader->uid));
}

static DfcReaderStatus fail(DfcMfcReader* reader, DfcReaderStatus status) {
    dfc_mfc_reader_forget(reader);
    return status;
}

static DfcReaderStatus done(DfcMfcReader* reader) {
    // What was written may have been a trailer with its keys.
    if(reader->phase != PhaseRead) dfc_secure_wipe(reader->data, sizeof(reader->data));
    reader->phase = PhaseIdle;
    return DfcReaderOk;
}

static DfcReaderStatus
    send(DfcMfcReader* reader, const uint8_t* data, size_t length, DfcTypeAFrame* request) {
    dfc_type_a_reply(request, data, length, true);
    if(reader->encrypted) dfc_crypto1_seal(&reader->cipher, request);
    return DfcReaderPending;
}

// The next phase waits for the answer to this.
static DfcReaderStatus begin(DfcMfcReader* reader, uint8_t phase, uint8_t code, uint8_t block) {
    if(reader->phase != PhaseIdle || (!reader->authenticated && !reader->unlocked))
        return DfcReaderInvalid;
    reader->refusal = DFC_READER_SILENCE;
    reader->phase = phase;
    reader->command[0] = code;
    reader->command[1] = block;
    reader->unsent = true;
    return DfcReaderOk;
}

DfcReaderStatus dfc_mfc_reader_begin_login(
    DfcMfcReader* reader,
    DfcMfcLogin login,
    uint8_t block,
    const uint8_t key[DFC_CRYPTO1_KEY_LENGTH],
    const uint8_t random[4]) {
    if(reader->phase != PhaseIdle || reader->unlocked || !key || !random ||
       (login != DfcMfcLoginA && login != DfcMfcLoginB && login != DfcMfcLoginBackdoorA &&
        login != DfcMfcLoginBackdoorB))
        return DfcReaderInvalid;
    memcpy(reader->key, key, sizeof(reader->key));
    memcpy(reader->random, random, sizeof(reader->random));
    reader->authenticated = true; // As far as begin is concerned
    DfcReaderStatus status = begin(reader, PhaseChallenge, (uint8_t)login, block);
    reader->authenticated = false;
    reader->block = block;
    return status;
}

DfcReaderStatus dfc_mfc_reader_begin_read(DfcMfcReader* reader, uint8_t block) {
    return begin(reader, PhaseRead, DFC_MF_READ, block);
}

DfcReaderStatus dfc_mfc_reader_begin_write(
    DfcMfcReader* reader,
    uint8_t block,
    const uint8_t data[DFC_MFC_BLOCK_LENGTH]) {
    DfcReaderStatus status = data ? begin(reader, PhaseWrite, DFC_MFC_WRITE, block) :
                                    DfcReaderInvalid;
    if(status == DfcReaderOk) memcpy(reader->data, data, sizeof(reader->data));
    return status;
}

DfcReaderStatus dfc_mfc_reader_begin_value(
    DfcMfcReader* reader,
    DfcMfcValueStep step,
    uint8_t block,
    uint32_t amount) {
    if(reader->unlocked ||
       (step != DfcMfcDecrement && step != DfcMfcIncrement && step != DfcMfcRestore) ||
       amount > INT32_MAX)
        return DfcReaderInvalid;
    DfcReaderStatus status = begin(reader, PhaseOperand, (uint8_t)step, block);
    if(status == DfcReaderOk) {
        for(unsigned i = 0; i < 4; i++)
            reader->data[i] = (uint8_t)(amount >> (8 * i));
    }
    return status;
}

DfcReaderStatus dfc_mfc_reader_begin_transfer(DfcMfcReader* reader, uint8_t block) {
    return reader->unlocked ? DfcReaderInvalid :
                              begin(reader, PhaseAcknowledged, DFC_MFC_TRANSFER, block);
}

DfcReaderStatus dfc_mfc_reader_begin_modulation(DfcMfcReader* reader, bool strong) {
    return reader->unlocked ? DfcReaderInvalid :
                              begin(reader, PhaseAcknowledged, DFC_MFC_SET_MODULATION, strong);
}

DfcReaderStatus dfc_mfc_reader_begin_halt(DfcMfcReader* reader) {
    if(reader->phase != PhaseIdle) return DfcReaderInvalid;
    bool authenticated = reader->authenticated;
    reader->authenticated = true; // A selected card can be halted before any login.
    DfcReaderStatus status = begin(reader, PhaseHalt, DFC_MF_HALT, 0);
    reader->authenticated = authenticated;
    return status;
}

DfcReaderStatus dfc_mfc_reader_begin_unlock(DfcMfcReader* reader) {
    if(!DFC_ENABLE_MIFARE_GEN1A) return DfcReaderUnsupported;
    if(reader->phase != PhaseIdle || reader->encrypted) return DfcReaderInvalid;
    reader->refusal = DFC_READER_SILENCE;
    reader->phase = PhaseKnock;
    return DfcReaderOk;
}

// Reads the card's challenge and answers it with the reader's own and the proof that it
// knows the key. A challenge inside a session comes encrypted with the new key.
static DfcReaderStatus
    prove(DfcMfcReader* reader, const DfcTypeAFrame* answer, DfcTypeAFrame* request) {
    bool nested = reader->encrypted;
    if(dfc_type_a_octets(answer) != 4) {
        // Encrypted under the old session
        DfcTypeAFrame refusal = *answer;
        if(nested) dfc_crypto1_seal(&reader->cipher, &refusal);
        if(answer->bits == 4) reader->refusal = refusal.data[0];
        return fail(reader, answer->bits == 4 ? DfcReaderCardError : DfcReaderProtocolError);
    }
    dfc_crypto1_init(&reader->cipher, reader->key);
    reader->encrypted = true;
    reader->nonce = 0;
    bool sound = true;
    for(size_t i = 0; i < 4; i++) {
        uint8_t octet = answer->data[i];
        uint8_t keystream = dfc_crypto1_byte(&reader->cipher, octet ^ reader->uid[i], nested);
        bool parity = dfc_type_a_parity_bit(answer, i);
        if(nested) {
            octet ^= keystream;
            parity ^= dfc_crypto1_peek(&reader->cipher);
        }
        sound &= answer->parity_unknown || parity == dfc_type_a_odd_parity(octet);
        reader->nonce = reader->nonce << 8 | octet;
    }
    if(!sound) return fail(reader, DfcReaderIntegrityError);

    // Its challenge goes into the cipher as well as over the air. The proof does not.
    uint8_t message[8];
    uint32_t proof = dfc_crypto1_successor(reader->nonce, 64);
    memcpy(message, reader->random, sizeof(reader->random));
    for(size_t i = 0; i < 4; i++)
        message[4 + i] = (uint8_t)(proof >> (24 - 8 * i));
    dfc_type_a_reply(request, message, sizeof(message), false);
    for(size_t i = 0; i < sizeof(message); i++) {
        request->data[i] ^= dfc_crypto1_byte(&reader->cipher, i < 4 ? message[i] : 0, false);
        dfc_crypto1_hide_parity(&reader->cipher, request, i);
    }
    reader->phase = PhaseProof;
    return DfcReaderPending;
}

static DfcReaderStatus check_proof(DfcMfcReader* reader, const DfcTypeAFrame* frame) {
    uint32_t expected = dfc_crypto1_successor(reader->nonce, 96), received = 0;
    if(dfc_type_a_octets(frame) != 4) return fail(reader, DfcReaderProtocolError);
    for(size_t i = 0; i < 4; i++)
        received = received << 8 | frame->data[i];
    if(received != expected) return fail(reader, DfcReaderIntegrityError);
    dfc_secure_wipe(reader->key, sizeof(reader->key));
    dfc_secure_wipe(reader->random, sizeof(reader->random));
    reader->authenticated = true;
    return done(reader);
}

static DfcReaderStatus knock(DfcMfcReader* reader, DfcTypeAFrame* request) {
    bool first = reader->phase == PhaseKnock;
    request->data[0] = first ? DFC_MFC_KNOCK_FIRST : DFC_MFC_KNOCK_SECOND;
    request->bits = first ? 7 : 8;
    if(!first) dfc_type_a_set_parity_bit(request, 0, dfc_type_a_odd_parity(DFC_MFC_KNOCK_SECOND));
    reader->phase = first ? PhaseKnockAgain : PhaseOpen;
    return DfcReaderPending;
}

DfcReaderStatus
    dfc_mfc_reader_step(DfcMfcReader* reader, const DfcTypeAFrame* answer, DfcTypeAFrame* request) {
    dfc_type_a_silent(request);
    if(reader->phase == PhaseIdle) return DfcReaderInvalid;
    if(reader->phase == PhaseKnock) return knock(reader, request);
    if(reader->unsent) {
        reader->unsent = false;
        return send(reader, reader->command, sizeof(reader->command), request);
    }
    if(!answer || answer->bits == 0) {
        if(reader->phase == PhaseAccepted) return done(reader);
        return fail(reader, reader->phase == PhaseHalt ? DfcReaderOk : DfcReaderCardError);
    }
    if(reader->phase == PhaseChallenge) return prove(reader, answer, request);

    DfcTypeAFrame plain = *answer;
    bool sound = !reader->encrypted || dfc_crypto1_open(&reader->cipher, &plain);
    size_t length;
    uint8_t code;
    if(plain.bits != 4 && !sound) return fail(reader, DfcReaderIntegrityError);
    if(reader->phase == PhaseProof && plain.bits != 4) return check_proof(reader, &plain);
    DfcTypeAAnswer kind = dfc_type_a_read_answer(&plain, &code, &length);
    if(kind == DfcTypeAAnswerDamaged) return fail(reader, DfcReaderIntegrityError);
    if(kind == DfcTypeAAnswerData) {
        if(reader->phase != PhaseRead || length != sizeof(reader->data))
            return fail(reader, DfcReaderProtocolError);
        memcpy(reader->data, plain.data, sizeof(reader->data));
        return done(reader);
    }
    bool acknowledged = code == DFC_TYPE_A_ACK;
    if(!acknowledged || reader->phase == PhaseProof || reader->phase == PhaseRead ||
       reader->phase == PhaseAccepted || reader->phase == PhaseHalt) {
        reader->refusal = code;
        return fail(reader, acknowledged ? DfcReaderProtocolError : DfcReaderCardError);
    }
    switch(reader->phase) {
    case PhaseWrite:
        reader->phase = PhaseAcknowledged;
        return send(reader, reader->data, sizeof(reader->data), request);
    case PhaseOperand:
        reader->phase = PhaseAccepted;
        return send(reader, reader->data, 4, request);
    case PhaseKnockAgain:
        return knock(reader, request);
    case PhaseOpen:
        reader->unlocked = true;
        return done(reader);
    default:
        return done(reader);
    }
}

#endif // DFC_ENABLE_CRYPTO1 && DFC_ENABLE_READER
