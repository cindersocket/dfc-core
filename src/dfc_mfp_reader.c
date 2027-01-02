/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_mfp_reader.h"

#if DFC_ENABLE_MIFARE_PLUS && DFC_ENABLE_READER

#include <string.h>

#include "dfc_aes_session.h"
#include "dfc_base.h"
#include "dfc_challenge.h"
#include "dfc_mfp_session.h"

enum {
    PhaseIdle,
    PhaseSend,
    PhaseStatus,
    PhaseChallenge,
    PhaseProof,
    PhaseRead,
    PhaseWritten
};

void dfc_mfp_reader_init(DfcMfpReader* reader) {
    memset(reader, 0, sizeof(*reader));
}

void dfc_mfp_reader_forget(DfcMfpReader* reader) {
    uint8_t refusal = reader->refusal;
    dfc_secure_wipe(reader, sizeof(*reader));
    reader->refusal = refusal;
}

static DfcReaderStatus fail(DfcMfpReader* reader, DfcReaderStatus status) {
    dfc_mfp_reader_forget(reader);
    return status;
}

static DfcReaderStatus done(DfcMfpReader* reader) {
    dfc_secure_wipe(reader->message, sizeof(reader->message));
    reader->phase = PhaseIdle;
    return DfcReaderOk;
}

static DfcReaderStatus begin(DfcMfpReader* reader, uint8_t code) {
    if(reader->phase != PhaseIdle) return DfcReaderInvalid;
    reader->phase = PhaseSend;
    reader->message[0] = code;
    reader->message_length = 1;
    reader->length = 0;
    reader->refusal = DFC_READER_SILENCE;
    return DfcReaderOk;
}

static void append(DfcMfpReader* reader, const uint8_t* data, size_t length) {
    memcpy(reader->message + reader->message_length, data, length);
    reader->message_length = (uint8_t)(reader->message_length + length);
}

static void append_number(DfcMfpReader* reader, uint16_t number) {
    const uint8_t octets[] = {(uint8_t)number, (uint8_t)(number >> 8)};
    append(reader, octets, sizeof(octets));
}

// Ends a command with its MAC.
static DfcReaderStatus seal(DfcMfpReader* reader, uint16_t counter) {
    uint8_t mac[DFC_WIRE_MAC_LENGTH];
    if(!dfc_aes_session_mac(
           reader->mac_key,
           reader->message[0],
           counter,
           reader->transaction_id,
           reader->message + 1,
           reader->message_length - 1u,
           NULL,
           0,
           mac))
        return fail(reader, DfcReaderUnsupported);
    append(reader, mac, sizeof(mac));
    return DfcReaderOk;
}

DfcReaderStatus dfc_mfp_reader_begin_personalize(
    DfcMfpReader* reader,
    uint16_t number,
    const uint8_t data[DFC_MFC_BLOCK_LENGTH]) {
    DfcReaderStatus status = data ? begin(reader, DFC_MFP_WRITE_PERSO) : DfcReaderInvalid;
    if(status == DfcReaderOk) {
        append_number(reader, number);
        append(reader, data, DFC_MFC_BLOCK_LENGTH);
    }
    return status;
}

DfcReaderStatus dfc_mfp_reader_begin_commit(DfcMfpReader* reader) {
    return begin(reader, DFC_MFP_COMMIT_PERSO);
}

DfcReaderStatus dfc_mfp_reader_begin_login(
    DfcMfpReader* reader,
    bool first,
    uint16_t number,
    const uint8_t key[DFC_MFP_KEY_LENGTH],
    const uint8_t random[DFC_MFP_CHALLENGE]) {
    if(reader->phase != PhaseIdle || !key || !random) return DfcReaderInvalid;
    dfc_mfp_reader_forget(reader);
    begin(reader, first ? DFC_MFP_FIRST_LOGIN : DFC_MFP_NEXT_LOGIN);
    append_number(reader, number);
    if(first) {
        // The length of our capabilities, of which there are none.
        static const uint8_t none[] = {0};
        append(reader, none, sizeof(none));
    }
    reader->first = first;
    memcpy(reader->key, key, sizeof(reader->key));
    memcpy(reader->random_a, random, sizeof(reader->random_a));
    return DfcReaderOk;
}

DfcReaderStatus
    dfc_mfp_reader_begin_read(DfcMfpReader* reader, uint16_t block, uint8_t count, bool plain) {
    if(!reader->authenticated || count == 0 || count > DFC_MFP_READ_BLOCKS_MAX ||
       reader->reads == UINT16_MAX)
        return DfcReaderInvalid;
    DfcReaderStatus status = begin(reader, plain ? DFC_MFP_READ_PLAIN : DFC_MFP_READ_ENCRYPTED);
    if(status != DfcReaderOk) return status;
    append_number(reader, block);
    append(reader, &count, 1);
    reader->plain = plain;
    reader->blocks = count;
    return seal(reader, reader->reads);
}

DfcReaderStatus dfc_mfp_reader_begin_write(
    DfcMfpReader* reader,
    uint16_t block,
    uint8_t count,
    const uint8_t* data) {
    if(!reader->authenticated || !data || count == 0 || count > DFC_MFP_WRITE_BLOCKS_MAX ||
       reader->writes == UINT16_MAX)
        return DfcReaderInvalid;
    DfcReaderStatus status = begin(reader, DFC_MFP_WRITE_ENCRYPTED);
    if(status != DfcReaderOk) return status;
    append_number(reader, block);
    size_t length = (size_t)count * DFC_MFC_BLOCK_LENGTH;
    uint8_t iv[DFC_MFP_KEY_LENGTH];
    dfc_mfp_chaining_value(reader->transaction_id, reader->reads, reader->writes, false, iv);
    if(!dfc_mfp_aes(true, reader->cipher_key, iv, data, reader->message + 3, length))
        return fail(reader, DfcReaderUnsupported);
    reader->message_length = (uint8_t)(reader->message_length + length);
    return seal(reader, reader->writes);
}

static DfcReaderStatus answer_challenge(
    DfcMfpReader* reader,
    const uint8_t* answer,
    size_t length,
    uint8_t* request,
    size_t* request_length) {
    if(length != 1 + DFC_MFP_CHALLENGE) return fail(reader, DfcReaderProtocolError);
    uint8_t iv[DFC_MFP_KEY_LENGTH] = {0};
    request[0] = DFC_MFP_LOGIN_ANSWER;
    if(!dfc_mfp_aes(false, reader->key, NULL, answer + 1, reader->random_b, DFC_MFP_CHALLENGE) ||
       !dfc_challenge_seal_token(
           DfcCipherAes,
           reader->key,
           sizeof(reader->key),
           iv,
           reader->random_a,
           reader->random_b,
           DFC_MFP_CHALLENGE,
           request + 1))
        return fail(reader, DfcReaderUnsupported);
    *request_length = 1 + 2 * DFC_MFP_CHALLENGE;
    reader->phase = PhaseProof;
    return DfcReaderPending;
}

static DfcReaderStatus check_proof(DfcMfpReader* reader, const uint8_t* answer, size_t length) {
    // Transaction identifier, our challenge, what the card can do, and what we said we can.
    uint8_t clear[2 * DFC_MFP_CHALLENGE];
    size_t before = reader->first ? DFC_MFP_TRANSACTION_ID : 0;
    size_t expected = reader->first ? sizeof(clear) : DFC_MFP_CHALLENGE;
    if(length != 1 + expected) return fail(reader, DfcReaderProtocolError);
    if(!dfc_mfp_aes(false, reader->key, NULL, answer + 1, clear, expected))
        return fail(reader, DfcReaderUnsupported);
    static const uint8_t none[DFC_MFP_CAPABILITIES] = {0};
    const uint8_t* abilities = clear + before + DFC_MFP_CHALLENGE;
    bool proven =
        dfc_challenge_rotation_matches(reader->random_a, clear + before, DFC_MFP_CHALLENGE) &&
        (!reader->first || memcmp(abilities + DFC_MFP_CAPABILITIES, none, sizeof(none)) == 0);
    bool ready = proven;
    if(proven && reader->first) {
        memcpy(reader->transaction_id, clear, sizeof(reader->transaction_id));
        memcpy(reader->card_capabilities, abilities, sizeof(reader->card_capabilities));
        ready = dfc_mfp_session_keys(
            reader->key, reader->random_a, reader->random_b, reader->cipher_key, reader->mac_key);
        reader->authenticated = ready;
    }
    dfc_secure_wipe(clear, sizeof(clear));
    if(!proven) return fail(reader, DfcReaderIntegrityError);
    if(!ready) return fail(reader, DfcReaderUnsupported);
    dfc_secure_wipe(reader->key, sizeof(reader->key));
    dfc_secure_wipe(reader->random_a, sizeof(reader->random_a));
    dfc_secure_wipe(reader->random_b, sizeof(reader->random_b));
    return done(reader);
}

// Checks the MAC over an answer whose data starts after the status.
static DfcReaderStatus open_answer(
    DfcMfpReader* reader,
    uint16_t counter,
    const uint8_t* header,
    size_t header_length,
    const uint8_t* answer,
    size_t data_length) {
    uint8_t expected[DFC_WIRE_MAC_LENGTH];
    if(!dfc_aes_session_mac(
           reader->mac_key,
           DFC_MFP_STATUS_OK,
           counter,
           reader->transaction_id,
           header,
           header_length,
           answer + 1,
           data_length,
           expected))
        return DfcReaderUnsupported;
    return dfc_ct_equal(expected, answer + 1 + data_length, sizeof(expected)) ?
               DfcReaderOk :
               DfcReaderIntegrityError;
}

static DfcReaderStatus take_blocks(DfcMfpReader* reader, const uint8_t* answer, size_t length) {
    size_t size = (size_t)reader->blocks * DFC_MFC_BLOCK_LENGTH;
    if(length != 1 + size + DFC_WIRE_MAC_LENGTH) return fail(reader, DfcReaderProtocolError);
    reader->reads++;
    // The MAC also covers which blocks were asked for.
    DfcReaderStatus status =
        open_answer(reader, reader->reads, reader->message + 1, 3, answer, size);
    if(status != DfcReaderOk) return fail(reader, status);
    uint8_t iv[DFC_MFP_KEY_LENGTH];
    dfc_mfp_chaining_value(reader->transaction_id, reader->reads, reader->writes, true, iv);
    if(reader->plain)
        memcpy(reader->data, answer + 1, size);
    else if(!dfc_mfp_aes(false, reader->cipher_key, iv, answer + 1, reader->data, size))
        return fail(reader, DfcReaderUnsupported);
    reader->length = size;
    return done(reader);
}

DfcReaderStatus dfc_mfp_reader_step(
    DfcMfpReader* reader,
    const uint8_t* answer,
    size_t answer_length,
    uint8_t request[DFC_MFP_READER_MESSAGE_MAX],
    size_t* request_length) {
    *request_length = 0;
    if(reader->phase == PhaseIdle) return DfcReaderInvalid;
    if(reader->phase == PhaseSend) {
        memcpy(request, reader->message, reader->message_length);
        *request_length = reader->message_length;
        switch(reader->message[0]) {
        case DFC_MFP_FIRST_LOGIN:
        case DFC_MFP_NEXT_LOGIN:
            reader->phase = PhaseChallenge;
            break;
        case DFC_MFP_READ_ENCRYPTED:
        case DFC_MFP_READ_PLAIN:
            reader->phase = PhaseRead;
            break;
        case DFC_MFP_WRITE_ENCRYPTED:
            reader->phase = PhaseWritten;
            break;
        default:
            reader->phase = PhaseStatus;
        }
        return DfcReaderPending;
    }
    if(!answer || answer_length == 0) return fail(reader, DfcReaderCardError);
    if(answer[0] != DFC_MFP_STATUS_OK) {
        reader->refusal = answer[0];
        return fail(reader, answer_length == 1 ? DfcReaderCardError : DfcReaderProtocolError);
    }
    switch(reader->phase) {
    case PhaseChallenge:
        return answer_challenge(reader, answer, answer_length, request, request_length);
    case PhaseProof:
        return check_proof(reader, answer, answer_length);
    case PhaseRead:
        return take_blocks(reader, answer, answer_length);
    case PhaseWritten: {
        if(answer_length != 1 + DFC_WIRE_MAC_LENGTH) return fail(reader, DfcReaderProtocolError);
        reader->writes++;
        DfcReaderStatus status = open_answer(reader, reader->writes, NULL, 0, answer, 0);
        return status == DfcReaderOk ? done(reader) : fail(reader, status);
    }
    default:
        return answer_length == 1 ? done(reader) : fail(reader, DfcReaderProtocolError);
    }
}

#endif // DFC_ENABLE_MIFARE_PLUS && DFC_ENABLE_READER
