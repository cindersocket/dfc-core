/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_mfu_reader.h"

#if DFC_ENABLE_ULTRALIGHT_FAMILY && DFC_ENABLE_READER

#include <string.h>

#include "dfc_aes_session.h"
#include "dfc_base.h"
#include "dfc_challenge.h"

#define CMD_AUTHENTICATE 0x1A
#define CMD_PASSWORD     0x1B
#define CMD_READ         0x30
#define CMD_READ_COUNTER 0x39
#define CMD_FAST_READ    0x3A
#define CMD_READ_SIG     0x3C
#define CMD_CHECK_TEAR   0x3E
#define CMD_VIRTUAL_CARD 0x4B
#define CMD_HALT         0x50
#define CMD_GET_VERSION  0x60
#define CMD_COMPAT_WRITE 0xA0
#define CMD_WRITE        0xA2
#define CMD_INCREMENT    0xA5
#define CMD_WRITE_SIG    0xA9
#define CMD_LOCK_SIG     0xAC
#define CMD_CONTINUE     0xAF

#define HAS_LOGIN (DFC_ENABLE_MIFARE_ULTRALIGHT_C || DFC_ENABLE_MIFARE_ULTRALIGHT_AES)

enum {
    PhaseIdle,
    PhaseReply, // `expected` octets, or an acknowledgement when that is zero
    PhaseCompatible, // Acknowledged, then sends the data after the command
    PhaseChallenge,
    PhaseProof,
    PhaseHalt,
};

#define ON(type)  (1u << (type))
#define ON_NEWER  (ON(DfcMfuEv1) | ON(DfcMfuAes))
#define ON_EVERY  (ON(DfcMfuOriginal) | ON(DfcMfuC) | ON_NEWER)
#define NO_ANSWER 0

void dfc_mfu_reader_init(DfcMfuReader* reader, DfcMfuType type) {
    memset(reader, 0, sizeof(*reader));
    reader->type = type;
}

static void wipe_login(DfcMfuReader* reader) {
#if HAS_LOGIN
    dfc_secure_wipe(reader->key, sizeof(reader->key));
    dfc_secure_wipe(reader->random_a, sizeof(reader->random_a));
    dfc_secure_wipe(reader->random_b, sizeof(reader->random_b));
    dfc_secure_wipe(reader->iv, sizeof(reader->iv));
#endif
    // It may hold a password or a new key.
    dfc_secure_wipe(reader->message, sizeof(reader->message));
    reader->phase = PhaseIdle;
}

void dfc_mfu_reader_forget(DfcMfuReader* reader) {
    wipe_login(reader);
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    reader->messaging = false;
    reader->message_counter = 0;
    dfc_secure_wipe(reader->mac_key, sizeof(reader->mac_key));
#endif
}

static DfcReaderStatus fail(DfcMfuReader* reader, DfcReaderStatus status) {
    dfc_mfu_reader_forget(reader);
    return status;
}

static DfcReaderStatus done(DfcMfuReader* reader) {
    wipe_login(reader);
    return DfcReaderOk;
}

// A command with up to two parts, for the card types in `cards`.
static DfcReaderStatus begin(
    DfcMfuReader* reader,
    unsigned cards,
    size_t expected,
    const uint8_t* first,
    size_t first_length,
    const uint8_t* second,
    size_t second_length) {
    if(reader->phase != PhaseIdle) return DfcReaderInvalid;
    if((cards & ON(reader->type)) == 0) return DfcReaderUnsupported;
    if(second_length && !second) return DfcReaderInvalid;
    memcpy(reader->message, first, first_length);
    if(second_length) memcpy(reader->message + first_length, second, second_length);
    reader->message_length = (uint8_t)(first_length + second_length);
    reader->expected = expected;
    reader->phase = PhaseReply;
    reader->unsent = true;
    reader->refusal = DFC_READER_SILENCE;
    reader->data = NULL;
    reader->length = 0;
    return DfcReaderOk;
}

DfcReaderStatus dfc_mfu_reader_begin_read(DfcMfuReader* reader, uint8_t page) {
    const uint8_t command[] = {CMD_READ, page};
    return begin(reader, ON_EVERY, 16, command, sizeof(command), NULL, 0);
}

DfcReaderStatus dfc_mfu_reader_begin_fast_read(DfcMfuReader* reader, uint8_t first, uint8_t last) {
    const uint8_t command[] = {CMD_FAST_READ, first, last};
    if(first > last) return DfcReaderInvalid;
    size_t length = DFC_MFU_PAGE_LENGTH * ((size_t)last - first + 1);
    if(length + 2 > DFC_TYPE_A_FRAME_MAX) return DfcReaderInvalid;
    return begin(reader, ON_NEWER, length, command, sizeof(command), NULL, 0);
}

DfcReaderStatus
    dfc_mfu_reader_begin_write(DfcMfuReader* reader, uint8_t page, const uint8_t data[4]) {
    const uint8_t command[] = {CMD_WRITE, page};
    return begin(reader, ON_EVERY, NO_ANSWER, command, sizeof(command), data, 4);
}

DfcReaderStatus dfc_mfu_reader_begin_compatible_write(
    DfcMfuReader* reader,
    uint8_t page,
    const uint8_t data[4]) {
    const uint8_t command[] = {CMD_COMPAT_WRITE, page};
    DfcReaderStatus status =
        begin(reader, ON_EVERY & ~ON(DfcMfuAes), NO_ANSWER, command, sizeof(command), data, 4);
    if(status == DfcReaderOk) reader->phase = PhaseCompatible;
    return status;
}

DfcReaderStatus dfc_mfu_reader_begin_password(DfcMfuReader* reader, const uint8_t password[4]) {
    const uint8_t command[] = {CMD_PASSWORD};
    return begin(reader, ON(DfcMfuEv1), 2, command, sizeof(command), password, 4);
}

DfcReaderStatus dfc_mfu_reader_begin_version(DfcMfuReader* reader) {
    const uint8_t command[] = {CMD_GET_VERSION};
    return begin(reader, ON_NEWER, DFC_MFU_VERSION_LENGTH, command, sizeof(command), NULL, 0);
}

DfcReaderStatus dfc_mfu_reader_begin_read_signature(DfcMfuReader* reader) {
    const uint8_t command[] = {CMD_READ_SIG, 0};
    size_t length = reader->type == DfcMfuEv1 ? DFC_MFU_SIGNATURE_EV1 : DFC_MFU_SIGNATURE_AES;
    return begin(reader, ON_NEWER, length, command, sizeof(command), NULL, 0);
}

DfcReaderStatus dfc_mfu_reader_begin_read_counter(DfcMfuReader* reader, uint8_t counter) {
    const uint8_t command[] = {CMD_READ_COUNTER, counter};
    return begin(reader, ON_NEWER, 3, command, sizeof(command), NULL, 0);
}

DfcReaderStatus
    dfc_mfu_reader_begin_increment(DfcMfuReader* reader, uint8_t counter, uint32_t step) {
    if(step > DFC_MFU_COUNTER_MAX) return DfcReaderInvalid;
    const uint8_t command[] = {CMD_INCREMENT, counter};
    // Three octets count. The card overlooks the fourth.
    const uint8_t amount[] = {(uint8_t)step, (uint8_t)(step >> 8), (uint8_t)(step >> 16), 0};
    return begin(reader, ON_NEWER, NO_ANSWER, command, sizeof(command), amount, sizeof(amount));
}

DfcReaderStatus dfc_mfu_reader_begin_select_virtual_card(
    DfcMfuReader* reader,
    const uint8_t installation[16],
    const uint8_t capabilities[4]) {
    uint8_t command[17] = {CMD_VIRTUAL_CARD};
    if(!installation) return DfcReaderInvalid;
    memcpy(command + 1, installation, 16);
    return begin(reader, ON_NEWER, 1, command, sizeof(command), capabilities, 4);
}

DfcReaderStatus dfc_mfu_reader_begin_check_tearing(DfcMfuReader* reader, uint8_t counter) {
    const uint8_t command[] = {CMD_CHECK_TEAR, counter};
    return begin(reader, ON(DfcMfuEv1), 1, command, sizeof(command), NULL, 0);
}

DfcReaderStatus dfc_mfu_reader_begin_write_signature(
    DfcMfuReader* reader,
    uint8_t part,
    const uint8_t data[4]) {
    const uint8_t command[] = {CMD_WRITE_SIG, part};
    return begin(reader, ON(DfcMfuAes), NO_ANSWER, command, sizeof(command), data, 4);
}

DfcReaderStatus
    dfc_mfu_reader_begin_lock_signature(DfcMfuReader* reader, DfcMfuSignatureLock lock) {
    const uint8_t command[] = {CMD_LOCK_SIG, (uint8_t)lock};
    return begin(reader, ON(DfcMfuAes), NO_ANSWER, command, sizeof(command), NULL, 0);
}

DfcReaderStatus dfc_mfu_reader_begin_halt(DfcMfuReader* reader) {
    const uint8_t command[] = {CMD_HALT, 0};
    DfcReaderStatus status = begin(reader, ON_EVERY, NO_ANSWER, command, sizeof(command), NULL, 0);
    if(status == DfcReaderOk) reader->phase = PhaseHalt;
    return status;
}

#if HAS_LOGIN
void dfc_mfu_reader_key_pages(
    DfcMfuType type,
    const uint8_t key[DFC_MFU_KEY_LENGTH],
    uint8_t pages[DFC_MFU_KEY_LENGTH]) {
    // Each eight octets of a 3DES key, and all sixteen of an AES key, last octet first.
    size_t last = type == DfcMfuC ? 7 : 15;
    for(size_t i = 0; i < DFC_MFU_KEY_LENGTH; i++)
        pages[i] = key[i ^ last];
}

static DfcCipher login_cipher(const DfcMfuReader* reader) {
    return reader->type == DfcMfuC ? DfcCipherDes : DfcCipherAes;
}

static size_t challenge_length(const DfcMfuReader* reader) {
    return reader->type == DfcMfuC ? 8 : 16;
}

DfcReaderStatus dfc_mfu_reader_begin_login(
    DfcMfuReader* reader,
    uint8_t number,
    const uint8_t key[DFC_MFU_KEY_LENGTH],
    const uint8_t* random,
    bool messaging) {
    const uint8_t command[] = {CMD_AUTHENTICATE, number};
    if(!key || !random || (reader->type == DfcMfuC && (number || messaging)))
        return DfcReaderInvalid;
    DfcReaderStatus status =
        begin(reader, ON(DfcMfuC) | ON(DfcMfuAes), 0, command, sizeof(command), NULL, 0);
    if(status != DfcReaderOk) return status;
    // The login itself travels without a MAC.
    uint8_t message[sizeof(command)];
    memcpy(message, reader->message, sizeof(message));
    dfc_mfu_reader_forget(reader);
    memcpy(reader->message, message, sizeof(message));
    memcpy(reader->key, key, sizeof(reader->key));
    memcpy(reader->random_a, random, challenge_length(reader));
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    reader->wants_messaging = messaging;
#endif
    reader->phase = PhaseChallenge;
    return DfcReaderOk;
}

// 3DES chains through the whole login. AES starts every message from zero.
static void next_message(DfcMfuReader* reader) {
    if(reader->type != DfcMfuC) memset(reader->iv, 0, sizeof(reader->iv));
}

static DfcReaderStatus continue_login(
    DfcMfuReader* reader,
    const uint8_t* data,
    size_t length,
    DfcTypeAFrame* request) {
    size_t challenge = challenge_length(reader);
    bool first = reader->phase == PhaseChallenge;
    if(length != 1 + challenge || data[0] != (first ? CMD_CONTINUE : 0))
        return fail(reader, DfcReaderProtocolError);
    if(first) {
        uint8_t message[1 + 2 * DFC_CHALLENGE_MAX] = {CMD_CONTINUE};
        bool ready = dfc_cipher_cbc(
            login_cipher(reader),
            false,
            reader->key,
            sizeof(reader->key),
            reader->iv,
            data + 1,
            reader->random_b,
            challenge);
        next_message(reader);
        ready = ready && dfc_challenge_seal_token(
                             login_cipher(reader),
                             reader->key,
                             sizeof(reader->key),
                             reader->iv,
                             reader->random_a,
                             reader->random_b,
                             challenge,
                             message + 1);
        if(!ready) return fail(reader, DfcReaderUnsupported);
        dfc_type_a_reply(request, message, 1 + 2 * challenge, true);
        reader->phase = PhaseProof;
        return DfcReaderPending;
    }
    next_message(reader);
    DfcChallengeResult result = dfc_challenge_check_answer(
        login_cipher(reader),
        reader->key,
        sizeof(reader->key),
        reader->iv,
        reader->random_a,
        challenge,
        data + 1);
    if(result == DfcChallengeCipherFailed) return fail(reader, DfcReaderUnsupported);
    if(result != DfcChallengeAccepted) return fail(reader, DfcReaderIntegrityError);
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    if(reader->wants_messaging) {
        if(!dfc_aes_session_key(
               reader->key, 0x5AA5, reader->random_a, reader->random_b, reader->mac_key))
            return fail(reader, DfcReaderUnsupported);
        reader->messaging = true;
        reader->message_counter = 0;
    }
#endif
    return done(reader);
}
#endif

static DfcReaderStatus send(DfcMfuReader* reader, DfcTypeAFrame* request) {
    uint8_t message[sizeof(reader->message) + DFC_WIRE_MAC_LENGTH];
    size_t length = reader->message_length;
    if(reader->phase == PhaseCompatible) length = 2; // The rest is the data
    memcpy(message, reader->message, length);
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    if(reader->messaging && reader->phase == PhaseReply) {
        // The card's answer has to have a count of its own.
        if(reader->message_counter >= UINT16_MAX - 1) return fail(reader, DfcReaderInvalid);
        if(!dfc_aes_counter_mac(
               reader->mac_key, reader->message_counter, message, length, message + length))
            return fail(reader, DfcReaderUnsupported);
        reader->message_counter++;
        length += DFC_WIRE_MAC_LENGTH;
    }
#endif
    dfc_type_a_reply(request, message, length, true);
    dfc_secure_wipe(message, sizeof(message));
    return DfcReaderPending;
}

static DfcReaderStatus take_data(DfcMfuReader* reader, const uint8_t* data, size_t length) {
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    if(reader->messaging) {
        uint8_t expected[DFC_WIRE_MAC_LENGTH];
        if(length < sizeof(expected)) return fail(reader, DfcReaderProtocolError);
        length -= sizeof(expected);
        if(!dfc_aes_counter_mac(reader->mac_key, reader->message_counter, data, length, expected) ||
           !dfc_ct_equal(expected, data + length, sizeof(expected)))
            return fail(reader, DfcReaderIntegrityError);
        reader->message_counter++;
        // An acknowledgement is its MAC alone.
        if(length == 0 && reader->expected == NO_ANSWER) return done(reader);
    }
#endif
    if(reader->expected == NO_ANSWER || length != reader->expected)
        return fail(reader, DfcReaderProtocolError);
    reader->data = data;
    reader->length = length;
    return done(reader);
}

DfcReaderStatus
    dfc_mfu_reader_step(DfcMfuReader* reader, const DfcTypeAFrame* answer, DfcTypeAFrame* request) {
    dfc_type_a_silent(request);
    if(reader->phase == PhaseIdle) return DfcReaderInvalid;
    if(reader->unsent) {
        reader->unsent = false;
        return send(reader, request);
    }
    size_t length;
    uint8_t code;
    switch(dfc_type_a_read_answer(answer, &code, &length)) {
    case DfcTypeAAnswerSilent:
        return fail(reader, reader->phase == PhaseHalt ? DfcReaderOk : DfcReaderCardError);
    case DfcTypeAAnswerDamaged:
        return fail(reader, DfcReaderIntegrityError);
    case DfcTypeAAnswerData:
#if HAS_LOGIN
        if(reader->phase == PhaseChallenge || reader->phase == PhaseProof)
            return continue_login(reader, answer->data, length, request);
#endif
        if(reader->phase != PhaseReply) return fail(reader, DfcReaderProtocolError);
        return take_data(reader, answer->data, length);
    case DfcTypeAAnswerShort:
        break;
    }
    if(code != DFC_TYPE_A_ACK) {
        reader->refusal = code;
        return fail(reader, DfcReaderCardError);
    }
    if(reader->phase == PhaseCompatible) {
        // Sixteen octets, of which the card keeps the first four.
        uint8_t block[16] = {0};
        memcpy(block, reader->message + 2, 4);
        dfc_type_a_reply(request, block, sizeof(block), true);
        dfc_secure_wipe(block, sizeof(block));
        reader->phase = PhaseReply;
        return DfcReaderPending;
    }
    bool protected = false;
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
protected
    = reader->messaging;
#endif
    if(reader->phase != PhaseReply || reader->expected != NO_ANSWER || protected)
        return fail(reader, DfcReaderProtocolError);
    return done(reader);
}

#endif // DFC_ENABLE_ULTRALIGHT_FAMILY && DFC_ENABLE_READER
