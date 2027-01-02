// Plays the reader against the recorded replies of a conformance vector.
//
// The vector runner shows that the emulated card answers as the real one did. This shows
// that the library's reader would have had the same conversation: it builds each recorded
// command again, and it has to accept each recorded reply.
//
// Copyright (c) 2026 CinderSocket
// SPDX-License-Identifier: GPL-2.0-or-later

#include "dfc_vector_reader.h"

#include <string.h>

#include "dfc_credential.h"
#include "dfc_reader.h"

#if DFC_ENABLE_DESFIRE && DFC_ENABLE_READER

#include "dfc_credential_i.h"
#include "dfc_crypto_internal.h"
#include "dfc_emulator_commands_i.h"
#include "dfc_emulator_i.h"
#include "dfc_ev2_command.h"
#include "dfc_ev2_crypto.h"
#include "dfc_sdm.h"
#include "dfc_transaction_mac.h"

enum {
    AttemptCount = 3,
    FrameMaximum = DFC_COMMAND_MAX_APDU,
    OperationMaximum = 64,
    OperationDataMaximum = 8192,
};

// The recording does not tell the communication mode of a file, so all are tried.
static const uint8_t attempt_modes[AttemptCount] = {
    DFC_COMM_ENCIPHERED,
    DFC_COMM_MAC,
    DFC_COMM_PLAIN,
};

typedef struct {
    bool live;
    DfcReaderSession session;
    DfcReaderExchange exchange;
    DfcCommand command;
    uint8_t next[FrameMaximum];
    size_t next_length;
} Attempt;

// What went into the open transaction, for its MAC.
typedef struct {
    uint8_t ins;
    uint8_t file;
    uint32_t record, offset, length;
    size_t data, data_length;
} Operation;

typedef struct {
    Operation operations[OperationMaximum];
    size_t count;
    uint8_t data[OperationDataMaximum];
    size_t data_length;
    bool incomplete;
} Transaction;

typedef struct {
    bool active, answered;
    uint8_t ins, key_no;
    uint8_t key[DFC_MAX_KEY_LEN];
    size_t key_length;
    uint8_t opening[FrameMaximum];
    size_t opening_length;
    uint8_t challenge[64];
    size_t challenge_length;
    DfcReaderFraming framing;
} Login;

#if DFC_ENABLE_PROXIMITY_CHECK
// The proximity check as recorded, apart from what the emulated card makes of it.
typedef struct {
    uint8_t published[1 + DFC_PROXIMITY_PUBLISHED_TIME_LENGTH + 1];
    uint8_t transcript[DFC_PROXIMITY_TRANSCRIPT_MAX];
    uint8_t rounds[DFC_PROXIMITY_RANDOM_LENGTH - 1];
    size_t published_length, transcript_length, rounds_length;
} Proximity;

static Proximity proximity;
#endif
static VectorReaderTotals totals;
static Attempt attempts[AttemptCount];
static Login login;
static Transaction open_transaction, committed;
static bool in_flight, was_secured;
// Whether the attempts in flight are ISO 7816 file commands.
static bool iso_command;
// An ISO login as far as it has come.
typedef enum {
    IsoLoginNone,
    IsoLoginChallenge,
    IsoLoginExternal,
    IsoLoginInternal,
} IsoLoginStage;
static struct {
    IsoLoginStage stage;
    uint8_t wire[FrameMaximum];
    size_t wire_length;
    uint8_t challenge[DFC_ISO7816_AUTH_CHALLENGE_LONG];
    size_t challenge_length;
} iso_login;
// The file an ISO SELECT named last, for the message an SDM file mirrors.
static int iso_file;

VectorReaderTotals vector_reader_totals(void) {
    return totals;
}

void vector_reader_interrupt(void) {
    for(size_t i = 0; i < AttemptCount; i++)
        attempts[i].live = false;
    in_flight = false;
    login.active = false;
    iso_login.stage = IsoLoginNone;
    open_transaction.incomplete = true;
}

static void transaction_reset(Transaction* transaction) {
    transaction->count = 0;
    transaction->data_length = 0;
    transaction->incomplete = false;
}

void vector_reader_activate(void) {
    vector_reader_interrupt();
    iso_file = -1;
    transaction_reset(&open_transaction);
}

void vector_reader_begin(void) {
    vector_reader_activate();
    committed.incomplete = true;
}

// Takes the session from the emulated card, which is where the real one was.
static void take_session(DfcReaderSession* session, const DfcEmulator* emulator) {
    dfc_reader_session_init(session);
    session->selected_application_is_picc = emulator->selected_application !=
                                            DfcEmulatorSelectedApplicationApp;
    session->card.keeps_session_after_delete = emulator->credential->card.generation ==
                                               DfcGenerationEv1;
    session->card.nonfirst_resets_command_counter =
        emulator->credential->card.ev2_nonfirst_resets_command_counter;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    memcpy(
        session->ev2_transaction_identifier,
        emulator->ev2_transaction_identifier,
        sizeof(session->ev2_transaction_identifier));
    session->ev2_command_counter = emulator->ev2_command_counter;
    if(emulator->ev2_session_active) {
        session->auth_mode = DFC_READER_AUTH_EV2;
        session->key_no = emulator->ev2_authenticated_key_no;
        memcpy(
            session->ev2_encryption_key,
            emulator->ev2_session_encryption_key,
            sizeof(session->ev2_encryption_key));
        memcpy(session->ev2_mac_key, emulator->ev2_session_mac_key, sizeof(session->ev2_mac_key));
        return;
    }
#endif
    if(!dfc_emulator_native_authentication_active(emulator)) return;
    session->auth_mode = emulator->secure_messaging->cipher;
    session->key_no = emulator->auth_key_no;
    session->sm = *emulator->secure_messaging;
    session->sm.pcd = true;
}

// Both ends have to agree on the keys and on how far the session is.
static bool sessions_agree(const DfcReaderSession* session, const DfcEmulator* emulator) {
    DfcReaderSession card;
    take_session(&card, emulator);
    if(session->auth_mode != card.auth_mode ||
       session->selected_application_is_picc != card.selected_application_is_picc)
        return false;
    if(card.auth_mode == DFC_READER_AUTH_NONE) return true;
    if(card.auth_mode == DFC_READER_AUTH_EV2) {
        return session->ev2_command_counter == card.ev2_command_counter &&
               memcmp(
                   session->ev2_transaction_identifier,
                   card.ev2_transaction_identifier,
                   sizeof(card.ev2_transaction_identifier)) == 0 &&
               memcmp(
                   session->ev2_encryption_key,
                   card.ev2_encryption_key,
                   sizeof(card.ev2_encryption_key)) == 0 &&
               memcmp(session->ev2_mac_key, card.ev2_mac_key, sizeof(card.ev2_mac_key)) == 0;
    }
    if(session->sm.session_key_len != card.sm.session_key_len ||
       memcmp(session->sm.session_key, card.sm.session_key, card.sm.session_key_len) != 0)
        return false;
    return card.auth_mode == DFC_CMD_AUTHENTICATE_LEGACY ||
           memcmp(session->sm.iv, card.sm.iv, dfc_block_size_for_cipher(card.sm.cipher)) == 0;
}

// Splits what a reader sent. False for what the library's reader never sends.
static bool split_command(
    const uint8_t* wire,
    size_t length,
    DfcReaderFraming* framing,
    DfcCommand* command) {
    const uint8_t* data = wire + 1;
    size_t data_length = length - 1;
    *framing = DfcReaderFramingNative;
    command->ins = wire[0];
    if(wire[0] == DFC_ISO7816_CLA_WRAPPER) {
        if(length < 5 || wire[2] != 0 || wire[3] != 0) return false;
        *framing = DfcReaderFramingIso7816;
        command->ins = wire[1];
        data = wire + 5;
        data_length = length == 5 ? 0 : wire[4];
        if(length != 5 && length != data_length + DFC_COMMAND_APDU_OVERHEAD) return false;
    } else if(wire[0] == 0) {
        return false;
    }
    if(data_length > sizeof(command->data)) return false;
    memcpy(command->data, data, data_length);
    command->data_len = data_length;
    return true;
}

// Takes the protection off a recorded command. A wrong guess gives a command that the
// reader then builds differently.
static bool open_command(const DfcReaderSession* session, uint8_t mode, DfcCommand* command) {
    if(mode == DFC_COMM_PLAIN) return true;
    if(session->auth_mode == DFC_READER_AUTH_NONE) return false;
    const DfcEv2CommandMetadata metadata = dfc_ev2_command_metadata(command->ins);
    const bool read = dfc_ev2_command_has(&metadata, DfcEv2CommandFileRead);
    const bool ev2 = session->auth_mode == DFC_READER_AUTH_EV2;
    // ChangeKey is enciphered after its key number under EV2.
    const size_t header =
        ev2 && command->ins == DFC_CMD_CHANGE_KEY ? 1 : metadata.encrypted_header_length;
    const bool encrypts = !read && header != DfcEv2NoEncryptedHeader;

    if(ev2) {
#if DFC_ENABLE_EV2_SECURE_MESSAGING
        if(command->data_len < DFC_WIRE_MAC_LENGTH) return false;
        command->data_len -= DFC_WIRE_MAC_LENGTH;
        const bool file = dfc_ev2_command_has(&metadata, DfcEv2CommandFile);
        if(!encrypts || (mode == DFC_COMM_MAC && file)) return true;
        if(command->data_len <= header) return false;
        uint8_t clear[DFC_COMMAND_MAX_DATA];
        size_t clear_length = 0;
        if(!dfc_ev2_decrypt_data(
               session->ev2_encryption_key,
               DfcEv2DirectionCommand,
               session->ev2_command_counter,
               session->ev2_transaction_identifier,
               command->data + header,
               command->data_len - header,
               clear,
               &clear_length,
               false))
            return false;
        memcpy(command->data + header, clear, clear_length);
        command->data_len = header + clear_length;
        return true;
#else
        return false;
#endif
    }

    DfcSecureMessaging card = session->sm;
    card.pcd = false;
    const bool legacy = session->auth_mode == DFC_CMD_AUTHENTICATE_LEGACY;
    if(mode == DFC_COMM_MAC) {
        const size_t mac = legacy ? DFC_SM_LEGACY_MAC_LENGTH : DFC_WIRE_MAC_LENGTH;
        const bool sends_mac =
            legacy ? command->ins == DFC_CMD_COMMIT_READER_ID ||
                         (!read && dfc_ev2_command_has(&metadata, DfcEv2CommandFile)) :
                     dfc_secure_messaging_ev1_transmits_command_mac(command->ins);
        if(!sends_mac) return true;
        if(command->data_len < mac) return false;
        command->data_len -= mac;
        return true;
    }
    if(!encrypts || command->ins == DFC_CMD_CHANGE_KEY) return true;
    if(command->data_len <= header) return false;
    uint8_t head[1 + DFC_READER_MAX_CLEAR_HEADER_LENGTH], clear[DFC_COMMAND_MAX_DATA];
    head[0] = command->ins;
    memcpy(head + 1, command->data, header);
    size_t clear_length = 0;
    if(!dfc_secure_messaging_verify_command_with_length(
           &card,
           DFC_COMM_ENCIPHERED,
           head,
           header + 1,
           command->data + header,
           command->data_len - header,
           clear,
           sizeof(clear),
           &clear_length))
        return false;
    memcpy(command->data + header, clear, clear_length);
    command->data_len = header + clear_length;
    return true;
}

static bool is_login(uint8_t ins) {
    return ins == DFC_CMD_AUTHENTICATE_LEGACY || ins == DFC_CMD_AUTHENTICATE_ISO ||
           ins == DFC_CMD_AUTHENTICATE_AES || ins == DFC_CMD_AUTHENTICATE_EV2_FIRST ||
           ins == DFC_CMD_AUTHENTICATE_EV2_NON_FIRST;
}

static bool is_ev2_login(uint8_t ins) {
    return ins == DFC_CMD_AUTHENTICATE_EV2_FIRST || ins == DFC_CMD_AUTHENTICATE_EV2_NON_FIRST;
}

static void begin_login(
    DfcEmulator* emulator,
    DfcReaderFraming framing,
    const DfcCommand* command,
    const uint8_t* wire,
    size_t length) {
    memset(&login, 0, sizeof(login));
    if(command->data_len == 0 || length > sizeof(login.opening)) return;
    if(!is_ev2_login(command->ins) && command->data_len != 1) return;
    login.ins = command->ins;
    login.key_no = command->data[0];
    login.framing = framing;
    size_t key_length = 0;
    uint8_t factory[DFC_MAX_KEY_LEN];
    const uint8_t* key = dfc_emulator_command_auth_key(
        emulator, login.key_no, factory, sizeof(factory), &key_length);
    if(!key || key_length == 0 || key_length > sizeof(login.key)) return;
    memcpy(login.key, key, key_length);
    login.key_length = key_length;
    memcpy(login.opening, wire, length);
    login.opening_length = length;
    take_session(&attempts[0].session, emulator);
    login.active = true;
}

// Finds the challenge of the recorded reader in its answer to the card's.
static bool recover_challenge(const uint8_t* token, uint8_t* random, size_t* random_length) {
    const size_t length = is_ev2_login(login.ins) ?
                              DFC_EV2_RANDOM_LENGTH :
                              dfc_reader_challenge_length(login.ins, login.key_length);
    if(login.challenge_length != length) return false;
    *random_length = length;
    uint8_t iv[16] = {0};
    if(is_ev2_login(login.ins))
        return dfc_crypto_aes_cbc(false, login.key, 16, iv, token, random, length);
    if(login.ins == DFC_CMD_AUTHENTICATE_LEGACY)
        return dfc_crypto_des_ecb(true, login.key, login.key_length, token, random);
    if(login.ins == DFC_CMD_AUTHENTICATE_AES) {
        memcpy(iv, login.challenge, 16);
        return dfc_crypto_aes_cbc(false, login.key, 16, iv, token, random, length);
    }
    memcpy(iv, login.challenge + length - 8, 8);
    return dfc_crypto_des_cbc(false, login.key, login.key_length, iv, token, random, length);
}

// The second frame of a login. From here the reader's own code can follow it.
static bool continue_login(const DfcCommand* command, const uint8_t* wire, size_t length) {
    Attempt* attempt = &attempts[0];
    uint8_t random[16];
    size_t random_length = 0;
    if(command->ins != DFC_CMD_ADDITIONAL_FRAME || !login.answered ||
       command->data_len != 2 * login.challenge_length ||
       !recover_challenge(command->data, random, &random_length))
        return false;
    DfcReaderStatus status;
    if(is_ev2_login(login.ins)) {
#if DFC_ENABLE_EV2_SECURE_MESSAGING
        const bool first = login.ins == DFC_CMD_AUTHENTICATE_EV2_FIRST;
        DfcReaderFraming framing;
        DfcCommand opening;
        if(!split_command(login.opening, login.opening_length, &framing, &opening)) return false;
        const bool capable = first && opening.data_len > 2;
        status = dfc_reader_authenticate_ev2_begin(
            &attempt->exchange,
            &attempt->session,
            login.framing,
            first,
            login.key_no,
            login.key,
            random,
            capable ? opening.data + 2 : NULL,
            capable ? opening.data_len - 2 : 0);
#else
        return false;
#endif
    } else {
        status = dfc_reader_authenticate_begin(
            &attempt->exchange,
            &attempt->session,
            login.framing,
            login.ins,
            login.key_no,
            login.key,
            login.key_length,
            random,
            random_length);
    }
    if(status != DfcReaderOk ||
       dfc_reader_step(
           &attempt->exchange,
           NULL,
           0,
           attempt->next,
           sizeof(attempt->next),
           &attempt->next_length) != DfcReaderPending ||
       attempt->next_length != login.opening_length ||
       memcmp(attempt->next, login.opening, login.opening_length) != 0)
        return false;
    uint8_t reply[sizeof(login.challenge) + 2];
    size_t reply_length;
    if(login.framing == DfcReaderFramingIso7816) {
        memcpy(reply, login.challenge, login.challenge_length);
        reply[login.challenge_length] = 0x91;
        reply[login.challenge_length + 1] = DFC_CMD_ADDITIONAL_FRAME;
        reply_length = login.challenge_length + 2;
    } else {
        reply[0] = DFC_CMD_ADDITIONAL_FRAME;
        memcpy(reply + 1, login.challenge, login.challenge_length);
        reply_length = login.challenge_length + 1;
    }
    attempt->live = dfc_reader_step(
                        &attempt->exchange,
                        reply,
                        reply_length,
                        attempt->next,
                        sizeof(attempt->next),
                        &attempt->next_length) == DfcReaderPending &&
                    attempt->next_length == length && memcmp(attempt->next, wire, length) == 0;
    return attempt->live;
}

#if DFC_ENABLE_PROXIMITY_CHECK
// Whether the card's answer to VerifyProximityCheck is a MAC under a key that it has.
static bool answers_with_mac(const DfcEmulator* emulator, const uint8_t* answer) {
    const uint8_t* keys[3] = {emulator->credential->picc_proximity_key, NULL, NULL};
    if(dfc_emulator_native_authentication_active(emulator) &&
       emulator->secure_messaging->cipher == DFC_CMD_AUTHENTICATE_AES)
        keys[1] = emulator->secure_messaging->session_key;
#if DFC_ENABLE_EV2_SECURE_MESSAGING
    if(emulator->ev2_session_active) keys[2] = emulator->ev2_session_mac_key;
#endif
    for(size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        uint8_t mac[DFC_WIRE_MAC_LENGTH];
        if(keys[i] &&
           dfc_reader_proximity_check_mac(
               keys[i],
               true,
               proximity.published,
               proximity.published_length,
               proximity.transcript,
               proximity.transcript_length,
               mac) &&
           memcmp(mac, answer, sizeof(mac)) == 0)
            return true;
    }
    return false;
}
#endif

// The challenge of a login is the card's random enciphered with a key the card holds.
static size_t login_random(
    DfcEmulator* emulator,
    const DfcCommand* command,
    const uint8_t* challenge,
    size_t length,
    uint8_t* random) {
    const bool ev2 = is_ev2_login(command->ins);
    if(command->data_len == 0 || (!ev2 && command->data_len != 1)) return 0;
    size_t key_length = 0;
    uint8_t factory[DFC_MAX_KEY_LEN];
    // Nobody can decipher the challenge of the maker's keys: it stands for the random.
    if(emulator->selected_application == DfcEmulatorSelectedApplicationPicc &&
       command->data[0] >= 1 && command->data[0] <= 4 && length == DFC_EV2_RANDOM_LENGTH) {
        memcpy(random, challenge, length);
        return length;
    }
    const uint8_t* key = dfc_emulator_command_auth_key(
        emulator, command->data[0], factory, sizeof(factory), &key_length);
    if(!key || key_length == 0) return 0;
    const bool aes = ev2 || command->ins == DFC_CMD_AUTHENTICATE_AES;
    const size_t expected = ev2 ? DFC_EV2_RANDOM_LENGTH :
                                  dfc_reader_challenge_length(command->ins, key_length);
    uint8_t iv[DFC_SM_MAX_CIPHER_BLOCK_SIZE] = {0};
    if(length != expected ||
       !(aes ? dfc_crypto_aes_cbc(false, key, DFC_AES_KEY_LENGTH, iv, challenge, random, length) :
               dfc_crypto_des_cbc(false, key, key_length, iv, challenge, random, length)))
        return 0;
    if(command->ins != DFC_CMD_AUTHENTICATE_EV2_FIRST) return length;
    // A login that goes no further does not show its transaction identifier.
    memset(random + length, 0xA5, DFC_EV2_TRANSACTION_IDENTIFIER_LENGTH);
    return length + DFC_EV2_TRANSACTION_IDENTIFIER_LENGTH;
}

void vector_reader_expect_rounds(const uint8_t* octets, size_t length) {
#if DFC_ENABLE_PROXIMITY_CHECK
    proximity.rounds_length = length <= sizeof(proximity.rounds) ? length : 0;
    memcpy(proximity.rounds, octets, proximity.rounds_length);
#else
    (void)octets;
    (void)length;
#endif
}

size_t vector_reader_implied_random(
    DfcEmulator* emulator,
    const uint8_t* wire,
    size_t length,
    const uint8_t* reply,
    size_t reply_length,
    uint8_t* random) {
    // GET CHALLENGE answers with the random itself.
    if(length == 5 && wire[0] == 0 && wire[1] == DFC_ISO7816_INS_GET_CHALLENGE) {
        const size_t challenge = wire[4];
        if(challenge > DFC_EV2_RANDOM_LENGTH || reply_length != challenge + 2 ||
           reply[challenge] != DFC_ISO7816_SW_OK_HI ||
           reply[challenge + 1] != DFC_ISO7816_SW_OK_LO)
            return 0;
        memcpy(random, reply, challenge);
        return challenge;
    }
#if DFC_ENABLE_VIRTUAL_CARD
    // A card that keeps to itself answers a name it does not have with random octets in the
    // place of a challenge and enciphered card data.
    static const uint8_t virtual_card[] = {0x6F, 0x22, 0x85, 0x20};
    const size_t name_length = length > 5 ? wire[4] : 0;
    if(emulator && length == name_length + 6 && name_length > 0 && wire[0] == 0 &&
       wire[1] == DFC_ISO7816_INS_SELECT && wire[2] == DFC_ISO7816_SELECT_BY_DF_NAME &&
       reply_length == sizeof(virtual_card) + 32 + 2 &&
       memcmp(reply, virtual_card, sizeof(virtual_card)) == 0) {
        const DfcCredential* card = emulator->credential;
        const bool known = card->virtual_card_configured &&
                           name_length == card->virtual_card_installation_id_len &&
                           memcmp(wire + 5, card->virtual_card_installation_id, name_length) == 0;
        if(known ||
           (name_length == sizeof(DFC_ISO_AID) && memcmp(wire + 5, DFC_ISO_AID, name_length) == 0))
            return 0;
        memcpy(random, reply + sizeof(virtual_card), 32);
        return 32;
    }
#endif
    DfcReaderFraming framing;
    DfcCommand command;
    if(!emulator || !split_command(wire, length, &framing, &command)) return 0;
    const bool wrapped = framing == DfcReaderFramingIso7816;
    if((is_ev2_login(command.ins) || command.ins == DFC_CMD_AUTHENTICATE_LEGACY ||
        command.ins == DFC_CMD_AUTHENTICATE_ISO || command.ins == DFC_CMD_AUTHENTICATE_AES) &&
       reply_length > 2 && reply[wrapped ? reply_length - 1 : 0] == DFC_CMD_ADDITIONAL_FRAME)
        return login_random(
            emulator,
            &command,
            reply + (wrapped ? 0 : 1),
            reply_length - (wrapped ? 2 : 1),
            random);
#if DFC_ENABLE_PROXIMITY_CHECK
    if(command.ins == DFC_CMD_PROXIMITY_CHECK) {
        const size_t round = command.data_len ? command.data[0] : 0;
        if(round == 0 || command.data_len != round + 1 ||
           reply_length != round + (wrapped ? 2u : 0u) ||
           2 * round > sizeof(proximity.transcript) - proximity.transcript_length)
            return 0;
        uint8_t* end = proximity.transcript + proximity.transcript_length;
        memcpy(end, reply, round);
        memcpy(end + round, command.data + 1, round);
        proximity.transcript_length += 2 * round;
        return 0;
    }
    if(command.ins != DFC_CMD_PREPARE_PROXIMITY_CHECK &&
       command.ins != DFC_CMD_VERIFY_PROXIMITY_CHECK)
        return 0;
    const size_t status_at = wrapped ? reply_length - 1 : 0;
    if(reply_length < (wrapped ? 2u : 1u) || reply[status_at] != DFC_STATUS_SPECIAL_SUCCESS)
        return 0;
    const uint8_t* data = reply + (wrapped ? 0 : 1);
    const size_t data_length = reply_length - (wrapped ? 2 : 1);
    if(command.ins == DFC_CMD_PREPARE_PROXIMITY_CHECK) {
        if(data_length > sizeof(proximity.published)) return 0;
        memcpy(proximity.published, data, data_length);
        proximity.published_length = data_length;
        proximity.transcript_length = 0;
        // Only the rounds show this random, and they are compared. A recording that shows
        // less than all of it could not give it, so what there is comes from the rounds. The
        // rest can be anything.
        memset(random, 0xA5, DFC_PROXIMITY_RANDOM_LENGTH);
        memcpy(random, proximity.rounds, proximity.rounds_length);
        return DFC_PROXIMITY_RANDOM_LENGTH;
    }
    // A card that refuses the check without saying so answers with random octets. A MAC
    // is never taken for those.
    if(data_length != DFC_WIRE_MAC_LENGTH ||
       proximity.transcript_length != DFC_PROXIMITY_TRANSCRIPT_MAX ||
       answers_with_mac(emulator, data))
        return 0;
    memcpy(random, data, data_length);
    return data_length;
#else
    return 0;
#endif
}

// Builds a recorded ISO 7816 file command again from what it asks for.
static bool rebuild_iso(const uint8_t* wire, size_t length, uint8_t* apdu, size_t* built) {
    if(length < 4) return false;
    const uint8_t ins = wire[1], p1 = wire[2], p2 = wire[3];
    const size_t lc = length > 5 ? wire[4] : 0;
    const uint8_t* data = wire + 5;
    const uint8_t le = length == 5 ? wire[4] : 0;
    const uint8_t short_id = (p1 & 0x80) ? p1 & 0x1F : 0;
    const uint16_t offset = (uint16_t)(short_id ? p2 : p1 << 8 | p2);
    switch(ins) {
    case DFC_ISO7816_INS_SELECT: {
        if(!lc || (length != 5 + lc && length != 6 + lc)) return false;
        const bool fci = length == 6 + lc;
        if(p1 == DFC_ISO7816_SELECT_BY_DF_NAME)
            return dfc_command_iso_select_name(data, lc, fci, apdu, FrameMaximum, built) ==
                   DfcCommandOk;
        return lc == 2 &&
               dfc_command_iso_select_file(
                   p1, (uint16_t)(data[0] << 8 | data[1]), fci, apdu, FrameMaximum, built) ==
                   DfcCommandOk;
    }
    case DFC_ISO7816_INS_READ_BINARY:
        return length == 5 &&
               dfc_command_iso_read_binary(short_id, offset, le, apdu, FrameMaximum, built) ==
                   DfcCommandOk;
    case DFC_ISO7816_INS_UPDATE_BINARY:
        return length == 5 + lc &&
               dfc_command_iso_update_binary(
                   short_id, offset, data, lc, apdu, FrameMaximum, built) == DfcCommandOk;
    case DFC_ISO7816_INS_READ_RECORD:
        return length == 5 && ((p2 & 7) == 4 || (p2 & 7) == 5) &&
               dfc_command_iso_read_records(
                   p1, p2 >> 3, (p2 & 7) == 5, le, apdu, FrameMaximum, built) == DfcCommandOk;
    case DFC_ISO7816_INS_APPEND_RECORD:
        return length == 5 + lc && p1 == 0 && (p2 & 7) == 0 &&
               dfc_reader_iso_append_record_apdu(p2 >> 3, data, lc, apdu, FrameMaximum, built) ==
                   DfcReaderOk;
    default:
        return false;
    }
}

#if DFC_ENABLE_ISO7816_AUTH
// One frame of an ISO login, held against the recorded one. False if this is not one.
static bool follow_iso_login(DfcEmulator* emulator, const uint8_t* wire, size_t length) {
    Attempt* attempt = &attempts[0];
    const uint8_t ins = wire[1];
    if(ins == DFC_ISO7816_INS_GET_CHALLENGE) {
        if(length != 5 || wire[4] > sizeof(iso_login.challenge)) return false;
        memcpy(iso_login.wire, wire, length);
        iso_login.wire_length = length;
        iso_login.stage = IsoLoginChallenge;
        return true;
    }
    if(ins == DFC_ISO7816_INS_INTERNAL_AUTHENTICATE) {
        const size_t half = iso_login.challenge_length;
        if(iso_login.stage != IsoLoginInternal || length != 6 + half || wire[4] != half ||
           attempt->next_length != length || memcmp(attempt->next, wire, 5) != 0 ||
           wire[length - 1] != attempt->next[length - 1])
            return false;
        // The recorded reader's second challenge only shows here.
        memcpy(attempt->exchange.auth_random_second, wire + 5, half);
        in_flight = attempt->live = true;
        return true;
    }
    if(ins != DFC_ISO7816_INS_EXTERNAL_AUTHENTICATE || iso_login.stage != IsoLoginChallenge ||
       length < 5 || wire[4] != 2 * iso_login.challenge_length || length != 5 + (size_t)wire[4])
        return false;
    const uint8_t algorithm = wire[2], reference = wire[3];
    DfcApplication* application = dfc_emulator_current_app(emulator);
    const uint8_t* key = dfc_credential_key_const(
        emulator->credential, application, reference & DFC_ISO7816_AUTH_KEY_NUMBER_MASK);
    // With algorithm 00 the card goes by the application's kind of key.
    const bool context = algorithm == DFC_ISO7816_AUTH_ALGORITHM_CONTEXT && application;
    const bool aes = algorithm == DFC_ISO7816_AUTH_ALGORITHM_AES ||
                     (context && application->auth_command == DFC_CMD_AUTHENTICATE_AES);
    const size_t key_length = algorithm == DFC_ISO7816_AUTH_ALGORITHM_3TDEA ||
                                      (context && application->key_len == DFC_MAX_KEY_LEN) ?
                                  DFC_MAX_KEY_LEN :
                                  DFC_AES_KEY_LENGTH;
    uint8_t iv[DFC_AES_KEY_LENGTH] = {0};
    uint8_t clear[2 * DFC_ISO7816_AUTH_CHALLENGE_LONG];
    if(!key ||
       !(aes ? dfc_crypto_aes_cbc(false, key, DFC_AES_KEY_LENGTH, iv, wire + 5, clear, wire[4]) :
               dfc_crypto_des_cbc(false, key, key_length, iv, wire + 5, clear, wire[4])))
        return false;
    take_session(&attempt->session, emulator);
    uint8_t second[DFC_ISO7816_AUTH_CHALLENGE_LONG] = {0};
    if(dfc_reader_authenticate_iso7816_begin(
           &attempt->exchange,
           &attempt->session,
           reference,
           key,
           key_length,
           algorithm,
           clear,
           second,
           iso_login.challenge_length) != DfcReaderOk ||
       dfc_reader_step(
           &attempt->exchange,
           NULL,
           0,
           attempt->next,
           sizeof(attempt->next),
           &attempt->next_length) != DfcReaderPending ||
       attempt->next_length != iso_login.wire_length ||
       memcmp(attempt->next, iso_login.wire, iso_login.wire_length) != 0)
        return false;
    uint8_t reply[DFC_ISO7816_AUTH_CHALLENGE_LONG + 2];
    memcpy(reply, iso_login.challenge, iso_login.challenge_length);
    reply[iso_login.challenge_length] = DFC_ISO7816_SW_OK_HI;
    reply[iso_login.challenge_length + 1] = DFC_ISO7816_SW_OK_LO;
    if(dfc_reader_step(
           &attempt->exchange,
           reply,
           iso_login.challenge_length + 2,
           attempt->next,
           sizeof(attempt->next),
           &attempt->next_length) != DfcReaderPending ||
       attempt->next_length != length || memcmp(attempt->next, wire, length) != 0)
        return false;
    iso_login.stage = IsoLoginExternal;
    return true;
}

static void follow_iso_login_reply(const uint8_t* reply, size_t length, const char** reason) {
    Attempt* attempt = &attempts[0];
    const bool ok = length >= 2 && reply[length - 2] == DFC_ISO7816_SW_OK_HI &&
                    reply[length - 1] == DFC_ISO7816_SW_OK_LO;
    if(iso_login.stage == IsoLoginChallenge) {
        iso_login.challenge_length = iso_login.wire[4];
        if(!ok || length != iso_login.challenge_length + 2)
            iso_login.stage = IsoLoginNone;
        else
            memcpy(iso_login.challenge, reply, iso_login.challenge_length);
        return;
    }
    const DfcReaderStatus status = dfc_reader_step(
        &attempt->exchange,
        reply,
        length,
        attempt->next,
        sizeof(attempt->next),
        &attempt->next_length);
    if(iso_login.stage == IsoLoginExternal && status == DfcReaderPending) {
        iso_login.stage = IsoLoginInternal;
        return;
    }
    if(status == DfcReaderOk)
        totals.logins++;
    else if(ok)
        *reason = "the reader does not accept the card's ISO login";
    iso_login.stage = IsoLoginNone;
}
#endif

static void follow_iso(DfcEmulator* emulator, const uint8_t* wire, size_t length) {
    in_flight = false;
    login.active = false;
    iso_command = false;
#if DFC_ENABLE_ISO7816_AUTH
    if(length >= 4 && (wire[1] == DFC_ISO7816_INS_GET_CHALLENGE ||
                       wire[1] == DFC_ISO7816_INS_EXTERNAL_AUTHENTICATE ||
                       wire[1] == DFC_ISO7816_INS_INTERNAL_AUTHENTICATE)) {
        if(!follow_iso_login(emulator, wire, length)) {
            iso_login.stage = IsoLoginNone;
            totals.not_followed++;
        }
        transaction_reset(&open_transaction);
        return;
    }
#endif
    iso_login.stage = IsoLoginNone;
    uint8_t apdu[FrameMaximum];
    size_t built = 0;
    if(rebuild_iso(wire, length, apdu, &built) && built == length &&
       memcmp(apdu, wire, length) == 0) {
        static const uint8_t modes[] = {DFC_COMM_MAC, DFC_COMM_PLAIN};
        for(size_t i = 0; i < AttemptCount; i++) {
            Attempt* attempt = &attempts[i];
            attempt->live = false;
            if(i >= sizeof(modes)) continue;
            attempt->command = (DfcCommand){0};
            take_session(&attempt->session, emulator);
            was_secured = attempt->session.auth_mode != DFC_READER_AUTH_NONE;
            const DfcReaderOptions options = {.comm_mode = modes[i]};
            attempt->live = dfc_reader_iso_exchange_begin(
                                &attempt->exchange, &attempt->session, apdu, built, &options) ==
                                DfcReaderOk &&
                            dfc_reader_step(
                                &attempt->exchange,
                                NULL,
                                0,
                                attempt->next,
                                sizeof(attempt->next),
                                &attempt->next_length) == DfcReaderPending;
            in_flight = in_flight || attempt->live;
        }
        iso_command = in_flight;
    }
    if(!in_flight) {
        totals.not_followed++;
        open_transaction.incomplete = true;
    }
}

void vector_reader_command(DfcEmulator* emulator, const uint8_t* wire, size_t length) {
    DfcReaderFraming framing;
    DfcCommand command;
    if(length >= 4 && wire[0] == DFC_ISO7816_CLA_STANDARD) {
        follow_iso(emulator, wire, length);
        return;
    }
    iso_login.stage = IsoLoginNone;
    iso_command = false;
    if(!split_command(wire, length, &framing, &command)) {
        totals.not_followed++;
        vector_reader_interrupt();
        return;
    }
    if(login.active) {
        if(login.answered && continue_login(&command, wire, length)) return;
        login.active = false;
        in_flight = false;
    }
    if(in_flight) {
        // The reader is part of the way through an answer or a login.
        in_flight = false;
        for(size_t i = 0; i < AttemptCount; i++) {
            Attempt* attempt = &attempts[i];
            attempt->live = attempt->live && attempt->next_length == length &&
                            memcmp(attempt->next, wire, length) == 0;
            in_flight = in_flight || attempt->live;
        }
        if(in_flight) return;
    }
    if(command.ins == DFC_CMD_ADDITIONAL_FRAME) {
        // The rest of a command that the recorded reader split in its own way.
        totals.not_followed++;
        open_transaction.incomplete = true;
        return;
    }
    if(is_login(command.ins)) {
        begin_login(emulator, framing, &command, wire, length);
        if(!login.active) vector_reader_interrupt();
        transaction_reset(&open_transaction);
        return;
    }
    for(size_t i = 0; i < AttemptCount; i++) {
        Attempt* attempt = &attempts[i];
        attempt->command = command;
        take_session(&attempt->session, emulator);
        was_secured = attempt->session.auth_mode != DFC_READER_AUTH_NONE;
        const DfcReaderOptions options = {.comm_mode = attempt_modes[i]};
        attempt->live =
            open_command(&attempt->session, attempt_modes[i], &attempt->command) &&
            dfc_reader_exchange_begin(
                &attempt->exchange, &attempt->session, framing, &attempt->command, &options) ==
                DfcReaderOk &&
            dfc_reader_step(
                &attempt->exchange,
                NULL,
                0,
                attempt->next,
                sizeof(attempt->next),
                &attempt->next_length) == DfcReaderPending &&
            attempt->next_length == length && memcmp(attempt->next, wire, length) == 0;
        in_flight = in_flight || attempt->live;
    }
    if(!in_flight) {
        totals.not_followed++;
        open_transaction.incomplete = true;
    }
}

#if DFC_ENABLE_SDM
static bool check_sdm_message(
    const DfcEmulator* emulator,
    const DfcApplication* application,
    const DfcFile* file,
    const uint8_t* message,
    size_t length) {
    const DfcSdmSettings* sdm = &file->state.data.sdm;
    const DfcSdmFlag needed = DfcSdmFlagEnabled | DfcSdmFlagMacInputOffset | DfcSdmFlagMacOffset;
    if((sdm->flags & needed) != needed || sdm->mac_offset + 2 * DFC_WIRE_MAC_LENGTH > length)
        return true;
    const uint8_t* meta_key =
        dfc_credential_key_const(emulator->credential, application, sdm->access_rights >> 12);
    const uint8_t* file_key = dfc_credential_key_const(
        emulator->credential, application, (sdm->access_rights >> 8) & 0xF);
    if(!file_key) return true;
    const size_t uid_length = emulator->credential->uid_len;
    DfcSdmVerifyConfig config = {
        .mac_input_offset = sdm->mac_input_offset,
        .mac_offset = sdm->mac_offset,
    };
    if((sdm->flags & DfcSdmFlagPiccDataOffset) != 0) {
        config.encrypted_picc_data = (DfcSdmVerifyField){true, sdm->picc_data_offset};
        config.encrypted_picc_data_length = uid_length == 7 ? 32 : 64;
    }
    if((sdm->flags & DfcSdmFlagUidOffset) != 0) {
        config.plain_uid = (DfcSdmVerifyField){true, sdm->uid_offset};
        config.plain_uid_length = uid_length;
    }
    if((sdm->flags & DfcSdmFlagCounterOffset) != 0)
        config.plain_read_counter = (DfcSdmVerifyField){true, sdm->counter_offset};
    if((sdm->flags & DfcSdmFlagEncryptedFile) != 0) {
        config.encrypted_file_data = (DfcSdmVerifyField){true, sdm->encrypted_file_offset};
        config.encrypted_file_data_length = sdm->encrypted_file_length;
    }
    uint8_t clear[DFC_COMMAND_MAX_DATA], altered[DFC_READER_MAX_RESPONSE];
    size_t required = 0;
    DfcSdmVerifyResult result;
    if(dfc_sdm_verify_ascii(
           message, length, &config, meta_key, file_key, clear, sizeof(clear), &required, &result) !=
           DfcSdmVerifyOk ||
       (result.has_uid && (result.uid_length != uid_length ||
                           memcmp(result.uid, emulator->credential->uid, uid_length) != 0)) ||
       (result.has_read_counter && result.read_counter != file->state.data.sdm_read_counter))
        return false;
    totals.sdm_messages++;
    memcpy(altered, message, length);
    altered[sdm->mac_offset] = altered[sdm->mac_offset] == '0' ? '1' : '0';
    if(dfc_sdm_verify_ascii(
           altered, length, &config, meta_key, file_key, clear, sizeof(clear), &required, &result) !=
       DfcSdmVerifyAuthenticationFailed)
        return false;
    totals.refused++;
    return true;
}
#endif

#if DFC_ENABLE_TRANSACTION_MAC
static uint32_t read_le(const uint8_t* data, size_t length) {
    uint32_t value = 0;
    while(length--)
        value = value << 8 | data[length];
    return value;
}

static void add_operation(
    const DfcCommand* command,
    const DfcFile* file,
    const uint8_t* reply,
    size_t length) {
    Transaction* transaction = &open_transaction;
    if(transaction->count == OperationMaximum) {
        transaction->incomplete = true;
        return;
    }
    Operation operation = {.ins = command->ins, .file = command->data[0]};
    const uint8_t* data = reply;
    switch(command->ins) {
    case DFC_CMD_UPDATE_RECORD:
    case DFC_CMD_UPDATE_RECORD_ISO:
        operation.record = read_le(command->data + 1, 3);
        operation.offset = read_le(command->data + 4, 3);
        operation.length = read_le(command->data + 7, 3);
        data = command->data + DfcEv2UpdateRecordHeaderLength;
        length = command->data_len - DfcEv2UpdateRecordHeaderLength;
        break;
    case DFC_CMD_WRITE_DATA:
    case DFC_CMD_WRITE_DATA_ISO:
    case DFC_CMD_WRITE_RECORD:
    case DFC_CMD_WRITE_RECORD_ISO:
        data = command->data + DfcEv2FileHeaderLength;
        length = command->data_len - DfcEv2FileHeaderLength;
        // fall through
    case DFC_CMD_READ_DATA:
    case DFC_CMD_READ_DATA_ISO:
    case DFC_CMD_READ_RECORDS:
    case DFC_CMD_READ_RECORDS_ISO:
        operation.offset = read_le(command->data + 1, 3);
        operation.length = read_le(command->data + 4, 3);
        // "All" enters the MAC as the number of octets, or of records.
        if(operation.length == 0) {
            const bool records = command->ins == DFC_CMD_READ_RECORDS ||
                                 command->ins == DFC_CMD_READ_RECORDS_ISO;
            const uint32_t size = records && file ? file->state.record.size : 1;
            operation.length = (uint32_t)length / (size ? size : 1);
        }
        break;
    case DFC_CMD_CREDIT:
    case DFC_CMD_DEBIT:
    case DFC_CMD_LIMITED_CREDIT:
        data = command->data + 1;
        length = command->data_len - 1;
        break;
    case DFC_CMD_COMMIT_READER_ID:
        data = NULL;
        length = 0;
        break;
    case DFC_CMD_GET_VALUE:
        break;
    case DFC_CMD_CLEAR_RECORD_FILE:
        length = 0;
        break;
    default:
        return;
    }
    if(length > sizeof(transaction->data) - transaction->data_length ||
       2 * DFC_TRANSACTION_READER_ID_LENGTH >
           sizeof(transaction->data) - transaction->data_length) {
        transaction->incomplete = true;
        return;
    }
    operation.data = transaction->data_length;
    if(length) memcpy(transaction->data + transaction->data_length, data, length);
    operation.data_length = length;
    transaction->data_length += length;
    transaction->operations[transaction->count++] = operation;
}

static bool check_transaction_mac(
    const DfcEmulator* emulator,
    const DfcFile* file,
    const Transaction* transaction,
    const uint8_t* receipt) {
    static uint8_t input[2 * OperationDataMaximum];
    DfcTransactionMacVerifier verifier;
    bool good = false, altered = true;
    if(dfc_transaction_mac_verifier_init(
           &verifier,
           input,
           sizeof(input),
           file->state.transaction_mac.key,
           emulator->credential->uid,
           emulator->credential->uid_len,
           read_le(receipt, 4)) != DfcTransactionMacOk)
        return false;
    for(size_t i = 0; i < transaction->count; i++) {
        const Operation* operation = &transaction->operations[i];
        const uint8_t* data = transaction->data + operation->data;
        DfcTransactionMacStatus status;
        switch(operation->ins) {
        case DFC_CMD_UPDATE_RECORD:
        case DFC_CMD_UPDATE_RECORD_ISO:
            status = dfc_transaction_mac_add_record_update(
                &verifier,
                operation->ins,
                operation->file,
                operation->record,
                operation->offset,
                operation->length,
                data,
                operation->data_length);
            break;
        case DFC_CMD_CREDIT:
        case DFC_CMD_DEBIT:
        case DFC_CMD_LIMITED_CREDIT:
        case DFC_CMD_GET_VALUE:
            status = dfc_transaction_mac_add_value(
                &verifier, operation->ins, operation->file, read_le(data, 4));
            break;
        case DFC_CMD_CLEAR_RECORD_FILE:
            status = dfc_transaction_mac_add_clear_record(&verifier, operation->file);
            break;
        case DFC_CMD_COMMIT_READER_ID:
            status = dfc_transaction_mac_add_reader_id(
                &verifier,
                data,
                operation->data_length > DFC_TRANSACTION_READER_ID_LENGTH ?
                    data + DFC_TRANSACTION_READER_ID_LENGTH :
                    NULL);
            break;
        default:
            status = dfc_transaction_mac_add_data(
                &verifier,
                operation->ins,
                operation->file,
                operation->offset,
                operation->length,
                data,
                operation->data_length);
        }
        if(status != DfcTransactionMacOk) {
            dfc_transaction_mac_verifier_clear(&verifier);
            return false;
        }
    }
    uint8_t mac[DFC_WIRE_MAC_LENGTH];
    memcpy(mac, receipt + 4, sizeof(mac));
    bool ok = dfc_transaction_mac_verify(&verifier, mac, &good) == DfcTransactionMacOk && good;
    mac[0] ^= 1;
    ok = ok && dfc_transaction_mac_verify(&verifier, mac, &altered) == DfcTransactionMacOk &&
         !altered;
    dfc_transaction_mac_verifier_clear(&verifier);
    if(ok) {
        totals.transaction_macs++;
        totals.refused++;
    }
    return ok;
}
#endif

// What a finished command says beyond its own reply.
static bool check_contents(
    DfcEmulator* emulator,
    const DfcCommand* command,
    const uint8_t* data,
    size_t length,
    const char** reason) {
    (void)command;
    (void)data;
    (void)length;
    (void)reason;
    DfcApplication* application = dfc_emulator_current_app(emulator);
    if(emulator->selected_application != DfcEmulatorSelectedApplicationApp || !application ||
       emulator->selected_secondary_application) {
        open_transaction.incomplete = true;
        return true;
    }
#if DFC_ENABLE_SDM || DFC_ENABLE_TRANSACTION_MAC
    const bool read = command->ins == DFC_CMD_READ_DATA || command->ins == DFC_CMD_READ_DATA_ISO ||
                      command->ins == DFC_CMD_READ_RECORDS ||
                      command->ins == DFC_CMD_READ_RECORDS_ISO;
    const DfcFile* file = NULL;
    for(size_t i = 0; read && i < emulator->credential->num_files; i++) {
        const DfcFile* candidate = &emulator->credential->files[i];
        if(candidate->number == command->data[0] &&
           &emulator->credential->apps[candidate->app_index] == application)
            file = candidate;
    }
#endif
#if DFC_ENABLE_SDM
    if(file && !was_secured && dfc_file_type_is_data(file->type) &&
       command->data_len == DfcEv2FileHeaderLength &&
       memcmp(command->data + 1, "\0\0\0", 3) == 0 &&
       !check_sdm_message(emulator, application, file, data, length)) {
        *reason = "the reader does not accept the card's SDM message";
        return false;
    }
#endif
#if DFC_ENABLE_TRANSACTION_MAC
    const DfcFile* mac_file = dfc_credential_find_transaction_mac_file(
        emulator->credential, (size_t)(application - emulator->credential->apps));
    const uint8_t* receipt = NULL;
    const Transaction* transaction = &committed;
    if(command->ins == DFC_CMD_COMMIT_TRANSACTION) {
        committed = open_transaction;
        transaction_reset(&open_transaction);
        if(length == 4 + DFC_WIRE_MAC_LENGTH) receipt = data;
    } else if(command->ins == DFC_CMD_ABORT_TRANSACTION) {
        transaction_reset(&open_transaction);
    } else if(mac_file && file == mac_file) {
        if(length == 4 + DFC_WIRE_MAC_LENGTH) receipt = data;
    } else if(mac_file) {
        const size_t before = open_transaction.count;
        add_operation(command, file, data, length);
        if(command->ins == DFC_CMD_COMMIT_READER_ID && open_transaction.count > before) {
            Operation* operation = &open_transaction.operations[before];
            uint8_t* end = open_transaction.data + open_transaction.data_length;
            memcpy(end, command->data, DFC_TRANSACTION_READER_ID_LENGTH);
            memcpy(end + DFC_TRANSACTION_READER_ID_LENGTH, data, length);
            operation->data_length = DFC_TRANSACTION_READER_ID_LENGTH + length;
            open_transaction.data_length += operation->data_length;
        }
    }
    if(mac_file && receipt && !transaction->incomplete && transaction->count > 0 &&
       !check_transaction_mac(emulator, mac_file, transaction, receipt)) {
        *reason = "the reader does not accept the card's transaction MAC";
        return false;
    }
#endif
    return true;
}

// The same reply with one bit changed must not pass.
static bool refuses_altered(const Attempt* attempt, const uint8_t* reply, size_t length) {
    static Attempt copy;
    uint8_t altered[DFC_READER_MAX_RESPONSE], next[FrameMaximum];
    size_t next_length;
    if(length > sizeof(altered)) return true;
    copy = *attempt;
    copy.exchange.session = &copy.session;
    memcpy(altered, reply, length);
    altered[attempt->next[0] == DFC_ISO7816_CLA_WRAPPER ? 0 : 1] ^= 1;
    return dfc_reader_step(&copy.exchange, altered, length, next, sizeof(next), &next_length) !=
           DfcReaderOk;
}

// The message of an SDM file read with ISO 7816 commands.
static void check_iso_contents(
    const DfcEmulator* emulator,
    const Attempt* attempt,
    const uint8_t* data,
    size_t length,
    const char** reason) {
#if DFC_ENABLE_SDM
    const uint8_t* apdu = attempt->exchange.frame;
    const DfcApplication* application = dfc_emulator_current_app((DfcEmulator*)emulator);
    if(attempt->exchange.ins == DFC_ISO7816_INS_SELECT) {
        iso_file = apdu[2] != DFC_ISO7816_SELECT_BY_DF_NAME && attempt->exchange.frame_len >= 7 ?
                       apdu[5] << 8 | apdu[6] :
                       -1;
        return;
    }
    if(attempt->exchange.ins != DFC_ISO7816_INS_READ_BINARY || apdu[3] != 0 || !application ||
       attempt->session.auth_mode != DFC_READER_AUTH_NONE)
        return;
    for(size_t i = 0; i < emulator->credential->num_files; i++) {
        const DfcFile* file = &emulator->credential->files[i];
        if(&emulator->credential->apps[file->app_index] != application || !file->has_iso_file_id ||
           !dfc_file_type_is_data(file->type))
            continue;
        const bool named = (apdu[2] & 0x80) ? (file->iso_file_id & 0x1F) == (apdu[2] & 0x1F) :
                                              apdu[2] == 0 && file->iso_file_id == iso_file;
        if(named && !check_sdm_message(emulator, application, file, data, length))
            *reason = "the reader does not accept the card's SDM message";
    }
#else
    (void)emulator;
    (void)attempt;
    (void)data;
    (void)length;
    (void)reason;
#endif
}

// The reader's half of the answer to an ISO file command. It has to know what the
// command did to the login, whether or not the card carried it out.
static bool follow_iso_reply(
    DfcEmulator* emulator,
    const uint8_t* reply,
    size_t length,
    const char** reason) {
    in_flight = false;
    iso_command = false;
    for(size_t i = 0; i < AttemptCount; i++) {
        Attempt* attempt = &attempts[i];
        if(!attempt->live) continue;
        static Attempt before;
        before = *attempt;
        const DfcReaderStatus status = dfc_reader_step(
            &attempt->exchange,
            reply,
            length,
            attempt->next,
            sizeof(attempt->next),
            &attempt->next_length);
        attempt->live = false;
        // An application whose DF name is the well-known PICC name answers 9000 just like
        // PICC itself, so the wire gives the reader no way to tell them apart.
        if(status == DfcReaderOk && before.exchange.ins == DFC_ISO7816_INS_SELECT &&
           before.exchange.frame[2] == DFC_ISO7816_SELECT_BY_DF_NAME &&
           before.exchange.frame_len >= 5 + sizeof(DFC_ISO_AID) &&
           before.exchange.frame[4] == sizeof(DFC_ISO_AID) &&
           memcmp(before.exchange.frame + 5, DFC_ISO_AID, sizeof(DFC_ISO_AID)) == 0 &&
           emulator->selected_application == DfcEmulatorSelectedApplicationApp) {
            const DfcApplication* app = dfc_emulator_current_app(emulator);
            if(app && app->iso_aid_len == sizeof(DFC_ISO_AID) &&
               memcmp(app->iso_aid, DFC_ISO_AID, sizeof(DFC_ISO_AID)) == 0)
                attempt->session.selected_application_is_picc = false;
        }
        if((status != DfcReaderOk && status != DfcReaderCardError) ||
           !sessions_agree(&attempt->session, emulator))
            continue;
        totals.followed++;
        if(was_secured) totals.secured++;
        for(size_t other = 0; other < AttemptCount; other++)
            attempts[other].live = false;
        if(status != DfcReaderOk) return true;
        const uint8_t ins = before.exchange.ins;
        size_t data_length = 0;
        const uint8_t* data = dfc_reader_result_data(&attempt->exchange, &data_length);
        const bool macked =
            attempt->session.auth_mode != DFC_READER_AUTH_NONE && data_length &&
            (ins == DFC_ISO7816_INS_READ_BINARY || ins == DFC_ISO7816_INS_READ_RECORD) &&
            (attempt->session.auth_mode != DFC_CMD_AUTHENTICATE_LEGACY ||
             before.exchange.comm_mode == DFC_COMM_MAC);
        if(macked) {
            if(!refuses_altered(&before, reply, length)) {
                *reason = "the reader accepts the card's ISO reply with a bit changed";
                return false;
            }
            totals.refused++;
        }
        check_iso_contents(emulator, &before, data, data_length, reason);
        return *reason == NULL;
    }
    totals.not_followed++;
    *reason = "the reader does not follow the card through an ISO command";
    return false;
}

// Two random octets of a native proximity round can look like a status.
static bool awaits_proximity_round(void) {
    for(size_t i = 0; i < AttemptCount; i++)
        if(attempts[i].live) return attempts[i].command.ins == DFC_CMD_PROXIMITY_CHECK;
    return false;
}

static bool attempts_wrapped(void) {
    for(size_t i = 0; i < AttemptCount; i++)
        if(attempts[i].live) return attempts[i].exchange.framing == DfcReaderFramingIso7816;
    return false;
}

bool vector_reader_reply(
    DfcEmulator* emulator,
    const uint8_t* reply,
    size_t length,
    const char** reason) {
#if DFC_ENABLE_ISO7816_AUTH
    if(iso_login.stage == IsoLoginChallenge || iso_login.stage == IsoLoginExternal ||
       (iso_login.stage == IsoLoginInternal && in_flight)) {
        const char* why = NULL;
        in_flight = false;
        follow_iso_login_reply(reply, length, &why);
        if(why) *reason = why;
        return why == NULL;
    }
#endif
    if(iso_command) return follow_iso_reply(emulator, reply, length, reason);
    if(login.active && !login.answered) {
        const bool native = login.framing == DfcReaderFramingNative;
        const size_t overhead = native ? 1 : 2;
        login.active = length > overhead && length - overhead <= sizeof(login.challenge) &&
                       reply[native ? 0 : length - 1] == DFC_CMD_ADDITIONAL_FRAME;
        if(!login.active) return true;
        login.challenge_length = length - overhead;
        memcpy(login.challenge, reply + (native ? 1 : 0), login.challenge_length);
        login.answered = true;
        return true;
    }
    if(!in_flight && !login.active) return true;
    if(attempts_wrapped() ? length < 2 || reply[length - 2] != 0x91 :
                            length == 2 && reply[0] >= 0x60 && !awaits_proximity_round()) {
        // An EV1 keeps to the framing of the first command, whatever follows.
        vector_reader_interrupt();
        return true;
    }

    const bool logging_in = login.active;
    bool pending = false, accepted = false, refused = false, too_long = false;
    login.active = false;
    in_flight = false;
    for(size_t i = 0; i < AttemptCount && !accepted; i++) {
        Attempt* attempt = &attempts[i];
        if(!attempt->live) continue;
        // A legacy session protects what is read from a file and nothing else.
        const DfcEv2CommandMetadata metadata = dfc_ev2_command_metadata(attempt->command.ins);
        const bool authenticated = attempt->session.auth_mode != DFC_READER_AUTH_NONE &&
                                   attempt_modes[i] != DFC_COMM_PLAIN && length > 2 &&
                                   (attempt->session.auth_mode != DFC_CMD_AUTHENTICATE_LEGACY ||
                                    dfc_ev2_command_has(&metadata, DfcEv2CommandFileRead));
        static Attempt before;
        if(authenticated) before = *attempt;
        too_long = too_long || attempt->exchange.data_len + length > DFC_READER_MAX_RESPONSE;
        const DfcReaderStatus status = dfc_reader_step(
            &attempt->exchange,
            reply,
            length,
            attempt->next,
            sizeof(attempt->next),
            &attempt->next_length);
        attempt->live = status == DfcReaderPending;
        pending = pending || attempt->live;
        if(status == DfcReaderCardError && sessions_agree(&attempt->session, emulator))
            refused = true;
        if(status != DfcReaderOk || !sessions_agree(&attempt->session, emulator)) continue;
        accepted = true;
        if(logging_in) {
            totals.logins++;
            break;
        }
        totals.followed++;
        if(was_secured) totals.secured++;
        size_t data_length = 0;
        const uint8_t* data = dfc_reader_result_data(&attempt->exchange, &data_length);
        const size_t min_protected = attempt->next[0] == DFC_ISO7816_CLA_WRAPPER ? 2u : 1u;
        if(authenticated && !attempt->exchange.special_success && length > min_protected &&
           attempt->session.auth_mode != DFC_READER_AUTH_NONE) {
            if(!refuses_altered(&before, reply, length)) {
                *reason = "the reader accepts the card's reply with a bit changed";
                return false;
            }
            totals.refused++;
        }
        if(attempt->command.ins == DFC_CMD_SELECT_APPLICATION) {
            transaction_reset(&open_transaction);
            committed.incomplete = true;
        } else if(!check_contents(emulator, &attempt->command, data, data_length, reason)) {
            return false;
        }
    }
    if(accepted) {
        for(size_t i = 0; i < AttemptCount; i++)
            attempts[i].live = false;
        return true;
    }
    if(pending) {
        in_flight = true;
        return true;
    }
    open_transaction.incomplete = true;
    if(too_long) {
        totals.not_followed++;
        return true;
    }
    if(refused) {
        totals.followed++;
        return true;
    }
    *reason = logging_in ? "the reader does not accept the card's login" :
                           "the reader does not accept the card's reply";
    return false;
}

#else

void vector_reader_begin(void) {
}

void vector_reader_activate(void) {
}

void vector_reader_interrupt(void) {
}

void vector_reader_expect_rounds(const uint8_t* octets, size_t length) {
    (void)octets;
    (void)length;
}

size_t vector_reader_implied_random(
    DfcEmulator* emulator,
    const uint8_t* command,
    size_t command_length,
    const uint8_t* reply,
    size_t reply_length,
    uint8_t* random) {
    (void)emulator;
    (void)command;
    (void)command_length;
    (void)reply;
    (void)reply_length;
    (void)random;
    return 0;
}

void vector_reader_command(DfcEmulator* emulator, const uint8_t* command, size_t length) {
    (void)emulator;
    (void)command;
    (void)length;
}

bool vector_reader_reply(
    DfcEmulator* emulator,
    const uint8_t* reply,
    size_t length,
    const char** reason) {
    (void)emulator;
    (void)reply;
    (void)length;
    (void)reason;
    return true;
}

VectorReaderTotals vector_reader_totals(void) {
    return (VectorReaderTotals){0};
}

#endif
