/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The card half of the loopback interface. Everything here goes through the
 * card's public API, so that the protocol has one implementation.
 */
#include "dfc_loopback_card.h"

#if DFC_ENABLE_LOOPBACK && DFC_ENABLE_EMULATOR

#include <stdlib.h>
#include <string.h>

#include "dfc_base.h"
#include "dfc_file.h"
#include "dfc_port.h"
#if DFC_ENABLE_DESFIRE_EMULATOR
#include "dfc_der.h"
#endif

struct DfcLoopbackCard {
    bool field;
#if DFC_ENABLE_DESFIRE_EMULATOR
    // NULL for any other card.
    DfcVirtualPiccSession* session;
    bool owns_session;
#endif
#if DFC_ENABLE_MIFARE_EMULATOR
    DfcMifare* mifare;
    DfcMifareFile* file;
    // Set when the card was opened here: then it, its file and `octets` are ours.
    DfcMifare* own_mifare;
    uint8_t* octets;
    size_t octets_length;
    DfcMifareFile own_file;
    // What the card encoded to when it was opened or saved, to see changes.
    size_t saved_length;
    uint32_t saved_crc;
#endif
};

// ------------------------------------------------------------------- random ---

static struct {
    uint8_t data[DFC_LOOPBACK_RANDOM_MAX];
    size_t length;
    size_t offset;
    bool scripted;
    bool failed; // A draw of the running operation found the queue short
} script;

bool dfc_loopback_random_take(uint8_t* buffer, size_t length, bool* ok) {
    if(!script.scripted) return false;
    *ok = length <= script.length - script.offset;
    if(*ok) {
        memcpy(buffer, script.data + script.offset, length);
        script.offset += length;
    } else {
        script.failed = true;
    }
    return true;
}

bool dfc_loopback_random_failed(void) {
    return script.failed;
}

static DfcLoopbackStatus
    card_random(void* card, const uint8_t* data, size_t length, bool scripted) {
    (void)card;
    if(!data) {
        dfc_secure_wipe(&script, sizeof(script));
        script.scripted = scripted;
        return DfcLoopbackOk;
    }
    size_t left = script.length - script.offset;
    if(length > sizeof(script.data) - left) return DfcLoopbackLength;
    memmove(script.data, script.data + script.offset, left);
    memcpy(script.data + left, data, length);
    script.offset = 0;
    script.length = left + length;
    script.scripted = true;
    return DfcLoopbackOk;
}

// ------------------------------------------------------------------ MIFARE ---

#if DFC_ENABLE_MIFARE_EMULATOR

static const char* mifare_type_name(uint8_t card_type) {
    switch(card_type) {
    case DfcCardMini:
        return "mini";
    case DfcCardClassic1K:
        return "classic-1k";
    case DfcCardClassic4K:
        return "classic-4k";
    case DfcCardUltralight:
        return "ultralight";
    case DfcCardUltralightC:
        return "ultralight-c";
    case DfcCardUltralightEv1:
        return "ultralight-ev1";
    case DfcCardUltralightAes:
        return "ultralight-aes";
    case DfcCardPlus:
        return "plus";
    case DfcCardGen4:
        return "gen4";
    default:
        return "unknown";
    }
}

static DfcLoopbackStatus
    mifare_encode(const DfcLoopbackCard* card, uint8_t* out, size_t capacity, size_t* length) {
#if DFC_ENABLE_MIFARE_FILES && DFC_ENABLE_DER_ENCODER
    DfcMifareFile file = *card->file;
    dfc_mifare_file_sync(&file, card->mifare);
    DfcModelStatus status = dfc_mifare_der_encode(&file, out, capacity, length);
    return status == DfcModelOk       ? DfcLoopbackOk :
           status == DfcModelCapacity ? DfcLoopbackLength :
                                        DfcLoopbackFormat;
#else
    (void)card;
    (void)out;
    (void)capacity;
    (void)length;
    return DfcLoopbackUnsupported;
#endif
}

// Length and checksum of the card as it would be saved now.
static bool mifare_fingerprint(const DfcLoopbackCard* card, size_t* length, uint32_t* crc) {
    if(mifare_encode(card, NULL, 0, length) != DfcLoopbackOk) return false;
    uint8_t* encoded = malloc(*length);
    if(!encoded) return false;
    bool done = mifare_encode(card, encoded, *length, length) == DfcLoopbackOk;
    if(done) *crc = dfc_crc32(encoded, *length);
    dfc_secure_wipe(encoded, *length);
    free(encoded);
    return done;
}

static void mifare_identity(const DfcTypeAIdentity* identity, DfcLoopbackInfo* info) {
    _Static_assert(sizeof(identity->uid) <= sizeof(info->uid), "UID does not fit");
    info->uid_length = identity->uid_length;
    memcpy(info->uid, identity->uid, identity->uid_length);
    memcpy(info->atqa, identity->atqa, sizeof(info->atqa));
    info->sak = identity->sak;
}

static DfcLoopbackStatus mifare_info(const DfcLoopbackCard* card, DfcLoopbackInfo* info) {
    info->type = mifare_type_name(card->file->card_type);
    mifare_identity(&card->file->identity, info);
    size_t length = 0;
    uint32_t crc = 0;
    info->dirty = mifare_fingerprint(card, &length, &crc) &&
                  (length != card->saved_length || crc != card->saved_crc);
    return DfcLoopbackOk;
}

static DfcLoopbackStatus mifare_frame(
    DfcLoopbackCard* card,
    const uint8_t* data,
    size_t bits,
    const uint8_t* parity,
    DfcLoopbackReply* reply) {
    if(bits > DFC_TYPE_A_FRAME_MAX * 8u) return DfcLoopbackLength;
    DfcTypeAFrame sent = {.bits = (uint16_t)bits, .parity_unknown = !parity}, answer;
    memcpy(sent.data, data, (bits + 7) / 8);
    if(parity) memcpy(sent.parity, parity, (bits / 8 + 7) / 8);
    dfc_random_operation_begin();
    dfc_mifare_exchange(card->mifare, &sent, &answer);

    _Static_assert(sizeof(answer.parity) <= sizeof(reply->parity), "parity does not fit");
    DfcLoopbackStatus status = DfcLoopbackOk;
    size_t octets = (answer.bits + 7u) / 8;
    if(script.failed) {
        status = DfcLoopbackState;
    } else if(octets > reply->capacity) {
        status = DfcLoopbackLength;
    } else {
        memcpy(reply->data, answer.data, octets);
        // An octet that anticollision stopped in has a parity bit too.
        memcpy(reply->parity, answer.parity, (octets + 7u) / 8);
        reply->bits = answer.bits;
        reply->parity_set = true;
    }
    dfc_secure_wipe(&sent, sizeof(sent));
    dfc_secure_wipe(&answer, sizeof(answer));
    return status;
}

static DfcLoopbackStatus mifare_select(DfcLoopbackCard* card, bool rats, DfcLoopbackInfo* info) {
    DfcTypeAIdentity identity;
    dfc_random_operation_begin();
    if(!dfc_mifare_select(card->mifare, &identity) || script.failed) return DfcLoopbackState;
    info->type = mifare_type_name(card->file->card_type);
    mifare_identity(&identity, info);
#if DFC_ENABLE_MIFARE_PLUS
    if(rats && card->mifare->type == DfcMifarePlus) {
        // The one MIFARE card here with ISO-DEP. FSDI 5 takes its 64-octet frames.
        static const uint8_t request[] = {0xE0, 0x50};
        DfcTypeAFrame sent = {0}, answer;
        dfc_type_a_reply(&sent, request, sizeof(request), true);
        dfc_mifare_exchange(card->mifare, &sent, &answer);
        size_t octets = dfc_type_a_octets(&answer);
        if(octets > 2 && octets - 2 <= sizeof(info->ats)) {
            info->ats_length = (uint8_t)(octets - 2);
            memcpy(info->ats, answer.data, info->ats_length);
        }
    }
#else
    (void)rats;
#endif
    return DfcLoopbackOk;
}

#endif // DFC_ENABLE_MIFARE_EMULATOR

// ----------------------------------------------------------------- DESFire ---

#if DFC_ENABLE_DESFIRE_EMULATOR

static DfcLoopbackStatus
    desfire_encode(const DfcLoopbackCard* card, uint8_t* out, size_t capacity, size_t* length) {
#if DFC_ENABLE_DER_ENCODER
    const DfcCredential* credential = card->session->credential;
    DfcDerStatus status = out ? dfc_der_encode(credential, out, capacity, length) :
                                dfc_der_encoded_size(credential, length);
    return status == DfcDerOk       ? DfcLoopbackOk :
           status == DfcDerCapacity ? DfcLoopbackLength :
                                      DfcLoopbackFormat;
#else
    (void)card;
    (void)out;
    (void)capacity;
    (void)length;
    return DfcLoopbackUnsupported;
#endif
}

static const char* desfire_type_name(const DfcCredential* credential) {
    switch(credential->card.generation) {
    case DfcGenerationEv1:
        return "desfire-ev1";
    case DfcGenerationEv2:
        return "desfire-ev2";
    case DfcGenerationEv3:
        return "desfire-ev3";
    default:
        return "desfire";
    }
}

static void desfire_identity(const DfcVirtualPiccActivation* activation, DfcLoopbackInfo* info) {
    _Static_assert(sizeof(activation->uid) <= sizeof(info->uid), "UID does not fit");
    _Static_assert(sizeof(activation->ats) <= sizeof(info->ats), "ATS does not fit");
    info->uid_length = (uint8_t)activation->uid_len;
    memcpy(info->uid, activation->uid, activation->uid_len);
    memcpy(info->atqa, activation->atqa, sizeof(info->atqa));
    info->sak = activation->sak;
    info->ats_length = (uint8_t)activation->ats_len;
    memcpy(info->ats, activation->ats, activation->ats_len);
}

static DfcLoopbackStatus desfire_info(const DfcLoopbackCard* card, DfcLoopbackInfo* info) {
    const DfcCredential* credential = card->session->credential;
    DfcVirtualPiccActivation activation;
    dfc_random_operation_begin();
    if(!dfc_virtual_picc_anticollision(credential, &activation)) return DfcLoopbackState;
    desfire_identity(&activation, info);
    // With random ID, the stored UID says which card this is.
    info->uid_length = (uint8_t)credential->uid_len;
    memcpy(info->uid, credential->uid, credential->uid_len);
    info->type = desfire_type_name(credential);
    info->dirty = credential->dirty;
    return DfcLoopbackOk;
}

// A card that says nothing and one that could not draw look alike in the status.
static DfcLoopbackStatus
    desfire_status(DfcLoopbackCard* card, DfcVirtualPiccStatus status, DfcLoopbackReply* reply) {
    if(script.failed || dfc_random_failure_is_retryable()) return DfcLoopbackState;
    switch(status) {
    case DfcVirtualPiccStatusOk:
        return DfcLoopbackOk;
    case DfcVirtualPiccStatusBufferTooSmall:
        // The card would hold the answer back and refuse everything else.
        dfc_virtual_picc_reset_protocol(card->session);
        return DfcLoopbackLength;
    default:
        reply->bits = 0;
        return DfcLoopbackOk;
    }
}

static DfcLoopbackStatus
    desfire_scan(DfcLoopbackCard* card, DfcVirtualPiccActivation* activation) {
    DfcVirtualPiccStatus status = dfc_virtual_picc_scan_iso14443a(card->session, activation);
    if(status == DfcVirtualPiccStatusNoCard) return DfcLoopbackNoCard;
    return status == DfcVirtualPiccStatusOk && !script.failed ? DfcLoopbackOk : DfcLoopbackState;
}

static DfcLoopbackStatus desfire_select(DfcLoopbackCard* card, bool rats, DfcLoopbackInfo* info) {
    DfcVirtualPiccActivation activation;
    DfcLoopbackStatus status = desfire_scan(card, &activation);
    if(status != DfcLoopbackOk) return status;
    info->type = desfire_type_name(card->session->credential);
    // The ATS is the one the card would answer with, sent or not.
    desfire_identity(&activation, info);
    if(rats) {
        static const uint8_t request[] = {0xE0, 0x80}; // FSDI 8, CID 0
        size_t length = 0;
        if(dfc_virtual_picc_iso_dep_frame_exchange(
               card->session, request, sizeof(request), info->ats, sizeof(info->ats), &length) !=
           DfcVirtualPiccStatusOk)
            return DfcLoopbackState;
        info->ats_length = (uint8_t)length;
    }
    return DfcLoopbackOk;
}

static DfcLoopbackStatus desfire_command(
    DfcLoopbackCard* card,
    const uint8_t* command,
    size_t length,
    DfcLoopbackReply* reply) {
    if(!card->session->activated) {
        DfcVirtualPiccActivation activation;
        DfcLoopbackStatus status = desfire_scan(card, &activation);
        if(status != DfcLoopbackOk) return status;
    }
    size_t answered = 0;
    DfcVirtualPiccStatus status = dfc_virtual_picc_iso_dep_exchange(
        card->session, command, length, reply->data, reply->capacity, &answered);
    reply->bits = answered * 8;
    return desfire_status(card, status, reply);
}

static DfcLoopbackStatus desfire_frame(
    DfcLoopbackCard* card,
    const uint8_t* data,
    size_t bits,
    DfcLoopbackReply* reply) {
    // These are ISO-DEP blocks, which come in whole octets.
    if(bits % 8) return DfcLoopbackUnsupported;
    size_t answered = 0;
    DfcVirtualPiccStatus status = dfc_virtual_picc_iso_dep_frame_exchange(
        card->session, data, bits / 8, reply->data, reply->capacity, &answered);
    reply->bits = answered * 8;
    return desfire_status(card, status, reply);
}

#endif // DFC_ENABLE_DESFIRE_EMULATOR

// -------------------------------------------------------------------- table ---

#if DFC_ENABLE_DESFIRE_EMULATOR
#define IS_DESFIRE(card) ((card)->session != NULL)
#else
#define IS_DESFIRE(card) false
#endif

static DfcLoopbackStatus card_info(void* context, DfcLoopbackInfo* info) {
    DfcLoopbackCard* card = context;
    *info = (DfcLoopbackInfo){0};
    script.failed = false;
#if DFC_ENABLE_DESFIRE_EMULATOR
    if(IS_DESFIRE(card)) {
        // A report may draw a random UID, which is not the script's to give.
        const bool scripted = script.scripted;
        script.scripted = false;
        DfcLoopbackStatus status = desfire_info(card, info);
        script.scripted = scripted;
        return status;
    }
#endif
#if DFC_ENABLE_MIFARE_EMULATOR
    return mifare_info(card, info);
#else
    return DfcLoopbackUnsupported;
#endif
}

static DfcLoopbackStatus card_field(void* context, bool on) {
    DfcLoopbackCard* card = context;
    card->field = on;
    if(on) return DfcLoopbackOk;
#if DFC_ENABLE_DESFIRE_EMULATOR
    if(IS_DESFIRE(card))
        return dfc_virtual_picc_field_off(card->session) == DfcVirtualPiccStatusOk ?
                   DfcLoopbackOk :
                   DfcLoopbackState;
#endif
#if DFC_ENABLE_MIFARE_EMULATOR
    dfc_mifare_field_off(card->mifare);
#endif
    return DfcLoopbackOk;
}

static DfcLoopbackStatus card_select(void* context, bool rats, DfcLoopbackInfo* info) {
    DfcLoopbackCard* card = context;
    *info = (DfcLoopbackInfo){0};
    script.failed = false;
    if(!card->field) return DfcLoopbackState;
#if DFC_ENABLE_DESFIRE_EMULATOR
    if(IS_DESFIRE(card)) return desfire_select(card, rats, info);
#endif
#if DFC_ENABLE_MIFARE_EMULATOR
    return mifare_select(card, rats, info);
#else
    (void)rats;
    return DfcLoopbackUnsupported;
#endif
}

static DfcLoopbackStatus card_frame(
    void* context,
    const uint8_t* data,
    size_t bits,
    const uint8_t* parity,
    DfcLoopbackReply* reply) {
    DfcLoopbackCard* card = context;
    reply->bits = 0;
    reply->parity_set = false;
    script.failed = false;
    if(!card->field) return DfcLoopbackState;
#if DFC_ENABLE_DESFIRE_EMULATOR
    if(IS_DESFIRE(card)) return desfire_frame(card, data, bits, reply);
#endif
#if DFC_ENABLE_MIFARE_EMULATOR
    return mifare_frame(card, data, bits, parity, reply);
#else
    (void)parity;
    return DfcLoopbackUnsupported;
#endif
}

// Both kinds of command go the same way in: the card tells them apart.
static DfcLoopbackStatus
    card_command(void* context, const uint8_t* command, size_t length, DfcLoopbackReply* reply) {
    DfcLoopbackCard* card = context;
    reply->bits = 0;
    reply->parity_set = false;
    script.failed = false;
#if DFC_ENABLE_DESFIRE_EMULATOR
    if(IS_DESFIRE(card)) {
        if(!card->field) return DfcLoopbackState;
        return desfire_command(card, command, length, reply);
    }
#endif
    (void)card;
    (void)command;
    (void)length;
    return DfcLoopbackUnsupported;
}

static DfcLoopbackStatus card_advance(void* context, uint32_t milliseconds) {
    DfcLoopbackCard* card = context;
#if DFC_ENABLE_DESFIRE_EMULATOR
    if(IS_DESFIRE(card))
        return dfc_virtual_picc_advance_time(card->session, milliseconds) ==
                       DfcVirtualPiccStatusOk ?
                   DfcLoopbackOk :
                   DfcLoopbackState;
#endif
    (void)card;
    (void)milliseconds;
    return DfcLoopbackUnsupported;
}

static DfcLoopbackStatus
    card_encode(void* context, uint8_t* out, size_t capacity, size_t* length) {
    DfcLoopbackCard* card = context;
#if DFC_ENABLE_DESFIRE_EMULATOR
    if(IS_DESFIRE(card)) return desfire_encode(card, out, capacity, length);
#endif
#if DFC_ENABLE_MIFARE_EMULATOR
    return mifare_encode(card, out, capacity, length);
#else
    return DfcLoopbackUnsupported;
#endif
}

const DfcLoopbackCardOps dfc_loopback_card_ops = {
    .info = card_info,
    .field = card_field,
    .select = card_select,
    .frame = card_frame,
    .apdu = card_command,
    .native = card_command,
    .advance = card_advance,
    .encode = card_encode,
    .random = card_random,
};

// ----------------------------------------------------------------- lifetime ---

static DfcLoopbackCard* card_alloc(void) {
    DfcLoopbackCard* card = calloc(1, sizeof(*card));
    if(card) card->field = true;
    return card;
}

void dfc_loopback_card_saved(DfcLoopbackCard* card) {
#if DFC_ENABLE_DESFIRE_EMULATOR
    if(IS_DESFIRE(card)) {
        dfc_credential_clear_dirty(card->session->credential);
        return;
    }
#endif
#if DFC_ENABLE_MIFARE_EMULATOR
    size_t length = 0;
    uint32_t crc = 0;
    if(mifare_fingerprint(card, &length, &crc)) {
        card->saved_length = length;
        card->saved_crc = crc;
    }
#endif
}

#if DFC_ENABLE_DESFIRE_EMULATOR
DfcLoopbackCard* dfc_loopback_card_attach_desfire(DfcVirtualPiccSession* session) {
    if(!session) return NULL;
    DfcLoopbackCard* card = card_alloc();
    if(card) card->session = session;
    return card;
}
#endif

#if DFC_ENABLE_MIFARE_EMULATOR
DfcLoopbackCard* dfc_loopback_card_attach_mifare(DfcMifare* mifare, DfcMifareFile* file) {
    if(!mifare || !file) return NULL;
    DfcLoopbackCard* card = card_alloc();
    if(!card) return NULL;
    card->mifare = mifare;
    card->file = file;
    dfc_loopback_card_saved(card);
    return card;
}
#endif

void dfc_loopback_card_free(DfcLoopbackCard* card) {
    if(!card) return;
#if DFC_ENABLE_DESFIRE_EMULATOR
    if(card->owns_session) {
        DfcCredential* credential = card->session->credential;
        dfc_virtual_picc_session_free(card->session);
        dfc_credential_free(credential);
    }
#endif
#if DFC_ENABLE_MIFARE_EMULATOR
    if(card->own_mifare) {
        dfc_secure_wipe(card->own_mifare, sizeof(*card->own_mifare));
        free(card->own_mifare);
    }
    if(card->octets) {
        dfc_secure_wipe(card->octets, card->octets_length);
        free(card->octets);
    }
#endif
    dfc_secure_wipe(card, sizeof(*card));
    free(card);
    // A script belongs to the card it was written for.
    dfc_secure_wipe(&script, sizeof(script));
}

#if DFC_ENABLE_DER_DECODER

static DfcLoopbackStatus model_status(DfcModelStatus status) {
    return status == DfcModelOk          ? DfcLoopbackOk :
           status == DfcModelUnsupported ? DfcLoopbackUnsupported :
           status == DfcModelCapacity    ? DfcLoopbackMemory :
                                           DfcLoopbackFormat;
}

#if DFC_ENABLE_DESFIRE_EMULATOR
static DfcLoopbackStatus open_desfire(DfcLoopbackCard* card, const uint8_t* dfcb, size_t length) {
    DfcCredential* credential = dfc_credential_alloc();
    if(!credential) return DfcLoopbackMemory;
    DfcLoopbackStatus status = model_status(dfc_der_decode(credential, dfcb, length));
    if(status == DfcLoopbackOk) {
        card->session = dfc_virtual_picc_session_alloc(credential);
        if(!card->session) status = DfcLoopbackMemory;
    }
    if(status != DfcLoopbackOk) {
        dfc_credential_free(credential);
        return status;
    }
    card->owns_session = true;
    return DfcLoopbackOk;
}
#endif

#if DFC_ENABLE_MIFARE_EMULATOR
static DfcLoopbackStatus
    open_mifare(DfcLoopbackCard* card, uint8_t card_type, const uint8_t* dfcb, size_t length) {
#if DFC_ENABLE_MIFARE_FILES
    // An Ultimate Magic Card needs a store, which a file leaves out when nothing
    // is hidden there.
    size_t store = 0;
#if DFC_ENABLE_MIFARE_GEN4
    if(card_type == DfcCardGen4) store = DFC_GEN4_MEMORY_LENGTH;
#else
    (void)card_type;
#endif
    card->octets_length = length + store;
    card->octets = malloc(card->octets_length);
    card->own_mifare = calloc(1, sizeof(*card->own_mifare));
    if(!card->octets || !card->own_mifare) return DfcLoopbackMemory;
    memset(card->octets, 0, card->octets_length);
    memcpy(card->octets, dfcb, length);
    card->file = &card->own_file;
    card->mifare = card->own_mifare;
    DfcLoopbackStatus status =
        model_status(dfc_mifare_der_decode(card->file, card->octets, length));
    if(status != DfcLoopbackOk) return status;
    if(store && !card->file->store) {
        card->file->store = card->octets + length;
        memcpy(card->file->store, card->file->memory, card->file->memory_length);
    }
    status = model_status(dfc_mifare_file_open(card->file, card->mifare));
    if(status == DfcLoopbackOk) dfc_loopback_card_saved(card);
    return status;
#else
    (void)card;
    (void)card_type;
    (void)dfcb;
    (void)length;
    return DfcLoopbackUnsupported;
#endif
}
#endif

DfcLoopbackStatus
    dfc_loopback_card_open(const uint8_t* dfcb, size_t length, DfcLoopbackCard** out) {
    *out = NULL;
    DfcFileInfo info;
    DfcModelStatus probe = dfc_file_probe(dfcb, length, &info);
    if(probe == DfcModelUnsupported)
        return info.version > DFC_FORMAT_VERSION ? DfcLoopbackVersion : DfcLoopbackUnsupported;
    if(probe != DfcModelOk || info.text) return DfcLoopbackFormat;
    DfcLoopbackCard* card = card_alloc();
    if(!card) return DfcLoopbackMemory;
    DfcLoopbackStatus status = DfcLoopbackUnsupported;
    if(dfc_card_type_is_desfire(info.card_type)) {
#if DFC_ENABLE_DESFIRE_EMULATOR
        status = open_desfire(card, dfcb, length);
#endif
    } else {
#if DFC_ENABLE_MIFARE_EMULATOR
        status = open_mifare(card, info.card_type, dfcb, length);
#endif
    }
    if(status != DfcLoopbackOk) {
        dfc_loopback_card_free(card);
        return status;
    }
    *out = card;
    return DfcLoopbackOk;
}

#endif // DFC_ENABLE_DER_DECODER

#else

// A translation unit may not be empty.
typedef int DfcLoopbackCardUnused;

#endif // DFC_ENABLE_LOOPBACK && DFC_ENABLE_EMULATOR
