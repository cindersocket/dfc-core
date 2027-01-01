/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_ffi_mifare.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dfc_base.h"
#include "dfc_ffi_internal.h"
#include "dfc_mifare_text.h"
#include "dfc_port_ffi.h"
#include "dfc_type_a.h"

_Static_assert(
    DFC_FFI_MODEL_OK == DfcModelOk && DFC_FFI_MODEL_MALFORMED == DfcModelMalformed &&
        DFC_FFI_MODEL_UNSUPPORTED == DfcModelUnsupported &&
        DFC_FFI_MODEL_CAPACITY == DfcModelCapacity,
    "file status values drifted");

uint32_t dfc_ffi_mifare_abi_version(void) {
    return DFC_FFI_MIFARE_ABI_VERSION;
}

uint32_t dfc_ffi_mifare_types(void) {
    return dfc_mifare_types();
}

int32_t dfc_ffi_mifare_probe_file(const uint8_t* head, size_t length, DfcFfiFileInfo* info) {
    if(!info || (!head && length)) return DFC_FFI_INVALID_ARGUMENT;
    DfcFileInfo found;
    DfcModelStatus status = dfc_file_probe(head, length, &found);
    *info = (DfcFfiFileInfo){found.text, found.version, found.card_type};
    return status;
}

#if DFC_ENABLE_MIFARE_EMULATOR

_Static_assert(DFC_FFI_MIFARE_MINI == DfcMifareMini, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_CLASSIC_1K == DfcMifareClassic1K, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_CLASSIC_4K == DfcMifareClassic4K, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_ULTRALIGHT == DfcMifareUltralight, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_ULTRALIGHT_C == DfcMifareUltralightC, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_ULTRALIGHT_EV1 == DfcMifareUltralightEv1, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_ULTRALIGHT_AES == DfcMifareUltralightAes, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_PLUS == DfcMifarePlus, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_GEN4 == DfcMifareGen4, "type values drifted");

#define SAME_BEHAVIOR(name) \
    _Static_assert(DFC_FFI_MIFARE_##name == DFC_MIFARE_##name, "behavior values drifted")
SAME_BEHAVIOR(WEAK_NONCE);
SAME_BEHAVIOR(STATIC_NONCE);
SAME_BEHAVIOR(READABLE_KEY_B_HAS_ACCESS);
SAME_BEHAVIOR(CHALLENGE_PAST_END);
SAME_BEHAVIOR(SET_MOD_TYPE);
SAME_BEHAVIOR(REFUSES_FAILED_LOGIN);
SAME_BEHAVIOR(IGNORES_UNKNOWN_COMMANDS);
SAME_BEHAVIOR(HAS_LEVEL2);
SAME_BEHAVIOR(REFUSES_READ_SIGNATURE);
SAME_BEHAVIOR(FULL_COUNTER_TAKES_ZERO);
SAME_BEHAVIOR(REFUSES_WITH_5);
SAME_BEHAVIOR(GEN1A_BACKDOOR);
SAME_BEHAVIOR(SILENT_ON_DAMAGE);
SAME_BEHAVIOR(HAS_BACKDOOR_KEY);
SAME_BEHAVIOR(HIDDEN_SECTORS);
SAME_BEHAVIOR(LOOSE_OPCODES);
SAME_BEHAVIOR(REFUSES_IN_CLEAR);
SAME_BEHAVIOR(FM11RF32N);
SAME_BEHAVIOR(SAK_IN_CASCADE);

_Static_assert(DFC_FFI_MIFARE_ATS_MAX == DFC_MFP_ATS_MAX, "ATS length drifted");
_Static_assert(
    sizeof(DfcMfpRecord) == DFC_FFI_MIFARE_PLUS_RECORD_LENGTH,
    "Plus record layout drifted");
_Static_assert(
    DFC_GEN4_SETTINGS_LENGTH == DFC_FFI_MIFARE_GEN4_RECORD_LENGTH,
    "Gen 4 record layout drifted");
// The signature sits after the version here, and in a field of its own in a file.
_Static_assert(
    DFC_MIFARE_ULTRALIGHT_STATE_LENGTH + DFC_MFU_SIGNATURE_AES ==
        DFC_FFI_MIFARE_ULTRALIGHT_RECORD_LENGTH,
    "Ultralight record layout drifted");

struct DfcFfiMifare {
    DfcMifare card;
    DfcMifareFile file;
    DfcFfiRandomCallback random;
    void* random_context;
    size_t octets_length;
    uint8_t octets[]; // The image, then the record of a Plus or the store of a Gen 4
};

static size_t record_length(DfcMifareType type) {
    switch(type) {
    case DfcMifareUltralightEv1:
    case DfcMifareUltralightAes:
        return DFC_FFI_MIFARE_ULTRALIGHT_RECORD_LENGTH;
    case DfcMifarePlus:
        return DFC_FFI_MIFARE_PLUS_RECORD_LENGTH;
    case DfcMifareGen4:
        return DFC_FFI_MIFARE_GEN4_RECORD_LENGTH;
    default:
        return 0;
    }
}

static bool load_ultralight_record(DfcMfuRecord* record, const uint8_t* data) {
    uint8_t state[DFC_MIFARE_ULTRALIGHT_STATE_LENGTH];
    memcpy(state, data, DFC_MFU_VERSION_LENGTH);
    memcpy(record->signature, data + DFC_MFU_VERSION_LENGTH, DFC_MFU_SIGNATURE_AES);
    memcpy(
        state + DFC_MFU_VERSION_LENGTH,
        data + DFC_MFU_VERSION_LENGTH + DFC_MFU_SIGNATURE_AES,
        sizeof(state) - DFC_MFU_VERSION_LENGTH);
    return dfc_mifare_ultralight_state_load(record, state);
}

static void store_ultralight_record(const DfcMfuRecord* record, uint8_t* data) {
    uint8_t state[DFC_MIFARE_ULTRALIGHT_STATE_LENGTH];
    dfc_mifare_ultralight_state_store(record, state);
    memcpy(data, state, DFC_MFU_VERSION_LENGTH);
    memcpy(data + DFC_MFU_VERSION_LENGTH, record->signature, DFC_MFU_SIGNATURE_AES);
    memcpy(
        data + DFC_MFU_VERSION_LENGTH + DFC_MFU_SIGNATURE_AES,
        state + DFC_MFU_VERSION_LENGTH,
        sizeof(state) - DFC_MFU_VERSION_LENGTH);
}

// `file` describes the card in terms of the caller's options, whose image and
// record are already in `card`.
static bool describe(DfcFfiMifare* card, const DfcFfiMifareOptions* options) {
    DfcMifareFile* file = &card->file;
    *file = (DfcMifareFile){
        .card_type = dfc_mifare_card_type((DfcMifareType)options->type),
        .uid_provenance = DfcUidProvenanceUnknown,
        .identity = {.uid_length = options->uid_length, .sak = options->sak},
        .behavior = options->behavior,
        .memory = card->octets,
        .memory_length = options->image_length,
    };
    if(options->uid_length > sizeof(options->uid)) return false;
    memcpy(file->identity.uid, options->uid, options->uid_length);
    memcpy(file->identity.atqa, options->atqa, sizeof(file->identity.atqa));
    // Options that do not apply are ignored rather than refused.
    if(options->behavior & DFC_FFI_MIFARE_STATIC_NONCE) {
        file->static_nonce = options->static_nonce;
        file->static_nonce_b = options->static_nonce_b;
    }
    if(options->behavior & DFC_FFI_MIFARE_HAS_BACKDOOR_KEY)
        memcpy(file->backdoor_key, options->backdoor_key, sizeof(file->backdoor_key));
    if(options->nested_seed_count) {
        if(!options->nested_seeds || options->nested_seed_count > DFC_MIFARE_SECTORS_MAX)
            return false;
        file->nested_seed_count = (uint8_t)options->nested_seed_count;
        memcpy(
            file->nested_seeds,
            options->nested_seeds,
            options->nested_seed_count * sizeof(file->nested_seeds[0]));
    }
    if(options->type == DFC_FFI_MIFARE_GEN4) {
        if(options->image_length != DFC_GEN4_MEMORY_LENGTH) return false;
        memcpy(file->settings, options->record, sizeof(file->settings));
        file->store = card->octets + options->image_length;
        memcpy(file->store, card->octets, options->image_length);
        return dfc_gen4_identity(file->settings, file->memory, &file->identity);
    }
    if(options->type == DFC_FFI_MIFARE_PLUS) {
        file->identity.sak = 0;
        file->plus = (DfcMfpRecord*)(card->octets + options->image_length);
        memcpy(file->plus, options->record, sizeof(*file->plus));
        size_t ats = options->ats[0];
        if(ats > sizeof(file->ats)) return false;
        if(ats > 1) memcpy(file->ats, options->ats, ats);
        return true;
    }
    return options->record_length == 0 ||
           load_ultralight_record(&file->ultralight, options->record);
}

int32_t dfc_ffi_mifare_create(const DfcFfiMifareOptions* options, DfcFfiMifare** out) {
    if(!out) return DFC_FFI_INVALID_ARGUMENT;
    *out = NULL;
    if(!options || options->type >= DfcMifareTypeCount) return DFC_FFI_INVALID_ARGUMENT;
    if((dfc_mifare_types() >> options->type & 1) == 0) return DFC_FFI_UNSUPPORTED;
    if(!options->image || options->image_length == 0 ||
       options->image_length > DFC_MIFARE_MEMORY_MAX ||
       options->record_length != record_length((DfcMifareType)options->type) ||
       (options->record_length != 0) != (options->record != NULL))
        return DFC_FFI_INVALID_ARGUMENT;
    size_t octets =
        options->image_length + (options->type == DFC_FFI_MIFARE_PLUS ? options->record_length :
                                 options->type == DFC_FFI_MIFARE_GEN4 ? options->image_length :
                                                                        0);
    DfcFfiMifare* card = calloc(1, sizeof(*card) + octets);
    if(!card) return DFC_FFI_OUT_OF_MEMORY;
    card->octets_length = octets;
    memcpy(card->octets, options->image, options->image_length);
    card->random = options->random;
    card->random_context = options->random_context;
    const DfcModelStatus status = describe(card, options) ?
                                      dfc_mifare_file_open(&card->file, &card->card) :
                                      DfcModelMalformed;
    if(status != DfcModelOk) {
        dfc_ffi_mifare_free(card);
        return status == DfcModelUnsupported ? DFC_FFI_UNSUPPORTED : DFC_FFI_INVALID_ARGUMENT;
    }
    *out = card;
    return DFC_FFI_OK;
}

void dfc_ffi_mifare_free(DfcFfiMifare* card) {
    if(!card) return;
    dfc_secure_wipe(card, sizeof(*card) + card->octets_length);
    free(card);
}

int32_t dfc_ffi_mifare_type(const DfcFfiMifare* card, uint32_t* type) {
    if(!card || !type) return DFC_FFI_INVALID_ARGUMENT;
    *type = card->card.type;
    return DFC_FFI_OK;
}

static DfcModelStatus
    read_file(DfcFfiMifare* card, const uint8_t* content, size_t length, DfcTextError* detail) {
    DfcModelStatus status = DfcModelUnsupported;
#if DFC_ENABLE_MIFARE_FILES && DFC_ENABLE_TEXT_CODEC
    if(content[0] != DFC_DER_CREDENTIAL_TAG) {
        status = dfc_mifare_text_parse(
            &card->file, (const char*)content, length, card->octets, card->octets_length, detail);
        if(status != DfcModelOk) return status;
    }
#endif
#if DFC_ENABLE_MIFARE_FILES
    if(content[0] == DFC_DER_CREDENTIAL_TAG) {
        memcpy(card->octets, content, length);
        status = dfc_mifare_der_decode(&card->file, card->octets, length);
        if(status != DfcModelOk) return status;
    }
#else
    (void)length;
#endif
    // The card needs a store, which a file leaves out when nothing is hidden there.
    // Both callers' buffers end in room for it.
    if(card->file.card_type == DfcCardGen4 && !card->file.store) {
        card->file.store = card->octets + card->octets_length - card->file.memory_length;
        memcpy(card->file.store, card->file.memory, card->file.memory_length);
    }
    if(status == DfcModelOk) status = dfc_mifare_file_open(&card->file, &card->card);
    if(status == DfcModelUnsupported)
        snprintf(
            detail->message,
            sizeof(detail->message),
            "this build leaves the card, or a behavior it has, out");
    return status;
}

int32_t dfc_ffi_mifare_load(
    const uint8_t* content,
    size_t length,
    DfcFfiRandomCallback random,
    void* random_context,
    DfcFfiMifare** out,
    DfcFfiError* error) {
    dfc_ffi_set_error(error, DfcModelOk, 0, NULL);
    if(out) *out = NULL;
    if(!out || !content || length == 0) {
        dfc_ffi_set_error(error, DFC_FFI_INVALID_ARGUMENT, 0, "invalid argument");
        return DFC_FFI_INVALID_ARGUMENT;
    }
    // Text needs room for what it describes, binary only for itself.
    bool text = content[0] != DFC_DER_CREDENTIAL_TAG;
    size_t octets = text                      ? DFC_MIFARE_STORAGE_MAX :
                    length > DFC_DER_MAX_SIZE ? DFC_DER_MAX_SIZE + 1 :
                                                length;
    if(!text && length > octets) length = octets;
    DfcFileInfo info;
    if(!text && dfc_file_probe(content, length, &info) == DfcModelOk &&
       info.card_type == DfcCardGen4)
        octets += DFC_GEN4_MEMORY_LENGTH;
    DfcFfiMifare* card = calloc(1, sizeof(*card) + octets);
    if(!card) return DFC_FFI_OUT_OF_MEMORY;
    card->octets_length = octets;
    card->random = random;
    card->random_context = random_context;
    DfcTextError detail = {0};
    DfcModelStatus status = read_file(card, content, length, &detail);
    if(status != DfcModelOk) {
        dfc_ffi_set_error(
            error,
            status,
            (uint32_t)detail.line,
            detail.message[0] ? detail.message : dfc_der_status_name(status));
        dfc_ffi_mifare_free(card);
        return status;
    }
    *out = card;
    return DfcModelOk;
}

#if DFC_ENABLE_MIFARE_FILES
static DfcMifareFile current_file(const DfcFfiMifare* card) {
    DfcMifareFile file = card->file;
    dfc_mifare_file_sync(&file, &card->card);
    return file;
}
#endif

int32_t
    dfc_ffi_mifare_encode(const DfcFfiMifare* card, uint8_t* out, size_t capacity, size_t* length) {
    if(!card || !length || (!out && capacity)) return DFC_FFI_INVALID_ARGUMENT;
#if DFC_ENABLE_MIFARE_FILES && DFC_ENABLE_DER_ENCODER
    DfcMifareFile file = current_file(card);
    DfcModelStatus status = dfc_mifare_der_encode(&file, NULL, 0, length);
    if(status != DfcModelOk || !out) return status;
    if(*length > capacity) return DFC_FFI_BUFFER_TOO_SMALL;
    return dfc_mifare_der_encode(&file, out, capacity, length);
#else
    return DFC_FFI_UNSUPPORTED;
#endif
}

int32_t dfc_ffi_mifare_write_text(
    const DfcFfiMifare* card,
    char* out,
    size_t capacity,
    size_t* length) {
    if(!card || !length || (!out && capacity)) return DFC_FFI_INVALID_ARGUMENT;
#if DFC_ENABLE_MIFARE_FILES && DFC_ENABLE_TEXT_CODEC
    DfcMifareFile file = current_file(card);
    DfcModelStatus status = dfc_mifare_text_write(&file, out, capacity, length);
    // Counting sets the length and never fails for want of room.
    return status == DfcModelCapacity ? (out ? DFC_FFI_BUFFER_TOO_SMALL : DFC_FFI_OK) :
                                        (int32_t)status;
#else
    return DFC_FFI_UNSUPPORTED;
#endif
}

size_t dfc_ffi_mifare_frame_capacity(void) {
    return DFC_TYPE_A_FRAME_MAX;
}

int32_t dfc_ffi_mifare_exchange(
    DfcFfiMifare* card,
    const uint8_t* request,
    const uint8_t* request_parity,
    size_t request_bits,
    uint8_t* reply,
    uint8_t* reply_parity,
    size_t reply_capacity,
    size_t* reply_bits) {
    if(!reply_bits) return DFC_FFI_INVALID_ARGUMENT;
    *reply_bits = 0;
    if(!card || !request || !request_parity || request_bits == 0 || !reply || !reply_parity)
        return DFC_FFI_INVALID_ARGUMENT;
    if(reply_capacity < DFC_TYPE_A_FRAME_MAX) return DFC_FFI_BUFFER_TOO_SMALL;

    DfcTypeAFrame sent = {0}, answer;
    // No card understands a longer frame, but one still hears it. It arrives as a
    // frame of the greatest length that ends inside an octet.
    bool whole = request_bits <= DFC_TYPE_A_FRAME_MAX * 8;
    sent.bits = (uint16_t)(whole ? request_bits : DFC_TYPE_A_FRAME_MAX * 8 - 1);
    size_t octets = (sent.bits + 7u) / 8;
    memcpy(sent.data, request, octets);
    memcpy(sent.parity, request_parity, (sent.bits / 8 + 7u) / 8);

    dfc_ffi_port_set_random(card->random, card->random_context);
    dfc_mifare_exchange(&card->card, &sent, &answer);
    bool random_failed = dfc_ffi_port_random_failed();
    dfc_ffi_port_set_random(NULL, NULL);
    if(!random_failed) {
        octets = (answer.bits + 7u) / 8;
        memcpy(reply, answer.data, octets);
        memcpy(reply_parity, answer.parity, (answer.bits / 8 + 7u) / 8);
        *reply_bits = answer.bits;
    }
    dfc_secure_wipe(&sent, sizeof(sent));
    dfc_secure_wipe(&answer, sizeof(answer));
    return random_failed ? DFC_FFI_RANDOM_FAILED : DFC_FFI_OK;
}

int32_t dfc_ffi_mifare_field_off(DfcFfiMifare* card) {
    if(!card) return DFC_FFI_INVALID_ARGUMENT;
    dfc_mifare_field_off(&card->card);
    return DFC_FFI_OK;
}

int32_t dfc_ffi_mifare_export_image(
    const DfcFfiMifare* card,
    uint8_t* out,
    size_t capacity,
    size_t* length) {
    if(!length) return DFC_FFI_INVALID_ARGUMENT;
    *length = card ? card->file.memory_length : 0;
    if(!card || (!out && capacity)) return DFC_FFI_INVALID_ARGUMENT;
    if(capacity < *length) return DFC_FFI_BUFFER_TOO_SMALL;
    memcpy(out, card->file.memory, *length);
    return DFC_FFI_OK;
}

int32_t dfc_ffi_mifare_export_record(
    const DfcFfiMifare* card,
    uint8_t* out,
    size_t capacity,
    size_t* length) {
    if(!length) return DFC_FFI_INVALID_ARGUMENT;
    *length = card ? record_length(card->card.type) : 0;
    if(!card || (!out && capacity)) return DFC_FFI_INVALID_ARGUMENT;
    if(capacity < *length) return DFC_FFI_BUFFER_TOO_SMALL;
    if(*length == 0) return DFC_FFI_OK;
    if(card->file.plus)
        memcpy(out, card->file.plus, *length);
    else if(card->file.card_type == DfcCardGen4)
        memcpy(out, card->file.settings, *length);
    else
        store_ultralight_record(&card->file.ultralight, out);
    return DFC_FFI_OK;
}

#else // !DFC_ENABLE_MIFARE_EMULATOR

int32_t dfc_ffi_mifare_create(const DfcFfiMifareOptions* options, DfcFfiMifare** out) {
    (void)options;
    if(out) *out = NULL;
    return DFC_FFI_UNSUPPORTED;
}

void dfc_ffi_mifare_free(DfcFfiMifare* card) {
    (void)card;
}

int32_t dfc_ffi_mifare_type(const DfcFfiMifare* card, uint32_t* type) {
    (void)card;
    (void)type;
    return DFC_FFI_UNSUPPORTED;
}

int32_t dfc_ffi_mifare_load(
    const uint8_t* content,
    size_t length,
    DfcFfiRandomCallback random,
    void* random_context,
    DfcFfiMifare** out,
    DfcFfiError* error) {
    (void)content;
    (void)length;
    (void)random;
    (void)random_context;
    if(out) *out = NULL;
    dfc_ffi_set_error(error, DFC_FFI_UNSUPPORTED, 0, "this build carries no MIFARE card");
    return DFC_FFI_UNSUPPORTED;
}

size_t dfc_ffi_mifare_frame_capacity(void) {
    return DFC_ENABLE_MIFARE_READER ? DFC_TYPE_A_FRAME_MAX : 0;
}

int32_t dfc_ffi_mifare_exchange(
    DfcFfiMifare* card,
    const uint8_t* request,
    const uint8_t* request_parity,
    size_t request_bits,
    uint8_t* reply,
    uint8_t* reply_parity,
    size_t reply_capacity,
    size_t* reply_bits) {
    (void)card;
    (void)request;
    (void)request_parity;
    (void)request_bits;
    (void)reply;
    (void)reply_parity;
    (void)reply_capacity;
    if(reply_bits) *reply_bits = 0;
    return DFC_FFI_UNSUPPORTED;
}

int32_t dfc_ffi_mifare_field_off(DfcFfiMifare* card) {
    (void)card;
    return DFC_FFI_UNSUPPORTED;
}

static int32_t nothing_to_export(size_t* length) {
    if(length) *length = 0;
    return DFC_FFI_UNSUPPORTED;
}

int32_t dfc_ffi_mifare_export_image(
    const DfcFfiMifare* card,
    uint8_t* out,
    size_t capacity,
    size_t* length) {
    (void)card;
    (void)out;
    (void)capacity;
    return nothing_to_export(length);
}

int32_t dfc_ffi_mifare_export_record(
    const DfcFfiMifare* card,
    uint8_t* out,
    size_t capacity,
    size_t* length) {
    (void)card;
    (void)out;
    (void)capacity;
    return nothing_to_export(length);
}

int32_t
    dfc_ffi_mifare_encode(const DfcFfiMifare* card, uint8_t* out, size_t capacity, size_t* length) {
    (void)card;
    (void)out;
    (void)capacity;
    return nothing_to_export(length);
}

int32_t dfc_ffi_mifare_write_text(
    const DfcFfiMifare* card,
    char* out,
    size_t capacity,
    size_t* length) {
    (void)card;
    (void)out;
    (void)capacity;
    return nothing_to_export(length);
}

#endif // DFC_ENABLE_MIFARE_EMULATOR
