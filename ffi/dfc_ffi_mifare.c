/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_ffi_mifare.h"

#include <stdlib.h>
#include <string.h>

#include "dfc_base.h"
#include "dfc_mifare_file.h"
#include "dfc_port_ffi.h"

uint32_t dfc_ffi_mifare_abi_version(void) {
    return DFC_FFI_MIFARE_ABI_VERSION;
}

uint32_t dfc_ffi_mifare_types(void) {
    return dfc_mifare_types();
}

#if DFC_ENABLE_MIFARE

_Static_assert(DFC_FFI_MIFARE_MINI == DfcMifareMini, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_CLASSIC_1K == DfcMifareClassic1K, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_CLASSIC_4K == DfcMifareClassic4K, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_ULTRALIGHT == DfcMifareUltralight, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_ULTRALIGHT_C == DfcMifareUltralightC, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_ULTRALIGHT_EV1 == DfcMifareUltralightEv1, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_ULTRALIGHT_AES == DfcMifareUltralightAes, "type values drifted");
_Static_assert(DFC_FFI_MIFARE_PLUS == DfcMifarePlus, "type values drifted");

#define SAME_BEHAVIOR(name) \
    _Static_assert(DFC_FFI_MIFARE_##name == DFC_MIFARE_##name, "behavior values drifted")
SAME_BEHAVIOR(WEAK_NONCE);
SAME_BEHAVIOR(STATIC_NONCE);
SAME_BEHAVIOR(READABLE_KEY_B_HAS_ACCESS);
SAME_BEHAVIOR(CHALLENGE_PAST_END);
SAME_BEHAVIOR(SET_MOD_TYPE);
SAME_BEHAVIOR(REFUSES_FAILED_LOGIN);
SAME_BEHAVIOR(REFUSES_UNKNOWN_COMMANDS);
SAME_BEHAVIOR(HAS_LEVEL2);
SAME_BEHAVIOR(REFUSES_READ_SIGNATURE);
SAME_BEHAVIOR(FULL_COUNTER_TAKES_ZERO);
SAME_BEHAVIOR(REFUSES_WITH_5);
SAME_BEHAVIOR(GEN1A_BACKDOOR);
SAME_BEHAVIOR(DAMAGE_ENDS_SESSION);
SAME_BEHAVIOR(HAS_BACKDOOR_KEY);
SAME_BEHAVIOR(HIDDEN_SECTORS);
SAME_BEHAVIOR(LOOSE_OPCODES);

_Static_assert(DFC_FFI_MIFARE_ATS_MAX == DFC_MFP_ATS_MAX, "ATS length drifted");
_Static_assert(
    sizeof(DfcMfpRecord) == DFC_FFI_MIFARE_PLUS_RECORD_LENGTH,
    "Plus record layout drifted");
// The signature sits after the version here, and in a field of its own in a file.
#define SIGNATURE_LENGTH sizeof(((DfcMfuRecord*)0)->signature)
_Static_assert(
    DFC_MIFARE_ULTRALIGHT_STATE_LENGTH + SIGNATURE_LENGTH ==
        DFC_FFI_MIFARE_ULTRALIGHT_RECORD_LENGTH,
    "Ultralight record layout drifted");

struct DfcFfiMifare {
    DfcMifare card;
    DfcMifareFile file;
    DfcFfiRandomCallback random;
    void* random_context;
    size_t octets_length;
    uint8_t octets[]; // The image, then the record of a Plus
};

static size_t record_length(DfcMifareType type) {
    switch(type) {
    case DfcMifareUltralightEv1:
    case DfcMifareUltralightAes:
        return DFC_FFI_MIFARE_ULTRALIGHT_RECORD_LENGTH;
    case DfcMifarePlus:
        return DFC_FFI_MIFARE_PLUS_RECORD_LENGTH;
    default:
        return 0;
    }
}

static bool load_ultralight_record(DfcMfuRecord* record, const uint8_t* data) {
    uint8_t state[DFC_MIFARE_ULTRALIGHT_STATE_LENGTH];
    memcpy(state, data, 8);
    memcpy(record->signature, data + 8, SIGNATURE_LENGTH);
    memcpy(state + 8, data + 8 + SIGNATURE_LENGTH, sizeof(state) - 8);
    return dfc_mifare_ultralight_state_load(record, state);
}

static void store_ultralight_record(const DfcMfuRecord* record, uint8_t* data) {
    uint8_t state[DFC_MIFARE_ULTRALIGHT_STATE_LENGTH];
    dfc_mifare_ultralight_state_store(record, state);
    memcpy(data, state, 8);
    memcpy(data + 8, record->signature, SIGNATURE_LENGTH);
    memcpy(data + 8 + SIGNATURE_LENGTH, state + 8, sizeof(state) - 8);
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
    size_t octets = options->image_length +
                    (options->type == DFC_FFI_MIFARE_PLUS ? options->record_length : 0);
    DfcFfiMifare* card = calloc(1, sizeof(*card) + octets);
    if(!card) return DFC_FFI_OUT_OF_MEMORY;
    card->octets_length = octets;
    memcpy(card->octets, options->image, options->image_length);
    card->random = options->random;
    card->random_context = options->random_context;
    if(!describe(card, options) || dfc_mifare_file_open(&card->file, &card->card) != DfcModelOk) {
        dfc_ffi_mifare_free(card);
        return DFC_FFI_INVALID_ARGUMENT;
    }
    *out = card;
    return DFC_FFI_OK;
}

void dfc_ffi_mifare_free(DfcFfiMifare* card) {
    if(!card) return;
    dfc_secure_wipe(card, sizeof(*card) + card->octets_length);
    free(card);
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
    else
        store_ultralight_record(&card->file.ultralight, out);
    return DFC_FFI_OK;
}

#else // !DFC_ENABLE_MIFARE

int32_t dfc_ffi_mifare_create(const DfcFfiMifareOptions* options, DfcFfiMifare** out) {
    (void)options;
    if(out) *out = NULL;
    return DFC_FFI_UNSUPPORTED;
}

void dfc_ffi_mifare_free(DfcFfiMifare* card) {
    (void)card;
}

size_t dfc_ffi_mifare_frame_capacity(void) {
    return 0;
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

#endif // DFC_ENABLE_MIFARE
