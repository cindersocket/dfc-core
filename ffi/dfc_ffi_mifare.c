/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_ffi_mifare.h"

#include <stdlib.h>
#include <string.h>

#include "dfc_base.h"
#include "dfc_mifare.h"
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

// The largest image: 256 blocks of 16 octets.
#define IMAGE_MAX  4096
// The most sectors: those of a 4K card.
#define SECTOR_MAX 40

struct DfcFfiMifare {
    DfcMifare card;
    DfcFfiRandomCallback random;
    void* random_context;
    size_t image_length;
#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI
    uint16_t nested_seeds[SECTOR_MAX];
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
    DfcMfuRecord ultralight_record;
#endif
#if DFC_ENABLE_MIFARE_PLUS
    DfcMfpRecord plus_record;
#endif
    uint8_t image[];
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

#if DFC_ENABLE_CRYPTO1
// What genuine silicon does, at level 1 of a Plus as well.
#define CRYPTO1_BEHAVIOR                                                            \
    (DFC_FFI_MIFARE_WEAK_NONCE | DFC_FFI_MIFARE_STATIC_NONCE |                      \
     DFC_FFI_MIFARE_READABLE_KEY_B_HAS_ACCESS | DFC_FFI_MIFARE_CHALLENGE_PAST_END | \
     DFC_FFI_MIFARE_SET_MOD_TYPE | DFC_FFI_MIFARE_REFUSES_FAILED_LOGIN)
// What clones and magic cards add. None is known to pose as a Plus.
#define CLASSIC_BEHAVIOR                                                                \
    (CRYPTO1_BEHAVIOR | DFC_FFI_MIFARE_REFUSES_WITH_5 | DFC_FFI_MIFARE_GEN1A_BACKDOOR | \
     DFC_FFI_MIFARE_DAMAGE_ENDS_SESSION | DFC_FFI_MIFARE_HAS_BACKDOOR_KEY |             \
     DFC_FFI_MIFARE_HIDDEN_SECTORS | DFC_FFI_MIFARE_LOOSE_OPCODES)

static bool classic_behavior(const DfcFfiMifareOptions* options, DfcMfcBehavior* behavior) {
    uint32_t flags = options->behavior;
    bool weak = flags & DFC_FFI_MIFARE_WEAK_NONCE;
    bool fixed = flags & DFC_FFI_MIFARE_STATIC_NONCE;
    if(weak && fixed) return false;
    *behavior = (DfcMfcBehavior){
        .nonce = weak  ? DfcMfcNonceWeak :
                 fixed ? DfcMfcNonceStatic :
                         DfcMfcNonceRandom,
        .static_nonce = options->static_nonce,
        .static_nonce_b = options->static_nonce_b,
        .readable_key_b_has_access = flags & DFC_FFI_MIFARE_READABLE_KEY_B_HAS_ACCESS,
        .refuses_failed_login = flags & DFC_FFI_MIFARE_REFUSES_FAILED_LOGIN,
        .challenge_past_end = flags & DFC_FFI_MIFARE_CHALLENGE_PAST_END,
        .set_mod_type = flags & DFC_FFI_MIFARE_SET_MOD_TYPE,
        .refuses_with_5 = flags & DFC_FFI_MIFARE_REFUSES_WITH_5,
        .gen1a_backdoor = flags & DFC_FFI_MIFARE_GEN1A_BACKDOOR,
        .damage_ends_session = flags & DFC_FFI_MIFARE_DAMAGE_ENDS_SESSION,
        .loose_opcodes = flags & DFC_FFI_MIFARE_LOOSE_OPCODES,
        .has_backdoor_key = flags & DFC_FFI_MIFARE_HAS_BACKDOOR_KEY,
    };
    memcpy(behavior->backdoor_key, options->backdoor_key, sizeof(behavior->backdoor_key));
    return true;
}
#endif

#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI
static size_t sector_count(size_t blocks) {
    return blocks <= 128 ? blocks / 4 : 32 + (blocks - 128) / 16;
}

static bool open_classic(
    DfcFfiMifare* card,
    const DfcFfiMifareOptions* options,
    const DfcTypeAIdentity* identity) {
    DfcMfcConfig config = {
        .identity = *identity,
        .type = options->type == DfcMifareMini      ? DfcMfcMini :
                options->type == DfcMifareClassic1K ? DfcMfc1K :
                                                      DfcMfc4K,
        .memory = card->image,
        .block_count = options->image_length / DFC_MFC_BLOCK_LENGTH,
        .hidden_sectors = options->behavior & DFC_FFI_MIFARE_HIDDEN_SECTORS,
    };
    if(options->nested_seed_count) {
        if(!options->nested_seeds ||
           options->nested_seed_count != sector_count(config.block_count) ||
           options->nested_seed_count > SECTOR_MAX)
            return false;
        memcpy(
            card->nested_seeds,
            options->nested_seeds,
            options->nested_seed_count * sizeof(card->nested_seeds[0]));
        config.nested_seeds = card->nested_seeds;
    }
    return options->image_length % DFC_MFC_BLOCK_LENGTH == 0 &&
           (options->behavior & ~(uint32_t)CLASSIC_BEHAVIOR) == 0 &&
           classic_behavior(options, &config.behavior) &&
           dfc_mifare_init_classic(&card->card, &config);
}
#endif

#if DFC_ENABLE_ULTRALIGHT_FAMILY
#define ULTRALIGHT_BEHAVIOR \
    (DFC_FFI_MIFARE_REFUSES_FAILED_LOGIN | DFC_FFI_MIFARE_REFUSES_UNKNOWN_COMMANDS)
#define ULTRALIGHT_C_BEHAVIOR \
    (DFC_FFI_MIFARE_REFUSES_READ_SIGNATURE | DFC_FFI_MIFARE_FULL_COUNTER_TAKES_ZERO)

static bool load_ultralight_record(DfcMfuRecord* record, const uint8_t* data) {
    memcpy(record->version, data, 8);
    memcpy(record->signature, data + 8, 48);
    record->signature_lock = data[56];
    data += 57;
    for(size_t i = 0; i < DFC_MFU_COUNTERS; i++, data += 3)
        record->counters[i] = (uint32_t)data[0] | (uint32_t)data[1] << 8 | (uint32_t)data[2] << 16;
    for(size_t i = 0; i < DFC_MFU_COUNTERS; i++, data++) {
        if(*data > 1) return false;
        record->counter_torn[i] = *data != 0;
    }
    for(size_t i = 0; i < 2; i++, data += 2)
        record->failed_logins[i] = (uint16_t)(data[0] | data[1] << 8);
    return record->signature_lock <= DfcMfuSignatureFrozen;
}

static void store_ultralight_record(const DfcMfuRecord* record, uint8_t* data) {
    memcpy(data, record->version, 8);
    memcpy(data + 8, record->signature, 48);
    data[56] = record->signature_lock;
    data += 57;
    for(size_t i = 0; i < DFC_MFU_COUNTERS; i++, data += 3) {
        data[0] = (uint8_t)record->counters[i];
        data[1] = (uint8_t)(record->counters[i] >> 8);
        data[2] = (uint8_t)(record->counters[i] >> 16);
    }
    for(size_t i = 0; i < DFC_MFU_COUNTERS; i++)
        *data++ = record->counter_torn[i];
    for(size_t i = 0; i < 2; i++, data += 2) {
        data[0] = (uint8_t)record->failed_logins[i];
        data[1] = (uint8_t)(record->failed_logins[i] >> 8);
    }
}

static bool open_ultralight(
    DfcFfiMifare* card,
    const DfcFfiMifareOptions* options,
    const DfcTypeAIdentity* identity) {
    uint32_t allowed = ULTRALIGHT_BEHAVIOR;
    if(options->type == DFC_FFI_MIFARE_ULTRALIGHT_C) allowed |= ULTRALIGHT_C_BEHAVIOR;
    const DfcMfuConfig config = {
        .identity = *identity,
        .type = (DfcMfuType)(options->type - DfcMifareUltralight + DfcMfuOriginal),
        .behavior =
            {
                .refuses_unknown_commands = options->behavior &
                                            DFC_FFI_MIFARE_REFUSES_UNKNOWN_COMMANDS,
                .refuses_failed_login = options->behavior & DFC_FFI_MIFARE_REFUSES_FAILED_LOGIN,
                .refuses_read_signature = options->behavior &
                                          DFC_FFI_MIFARE_REFUSES_READ_SIGNATURE,
                .full_counter_takes_zero = options->behavior &
                                           DFC_FFI_MIFARE_FULL_COUNTER_TAKES_ZERO,
            },
        .memory = card->image,
        .page_count = options->image_length / DFC_MFU_PAGE_LENGTH,
        .record = &card->ultralight_record,
    };
    return options->image_length % DFC_MFU_PAGE_LENGTH == 0 &&
           (options->behavior & ~allowed) == 0 &&
           (options->record_length == 0 ||
            load_ultralight_record(&card->ultralight_record, options->record)) &&
           dfc_mifare_init_ultralight(&card->card, &config);
}
#endif

#if DFC_ENABLE_MIFARE_PLUS
// Octets throughout, so the record is its own flat form.
_Static_assert(
    sizeof(DfcMfpRecord) == DFC_FFI_MIFARE_PLUS_RECORD_LENGTH,
    "Plus record layout drifted");
_Static_assert(DFC_FFI_MIFARE_ATS_MAX == DFC_MFP_ATS_MAX, "ATS length drifted");

#define PLUS_BEHAVIOR (CRYPTO1_BEHAVIOR | DFC_FFI_MIFARE_HAS_LEVEL2)

static bool open_plus(
    DfcFfiMifare* card,
    const DfcFfiMifareOptions* options,
    const DfcTypeAIdentity* identity) {
    DfcMfpConfig config = {
        .identity = *identity,
        .has_level2 = options->behavior & DFC_FFI_MIFARE_HAS_LEVEL2,
        .memory = card->image,
        .block_count = options->image_length / DFC_MFC_BLOCK_LENGTH,
        .record = &card->plus_record,
    };
    memcpy(config.ats, options->ats, sizeof(config.ats));
    memcpy(&card->plus_record, options->record, sizeof(card->plus_record));
    return options->image_length % DFC_MFC_BLOCK_LENGTH == 0 &&
           (options->behavior & ~(uint32_t)PLUS_BEHAVIOR) == 0 &&
           classic_behavior(options, &config.classic) &&
           dfc_mifare_init_plus(&card->card, &config);
}
#endif

static bool open_card(DfcFfiMifare* card, const DfcFfiMifareOptions* options) {
    DfcTypeAIdentity identity = {.uid_length = options->uid_length, .sak = options->sak};
    memcpy(identity.uid, options->uid, sizeof(identity.uid));
    memcpy(identity.atqa, options->atqa, sizeof(identity.atqa));
    switch(options->type) {
#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI
    case DFC_FFI_MIFARE_MINI:
    case DFC_FFI_MIFARE_CLASSIC_1K:
    case DFC_FFI_MIFARE_CLASSIC_4K:
        return open_classic(card, options, &identity);
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
    case DFC_FFI_MIFARE_ULTRALIGHT:
    case DFC_FFI_MIFARE_ULTRALIGHT_C:
    case DFC_FFI_MIFARE_ULTRALIGHT_EV1:
    case DFC_FFI_MIFARE_ULTRALIGHT_AES:
        return open_ultralight(card, options, &identity);
#endif
#if DFC_ENABLE_MIFARE_PLUS
    case DFC_FFI_MIFARE_PLUS:
        return open_plus(card, options, &identity);
#endif
    default:
        return false;
    }
}

int32_t dfc_ffi_mifare_create(const DfcFfiMifareOptions* options, DfcFfiMifare** out) {
    if(!out) return DFC_FFI_INVALID_ARGUMENT;
    *out = NULL;
    if(!options || options->type >= DfcMifareTypeCount) return DFC_FFI_INVALID_ARGUMENT;
    if((dfc_mifare_types() >> options->type & 1) == 0) return DFC_FFI_UNSUPPORTED;
    if(!options->image || options->image_length == 0 || options->image_length > IMAGE_MAX ||
       options->record_length != record_length((DfcMifareType)options->type) ||
       (options->record_length != 0) != (options->record != NULL))
        return DFC_FFI_INVALID_ARGUMENT;
    DfcFfiMifare* card = calloc(1, sizeof(*card) + options->image_length);
    if(!card) return DFC_FFI_OUT_OF_MEMORY;
    card->image_length = options->image_length;
    memcpy(card->image, options->image, options->image_length);
    card->random = options->random;
    card->random_context = options->random_context;
    if(!open_card(card, options)) {
        dfc_ffi_mifare_free(card);
        return DFC_FFI_INVALID_ARGUMENT;
    }
    *out = card;
    return DFC_FFI_OK;
}

void dfc_ffi_mifare_free(DfcFfiMifare* card) {
    if(!card) return;
    dfc_secure_wipe(card, sizeof(*card) + card->image_length);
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
    *length = card ? card->image_length : 0;
    if(!card || (!out && capacity)) return DFC_FFI_INVALID_ARGUMENT;
    if(capacity < *length) return DFC_FFI_BUFFER_TOO_SMALL;
    memcpy(out, card->image, *length);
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
#if DFC_ENABLE_MIFARE_PLUS
    if(card->card.type == DfcMifarePlus) {
        memcpy(out, &card->plus_record, *length);
        return DFC_FFI_OK;
    }
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
    store_ultralight_record(&card->ultralight_record, out);
#endif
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
