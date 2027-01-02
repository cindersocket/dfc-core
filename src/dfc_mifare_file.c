/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_mifare_file.h"

#if DFC_ENABLE_MIFARE || DFC_ENABLE_MIFARE_FILES

#include <string.h>

#include "dfc_tlv.h"

// ------------------------------------------------------------------- rules ---

// What a Classic may be marked with, at level 1 of a Plus as well.
#define CRYPTO1_BEHAVIOR                                                                      \
    (DFC_MIFARE_WEAK_NONCE | DFC_MIFARE_STATIC_NONCE | DFC_MIFARE_READABLE_KEY_B_HAS_ACCESS | \
     DFC_MIFARE_CHALLENGE_PAST_END | DFC_MIFARE_SET_MOD_TYPE | DFC_MIFARE_REFUSES_FAILED_LOGIN)
// What only clones and magic cards have. None is known to pose as a Plus.
#define CLASSIC_BEHAVIOR                                                                     \
    (CRYPTO1_BEHAVIOR | DFC_MIFARE_REFUSES_WITH_5 | DFC_MIFARE_GEN1A_BACKDOOR |              \
     DFC_MIFARE_SILENT_ON_DAMAGE | DFC_MIFARE_HAS_BACKDOOR_KEY | DFC_MIFARE_HIDDEN_SECTORS | \
     DFC_MIFARE_LOOSE_OPCODES | DFC_MIFARE_REFUSES_IN_CLEAR | DFC_MIFARE_FM11RF32N |         \
     DFC_MIFARE_SAK_IN_CASCADE)
#define ULTRALIGHT_BEHAVIOR DFC_MIFARE_REFUSES_FAILED_LOGIN
#define ULTRALIGHT_C_BEHAVIOR                                    \
    (ULTRALIGHT_BEHAVIOR | DFC_MIFARE_IGNORES_UNKNOWN_COMMANDS | \
     DFC_MIFARE_REFUSES_READ_SIGNATURE | DFC_MIFARE_FULL_COUNTER_TAKES_ZERO)

#define EXTRA_SECTOR_BLOCKS (64 + DFC_MFC_EXTRA_BLOCKS)

typedef struct {
    uint8_t card_type;
    uint8_t unit_length;
    uint16_t units[2]; // The sizes it comes in
    uint32_t behavior;
} Shape;

static const Shape* shape_of(uint8_t card_type) {
    static const Shape shapes[] = {
        {DfcCardMini, 16, {20, 0}, CLASSIC_BEHAVIOR},
        {DfcCardClassic1K, 16, {64, EXTRA_SECTOR_BLOCKS}, CLASSIC_BEHAVIOR},
        {DfcCardClassic4K, 16, {256, 0}, CLASSIC_BEHAVIOR},
        {DfcCardUltralight, 4, {DFC_MFU_PAGES_ORIGINAL, 0}, ULTRALIGHT_BEHAVIOR},
        {DfcCardUltralightC, 4, {DFC_MFU_PAGES_C, 0}, ULTRALIGHT_C_BEHAVIOR},
        {DfcCardUltralightEv1,
         4,
         {DFC_MFU_PAGES_EV1_SMALL, DFC_MFU_PAGES_EV1_LARGE},
         ULTRALIGHT_BEHAVIOR},
        {DfcCardUltralightAes, 4, {DFC_MFU_PAGES_AES, 0}, ULTRALIGHT_BEHAVIOR},
        {DfcCardPlus, 16, {128, 256}, CRYPTO1_BEHAVIOR | DFC_MIFARE_HAS_LEVEL2},
        {DfcCardGen4, 16, {DFC_GEN4_BLOCKS, 0}, 0},
    };
    for(size_t i = 0; i < sizeof(shapes) / sizeof(shapes[0]); i++) {
        if(shapes[i].card_type == card_type) return &shapes[i];
    }
    return NULL;
}

static bool is_classic(uint8_t card_type) {
    return card_type >= DfcCardMini && card_type <= DfcCardClassic4K;
}

static bool is_ultralight(uint8_t card_type) {
    return card_type >= DfcCardUltralight && card_type <= DfcCardUltralightAes;
}

static bool all_zero(const void* data, size_t length) {
    const uint8_t* octets = data;
    for(size_t i = 0; i < length; i++) {
        if(octets[i]) return false;
    }
    return true;
}

size_t dfc_mifare_unit_length(uint8_t card_type) {
    const Shape* shape = shape_of(card_type);
    return shape ? shape->unit_length : 0;
}

size_t dfc_mifare_classic_sectors(size_t blocks) {
    return blocks <= 128 ? blocks / 4 : 32 + (blocks - 128) / 16;
}

size_t dfc_mifare_signature_length(uint8_t card_type) {
    return card_type == DfcCardUltralightEv1 ? DFC_MFU_SIGNATURE_EV1 :
           card_type == DfcCardUltralightAes ? DFC_MFU_SIGNATURE_AES :
                                               0;
}

static bool crypto1_is_valid(const DfcMifareFile* file) {
    uint32_t behavior = file->behavior;
    bool fixed = behavior & DFC_MIFARE_STATIC_NONCE;
    size_t blocks = file->memory_length / DFC_MFC_BLOCK_LENGTH;
    if((behavior & DFC_MIFARE_WEAK_NONCE) && fixed) return false;
    if((behavior & DFC_MIFARE_SILENT_ON_DAMAGE) && (behavior & DFC_MIFARE_REFUSES_IN_CLEAR))
        return false;
    const uint32_t fudan = DFC_MIFARE_LOOSE_OPCODES | DFC_MIFARE_SILENT_ON_DAMAGE;
    if((behavior & DFC_MIFARE_FM11RF32N) && (behavior & fudan) != fudan) return false;
    if(!fixed && (file->static_nonce || file->static_nonce_b)) return false;
    if((behavior & DFC_MIFARE_HIDDEN_SECTORS) && blocks != EXTRA_SECTOR_BLOCKS) return false;
    if(!(behavior & DFC_MIFARE_HAS_BACKDOOR_KEY) &&
       !all_zero(file->backdoor_key, sizeof(file->backdoor_key)))
        return false;
    return file->nested_seed_count == 0 ||
           (is_classic(file->card_type) &&
            file->nested_seed_count == dfc_mifare_classic_sectors(blocks));
}

static bool ultralight_is_valid(const DfcMifareFile* file) {
    const DfcMfuRecord* record = &file->ultralight;
    bool ev1 = file->card_type == DfcCardUltralightEv1;
    bool aes = file->card_type == DfcCardUltralightAes;
    size_t signature = dfc_mifare_signature_length(file->card_type);
    if(!all_zero(record->signature + signature, sizeof(record->signature) - signature))
        return false;
    if(!ev1 && !aes && !all_zero(record->version, sizeof(record->version))) return false;
    if(record->signature_lock > (aes ? DfcMfuSignatureFrozen : 0)) return false;
    for(size_t i = 0; i < DFC_MFU_COUNTERS; i++) {
        if(record->counters[i] > (ev1 || aes ? DFC_MFU_COUNTER_MAX : 0)) return false;
        if(record->counter_torn[i] && !ev1) return false;
    }
    return (!record->failed_logins[0] || ev1 || aes) && (!record->failed_logins[1] || aes);
}

static bool plus_is_valid(const DfcMifareFile* file) {
    const DfcMfpRecord* record = file->plus;
    if(!record || record->level > 3 || record->level == 2 ||
       record->personalized >> DFC_MFP_CARD_KEYS)
        return false;
    // A 2K card has no keys for the sectors it lacks.
    size_t keys = 2 * dfc_mifare_classic_sectors(file->memory_length / DFC_MFC_BLOCK_LENGTH);
    if(!all_zero(record->sector_keys[keys], (DFC_MFP_SECTOR_KEYS - keys) * DFC_MFP_KEY_LENGTH))
        return false;
    // The first octet of an ATS counts all of them.
    size_t ats = file->ats[0];
    return ats <= sizeof(file->ats) && ats != 1 &&
           all_zero(file->ats + ats, sizeof(file->ats) - ats);
}

static bool gen4_is_valid(const DfcMifareFile* file) {
    if(file->card_type != DfcCardGen4)
        return !file->store && all_zero(file->settings, sizeof(file->settings));
    DfcTypeAIdentity identity;
    return dfc_gen4_identity(file->settings, file->memory, &identity) &&
           memcmp(&identity, &file->identity, sizeof(identity)) == 0;
}

static bool known_is_valid(const DfcMifareFile* file, size_t unit_length) {
    size_t units = file->memory_length / unit_length;
    if(!file->partial) return all_zero(file->known, sizeof(file->known));
    size_t missing = 0;
    for(size_t i = 0; i < DFC_MIFARE_UNITS_MAX; i++) {
        bool known = dfc_mifare_unit_is_known(file, i);
        if(i >= units) {
            if(known) return false;
        } else if(!known) {
            if(!all_zero(file->memory + i * unit_length, unit_length)) return false;
            missing++;
        }
    }
    return missing != 0;
}

DfcModelStatus dfc_mifare_file_validate(const DfcMifareFile* file) {
    if(!file) return DfcModelMalformed;
    const Shape* shape = shape_of(file->card_type);
    if(!shape || file->behavior >> DFC_MIFARE_BEHAVIOR_COUNT) return DfcModelUnsupported;
    const DfcTypeAIdentity* identity = &file->identity;
    size_t units = file->memory_length / shape->unit_length;
    bool ultralight = is_ultralight(file->card_type);
    bool plus = file->card_type == DfcCardPlus;
    if(!file->memory || units == 0 || file->memory_length % shape->unit_length ||
       (units != shape->units[0] && units != shape->units[1]) ||
       (file->behavior & ~(uint32_t)shape->behavior) ||
       file->uid_provenance > DfcUidProvenanceUnknown)
        return DfcModelMalformed;
    bool gen4 = file->card_type == DfcCardGen4;
    if((identity->uid_length != 7 && (identity->uid_length != 4 || ultralight) &&
        (identity->uid_length != 10 || !gen4)) ||
       !all_zero(
           identity->uid + identity->uid_length, sizeof(identity->uid) - identity->uid_length) ||
       (plus && identity->sak))
        return DfcModelMalformed;
    if(!crypto1_is_valid(file) || !ultralight_is_valid(file) || !gen4_is_valid(file) ||
       (plus ? !plus_is_valid(file) : file->plus || !all_zero(file->ats, sizeof(file->ats))) ||
       !known_is_valid(file, shape->unit_length))
        return DfcModelMalformed;
    if((file->extensions_length && !file->extensions) ||
       !dfc_extensions_are_well_formed(file->extensions, file->extensions_length))
        return DfcModelMalformed;
    return DfcModelOk;
}

// ------------------------------------------------------------------- cards ---

#if DFC_ENABLE_MIFARE_EMULATOR

static const uint8_t card_types[DfcMifareTypeCount] = {
    [DfcMifareMini] = DfcCardMini,
    [DfcMifareClassic1K] = DfcCardClassic1K,
    [DfcMifareClassic4K] = DfcCardClassic4K,
    [DfcMifareUltralight] = DfcCardUltralight,
    [DfcMifareUltralightC] = DfcCardUltralightC,
    [DfcMifareUltralightEv1] = DfcCardUltralightEv1,
    [DfcMifareUltralightAes] = DfcCardUltralightAes,
    [DfcMifarePlus] = DfcCardPlus,
    [DfcMifareGen4] = DfcCardGen4,
};

DfcCardType dfc_mifare_card_type(DfcMifareType type) {
    return type < DfcMifareTypeCount ? (DfcCardType)card_types[type] : DfcCardUnknown;
}

#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI || DFC_ENABLE_MIFARE_PLUS
static DfcMfcBehavior classic_behavior(const DfcMifareFile* file) {
    uint32_t flags = file->behavior;
    DfcMfcBehavior behavior = {
        .nonce = flags & DFC_MIFARE_WEAK_NONCE   ? DfcMfcNonceWeak :
                 flags & DFC_MIFARE_STATIC_NONCE ? DfcMfcNonceStatic :
                                                   DfcMfcNonceRandom,
        .static_nonce = file->static_nonce,
        .static_nonce_b = file->static_nonce_b,
        .readable_key_b_has_access = flags & DFC_MIFARE_READABLE_KEY_B_HAS_ACCESS,
        .refuses_failed_login = flags & DFC_MIFARE_REFUSES_FAILED_LOGIN,
        .challenge_past_end = flags & DFC_MIFARE_CHALLENGE_PAST_END,
        .set_mod_type = flags & DFC_MIFARE_SET_MOD_TYPE,
        .refuses_with_5 = flags & DFC_MIFARE_REFUSES_WITH_5,
        .gen1a_backdoor = flags & DFC_MIFARE_GEN1A_BACKDOOR,
        .silent_on_damage = flags & DFC_MIFARE_SILENT_ON_DAMAGE,
        .loose_opcodes = flags & DFC_MIFARE_LOOSE_OPCODES,
        .refuses_in_clear = flags & DFC_MIFARE_REFUSES_IN_CLEAR,
        .fm11rf32n = flags & DFC_MIFARE_FM11RF32N,
        .sak_in_cascade = flags & DFC_MIFARE_SAK_IN_CASCADE,
        .has_backdoor_key = flags & DFC_MIFARE_HAS_BACKDOOR_KEY,
    };
    memcpy(behavior.backdoor_key, file->backdoor_key, sizeof(behavior.backdoor_key));
    return behavior;
}
#endif

static bool start(DfcMifareFile* file, DfcMifare* card, DfcMifareType type) {
    switch(type) {
#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI
    case DfcMifareMini:
    case DfcMifareClassic1K:
    case DfcMifareClassic4K: {
        const DfcMfcConfig config = {
            .identity = file->identity,
            .type = type == DfcMifareMini      ? DfcMfcMini :
                    type == DfcMifareClassic1K ? DfcMfc1K :
                                                 DfcMfc4K,
            .behavior = classic_behavior(file),
            .memory = file->memory,
            .block_count = file->memory_length / DFC_MFC_BLOCK_LENGTH,
            .hidden_sectors = file->behavior & DFC_MIFARE_HIDDEN_SECTORS,
            .nested_seeds = file->nested_seed_count ? file->nested_seeds : NULL,
        };
        return dfc_mifare_init_classic(card, &config);
    }
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
    case DfcMifareUltralight:
    case DfcMifareUltralightC:
    case DfcMifareUltralightEv1:
    case DfcMifareUltralightAes: {
        uint32_t flags = file->behavior;
        const DfcMfuConfig config = {
            .identity = file->identity,
            .type = (DfcMfuType)(type - DfcMifareUltralight + DfcMfuOriginal),
            .behavior =
                {
                    .ignores_unknown_commands = flags & DFC_MIFARE_IGNORES_UNKNOWN_COMMANDS,
                    .refuses_failed_login = flags & DFC_MIFARE_REFUSES_FAILED_LOGIN,
                    .refuses_read_signature = flags & DFC_MIFARE_REFUSES_READ_SIGNATURE,
                    .full_counter_takes_zero = flags & DFC_MIFARE_FULL_COUNTER_TAKES_ZERO,
                },
            .memory = file->memory,
            .page_count = file->memory_length / DFC_MFU_PAGE_LENGTH,
            .record = &file->ultralight,
        };
        return dfc_mifare_init_ultralight(card, &config);
    }
#endif
#if DFC_ENABLE_MIFARE_PLUS
    case DfcMifarePlus: {
        DfcMfpConfig config = {
            .identity = file->identity,
            .classic = classic_behavior(file),
            .has_level2 = file->behavior & DFC_MIFARE_HAS_LEVEL2,
            .memory = file->memory,
            .block_count = file->memory_length / DFC_MFC_BLOCK_LENGTH,
            .record = file->plus,
        };
        memcpy(config.ats, file->ats, sizeof(config.ats));
        return dfc_mifare_init_plus(card, &config);
    }
#endif
#if DFC_ENABLE_MIFARE_GEN4
    case DfcMifareGen4: {
        const DfcGen4Config config = {
            .memory = file->memory, .settings = file->settings, .store = file->store};
        return dfc_mifare_init_gen4(card, &config);
    }
#endif
    default:
        return false;
    }
}

uint32_t dfc_mifare_behaviors(DfcCardType type) {
    const uint32_t genuine = DFC_MIFARE_WEAK_NONCE | DFC_MIFARE_SET_MOD_TYPE |
                             DFC_MIFARE_HAS_LEVEL2;
    if(!is_classic((uint8_t)type) && type != DfcCardPlus)
        return DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES ? ULTRALIGHT_C_BEHAVIOR : 0;
    if(DFC_ENABLE_MIFARE_CLASSIC_CLONES)
        return genuine | (CLASSIC_BEHAVIOR &
                          ~(DFC_ENABLE_MIFARE_GEN1A ? 0u : (uint32_t)DFC_MIFARE_GEN1A_BACKDOOR));
    if(DFC_ENABLE_MIFARE_GEN1A || DFC_ENABLE_MIFARE_GEN4)
        return genuine | DFC_MIFARE_STATIC_NONCE | DFC_MIFARE_READABLE_KEY_B_HAS_ACCESS |
               DFC_MIFARE_REFUSES_WITH_5 |
               (DFC_ENABLE_MIFARE_GEN1A ? DFC_MIFARE_GEN1A_BACKDOOR : 0u);
    return genuine;
}

DfcModelStatus dfc_mifare_file_open(DfcMifareFile* file, DfcMifare* card) {
    if(!card) return DfcModelMalformed;
    DfcModelStatus status = dfc_mifare_file_validate(file);
    if(status != DfcModelOk) return status;
    size_t type = 0;
    while(card_types[type] != file->card_type)
        type++;
    if((dfc_mifare_types() >> type & 1) == 0 ||
       (file->behavior & ~dfc_mifare_behaviors((DfcCardType)file->card_type)) != 0 ||
       (file->nested_seed_count && !DFC_ENABLE_MIFARE_CLASSIC_CLONES))
        return DfcModelUnsupported;
    return start(file, card, (DfcMifareType)type) ? DfcModelOk : DfcModelMalformed;
}

void dfc_mifare_file_sync(DfcMifareFile* file, const DfcMifare* card) {
#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI
    // Writing block 0 of a magic card changes its UID.
    if(is_classic(file->card_type)) file->identity = card->card.classic.config.identity;
#else
    (void)card;
#endif
    if(file->card_type == DfcCardGen4)
        dfc_gen4_identity(file->settings, file->memory, &file->identity);
    if(!file->partial) return;
    // What was written since is known now.
    size_t length = dfc_mifare_unit_length(file->card_type);
    size_t units = file->memory_length / length;
    size_t missing = 0;
    for(size_t i = 0; i < units; i++) {
        if(!all_zero(file->memory + i * length, length)) dfc_mifare_unit_set_known(file, i);
        if(!dfc_mifare_unit_is_known(file, i)) missing++;
    }
    if(missing == 0) {
        file->partial = false;
        memset(file->known, 0, sizeof(file->known));
    }
}

#endif // DFC_ENABLE_MIFARE_EMULATOR

bool dfc_mifare_ultralight_state_load(
    DfcMfuRecord* record,
    const uint8_t data[DFC_MIFARE_ULTRALIGHT_STATE_LENGTH]) {
    memcpy(record->version, data, DFC_MFU_VERSION_LENGTH);
    data += DFC_MFU_VERSION_LENGTH;
    record->signature_lock = *data++;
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

void dfc_mifare_ultralight_state_store(
    const DfcMfuRecord* record,
    uint8_t data[DFC_MIFARE_ULTRALIGHT_STATE_LENGTH]) {
    memcpy(data, record->version, DFC_MFU_VERSION_LENGTH);
    data += DFC_MFU_VERSION_LENGTH;
    *data++ = record->signature_lock;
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

// ------------------------------------------------------------------ binary ---

#if DFC_ENABLE_MIFARE_FILES && DFC_ENABLE_BINARY_CODEC

enum {
    TAG_VERSION = 0x80,
    TAG_CARD = 0xA1,
    TAG_TYPE = 0x80,
    TAG_UID = 0x82,
    TAG_PROVENANCE = 0x83,
    TAG_SIGNATURE = 0x84,
    TAG_ATQA = 0x89,
    TAG_SAK = 0x8A,
    TAG_BEHAVIOR = 0x8B,
    TAG_STATIC_NONCE = 0x8C,
    TAG_ATS = 0x8D,
    TAG_MEMORY = 0x8E,
    TAG_KNOWN = 0x8F,
    TAG_ULTRALIGHT_STATE = 0x90,
    TAG_PLUS_STATE = 0x91,
    TAG_BACKDOOR_KEY = 0x92,
    TAG_NESTED_SEEDS = 0x93,
    TAG_SETTINGS = 0x94,
    TAG_STORE = 0x95,
};

// Octets throughout, so a file holds the record as it stands.
_Static_assert(sizeof(DfcMfpRecord) == 1426, "Plus record layout drifted");
_Static_assert(_Alignof(DfcMfpRecord) == 1, "Plus record is used in place");

static size_t known_length(const DfcMifareFile* file) {
    return (file->memory_length / dfc_mifare_unit_length(file->card_type) + 7) / 8;
}

#if DFC_ENABLE_DER_ENCODER

static void put_be32(uint8_t* out, uint32_t value) {
    for(size_t i = 0; i < 4; i++)
        out[i] = (uint8_t)(value >> (24 - 8 * i));
}

static void write_card(DfcTlvWriter* w, const void* context) {
    const DfcMifareFile* file = context;
    const DfcTypeAIdentity* identity = &file->identity;
    const uint8_t* signature = file->ultralight.signature;
    dfc_tlv_put_int(w, TAG_TYPE, file->card_type);
    dfc_tlv_put(w, TAG_UID, identity->uid, identity->uid_length);
    dfc_tlv_put_int(w, TAG_PROVENANCE, file->uid_provenance);
    if(!all_zero(signature, sizeof(file->ultralight.signature)))
        dfc_tlv_put(w, TAG_SIGNATURE, signature, dfc_mifare_signature_length(file->card_type));
    if(file->card_type != DfcCardGen4)
        dfc_tlv_put(w, TAG_ATQA, identity->atqa, sizeof(identity->atqa));
    if(file->card_type != DfcCardGen4 && file->card_type != DfcCardPlus)
        dfc_tlv_put(w, TAG_SAK, &identity->sak, 1);
    if(file->behavior) dfc_tlv_put_int(w, TAG_BEHAVIOR, file->behavior);
    if(file->behavior & DFC_MIFARE_STATIC_NONCE) {
        uint8_t nonces[8];
        put_be32(nonces, file->static_nonce);
        put_be32(nonces + 4, file->static_nonce_b);
        dfc_tlv_put(
            w, TAG_STATIC_NONCE, nonces, file->static_nonce == file->static_nonce_b ? 4 : 8);
    }
    if(file->ats[0]) dfc_tlv_put(w, TAG_ATS, file->ats, file->ats[0]);
    dfc_tlv_put(w, TAG_MEMORY, file->memory, file->memory_length);
    if(file->partial) dfc_tlv_put(w, TAG_KNOWN, file->known, known_length(file));
    if(dfc_mifare_signature_length(file->card_type)) {
        uint8_t state[DFC_MIFARE_ULTRALIGHT_STATE_LENGTH];
        dfc_mifare_ultralight_state_store(&file->ultralight, state);
        dfc_tlv_put(w, TAG_ULTRALIGHT_STATE, state, sizeof(state));
    }
    if(file->plus) dfc_tlv_put(w, TAG_PLUS_STATE, (const uint8_t*)file->plus, sizeof(*file->plus));
    if(file->behavior & DFC_MIFARE_HAS_BACKDOOR_KEY)
        dfc_tlv_put(w, TAG_BACKDOOR_KEY, file->backdoor_key, sizeof(file->backdoor_key));
    if(file->nested_seed_count) {
        dfc_tlv_put_byte(w, TAG_NESTED_SEEDS);
        dfc_tlv_put_length(w, 2u * file->nested_seed_count);
        for(size_t i = 0; i < file->nested_seed_count; i++) {
            dfc_tlv_put_byte(w, (uint8_t)(file->nested_seeds[i] >> 8));
            dfc_tlv_put_byte(w, (uint8_t)file->nested_seeds[i]);
        }
    }
    if(file->card_type == DfcCardGen4) {
        dfc_tlv_put(w, TAG_SETTINGS, file->settings, sizeof(file->settings));
        if(file->store && memcmp(file->store, file->memory, file->memory_length) != 0)
            dfc_tlv_put(w, TAG_STORE, file->store, file->memory_length);
    }
}

static void write_root(DfcTlvWriter* w, const void* context) {
    const DfcMifareFile* file = context;
    dfc_tlv_put_int(w, TAG_VERSION, DFC_FORMAT_VERSION);
    dfc_tlv_put_constructed(w, TAG_CARD, write_card, file);
    if(file->extensions_length) dfc_tlv_put_raw(w, file->extensions, file->extensions_length);
}

DfcModelStatus dfc_mifare_der_encode(
    const DfcMifareFile* file,
    uint8_t* out,
    size_t capacity,
    size_t* length) {
    if(!length || (!out && capacity)) return DfcModelMalformed;
    *length = 0;
    DfcModelStatus status = dfc_mifare_file_validate(file);
    if(status != DfcModelOk) return status;
    DfcTlvWriter w = {.buf = out, .cap = capacity};
    dfc_tlv_put_constructed(&w, DFC_DER_CREDENTIAL_TAG, write_root, file);
    if(w.overflow) return DfcModelCapacity;
    *length = w.len;
    return DfcModelOk;
}

#endif // DFC_ENABLE_DER_ENCODER

#if DFC_ENABLE_DER_DECODER

static uint32_t get_be32(const uint8_t* in) {
    return (uint32_t)in[0] << 24 | (uint32_t)in[1] << 16 | (uint32_t)in[2] << 8 | in[3];
}

// An optional field of exactly `want` octets.
static bool optional_octets(
    const DfcTlvFields* fields,
    uint8_t tag,
    uint8_t* out,
    size_t want,
    bool* present) {
    const uint8_t* field = dfc_tlv_find(fields, tag);
    *present = field != NULL;
    return !field || dfc_tlv_get_octets(field, want, out);
}

static bool read_behavior(const DfcTlvFields* fields, DfcMifareFile* file) {
    const uint8_t* field = dfc_tlv_find(fields, TAG_BEHAVIOR);
    uint64_t value = 0;
    if(field && (!dfc_tlv_get_uint(field, UINT32_MAX, &value) || value == 0)) return false;
    file->behavior = (uint32_t)value;

    field = dfc_tlv_find(fields, TAG_STATIC_NONCE);
    if(!field != !(file->behavior & DFC_MIFARE_STATIC_NONCE)) return false;
    if(field) {
        DfcTlvSlice nonces = dfc_tlv_body(field);
        if(nonces.len != 4 && nonces.len != 8) return false;
        file->static_nonce = file->static_nonce_b = get_be32(nonces.p);
        if(nonces.len == 8) {
            file->static_nonce_b = get_be32(nonces.p + 4);
            if(file->static_nonce_b == file->static_nonce) return false;
        }
    }
    bool present;
    return optional_octets(
               fields,
               TAG_BACKDOOR_KEY,
               file->backdoor_key,
               sizeof(file->backdoor_key),
               &present) &&
           present == ((file->behavior & DFC_MIFARE_HAS_BACKDOOR_KEY) != 0);
}

static bool read_variable(const DfcTlvFields* fields, DfcMifareFile* file) {
    const uint8_t* field = dfc_tlv_find(fields, TAG_ATS);
    if(field) {
        DfcTlvSlice ats = dfc_tlv_body(field);
        if(ats.len < 2 || ats.len > sizeof(file->ats) || ats.p[0] != ats.len) return false;
        memcpy(file->ats, ats.p, ats.len);
    }
    field = dfc_tlv_find(fields, TAG_NESTED_SEEDS);
    if(field) {
        DfcTlvSlice seeds = dfc_tlv_body(field);
        if(seeds.len == 0 || seeds.len % 2 || seeds.len / 2 > DFC_MIFARE_SECTORS_MAX) return false;
        file->nested_seed_count = (uint8_t)(seeds.len / 2);
        for(size_t i = 0; i < file->nested_seed_count; i++)
            file->nested_seeds[i] = (uint16_t)(seeds.p[2 * i] << 8 | seeds.p[2 * i + 1]);
    }
    return true;
}

static bool read_gen4(const DfcTlvFields* fields, uint8_t* data, DfcMifareFile* file) {
    bool present;
    if(!optional_octets(fields, TAG_SETTINGS, file->settings, sizeof(file->settings), &present) ||
       present != (file->card_type == DfcCardGen4))
        return false;
    if(present) {
        if(file->memory_length != DFC_GEN4_MEMORY_LENGTH) return false;
        file->identity.atqa[0] = file->settings[DfcGen4Atqa];
        file->identity.atqa[1] = file->settings[DfcGen4Atqa + 1];
        file->identity.sak = file->settings[DfcGen4Sak];
    }
    const uint8_t* field = dfc_tlv_find(fields, TAG_STORE);
    if(!field) return true;
    DfcTlvSlice store = dfc_tlv_body(field);
    if(!present || store.len != file->memory_length ||
       memcmp(store.p, file->memory, store.len) == 0)
        return false;
    file->store = data + (store.p - data);
    return true;
}

// `data` is the buffer `card` lies in, and may be written to.
static bool read_card(DfcTlvSlice card, uint8_t* data, DfcMifareFile* file) {
    static const uint8_t order[] = {
        TAG_TYPE,
        TAG_UID,
        TAG_PROVENANCE,
        TAG_SIGNATURE,
        TAG_ATQA,
        TAG_SAK,
        TAG_BEHAVIOR,
        TAG_STATIC_NONCE,
        TAG_ATS,
        TAG_MEMORY,
        TAG_KNOWN,
        TAG_ULTRALIGHT_STATE,
        TAG_PLUS_STATE,
        TAG_BACKDOOR_KEY,
        TAG_NESTED_SEEDS,
        TAG_SETTINGS,
        TAG_STORE};
    DfcTlvFields fields;
    uint64_t value;
    bool present;
    if(!dfc_tlv_fields(card, order, DFC_TLV_ORDER_LENGTH(order), &fields)) return false;

    const uint8_t* field = dfc_tlv_find(&fields, TAG_UID);
    if(!field) return false;
    DfcTlvSlice uid = dfc_tlv_body(field);
    if(uid.len > sizeof(file->identity.uid)) return false;
    memcpy(file->identity.uid, uid.p, uid.len);
    file->identity.uid_length = (uint8_t)uid.len;
    if(!dfc_tlv_get_uint(dfc_tlv_find(&fields, TAG_PROVENANCE), DfcUidProvenanceUnknown, &value))
        return false;
    file->uid_provenance = (DfcUidProvenance)value;
    // The settings of an Ultimate Magic Card hold both, the level of a Plus the SAK.
    bool gen4 = file->card_type == DfcCardGen4;
    if(!optional_octets(&fields, TAG_ATQA, file->identity.atqa, 2, &present) || present == gen4)
        return false;
    if(!optional_octets(&fields, TAG_SAK, &file->identity.sak, 1, &present) ||
       present == (gen4 || file->card_type == DfcCardPlus))
        return false;

    size_t signature = dfc_mifare_signature_length(file->card_type);
    if(!optional_octets(&fields, TAG_SIGNATURE, file->ultralight.signature, signature, &present) ||
       (present && all_zero(file->ultralight.signature, signature)))
        return false;
    uint8_t state[DFC_MIFARE_ULTRALIGHT_STATE_LENGTH];
    if(!optional_octets(&fields, TAG_ULTRALIGHT_STATE, state, sizeof(state), &present) ||
       present != (signature != 0) ||
       (present && !dfc_mifare_ultralight_state_load(&file->ultralight, state)))
        return false;
    if(!read_behavior(&fields, file) || !read_variable(&fields, file)) return false;

    field = dfc_tlv_find(&fields, TAG_MEMORY);
    if(!field) return false;
    DfcTlvSlice memory = dfc_tlv_body(field);
    file->memory = data + (memory.p - data);
    file->memory_length = memory.len;
    if(memory.len > DFC_MIFARE_MEMORY_MAX) return false;
    if(!optional_octets(&fields, TAG_KNOWN, file->known, known_length(file), &file->partial))
        return false;
    field = dfc_tlv_find(&fields, TAG_PLUS_STATE);
    if(field) {
        DfcTlvSlice plus = dfc_tlv_body(field);
        if(plus.len != sizeof(DfcMfpRecord)) return false;
        file->plus = (DfcMfpRecord*)(data + (plus.p - data));
    }
    return read_gen4(&fields, data, file);
}

static DfcModelStatus decode(DfcMifareFile* file, uint8_t* data, size_t length) {
    DfcFileInfo info;
    if(!data || length > DFC_DER_MAX_SIZE || data[0] != DFC_DER_CREDENTIAL_TAG)
        return DfcModelMalformed;
    DfcModelStatus status = dfc_file_probe_binary(data, length, &info);
    if(status != DfcModelOk) return status == DfcModelCapacity ? DfcModelMalformed : status;
    if(!shape_of(info.card_type)) return DfcModelUnsupported;
    file->card_type = info.card_type;

    static const uint8_t order[] = {TAG_VERSION, TAG_CARD};
    DfcTlvSlice input = {data, length};
    DfcTlvSlice extensions;
    DfcTlv root;
    DfcTlvFields fields;
    if(!dfc_tlv_next(&input, &root) || input.len ||
       !dfc_extensions_split(&root.body, &extensions) ||
       !dfc_tlv_fields(root.body, order, DFC_TLV_ORDER_LENGTH(order), &fields))
        return DfcModelMalformed;
    if(extensions.len) {
        file->extensions = extensions.p;
        file->extensions_length = extensions.len;
    }
    const uint8_t* card = dfc_tlv_find(&fields, TAG_CARD);
    if(!card || !read_card(dfc_tlv_body(card), data, file)) return DfcModelMalformed;
    return dfc_mifare_file_validate(file);
}

DfcModelStatus dfc_mifare_der_decode(DfcMifareFile* file, uint8_t* data, size_t length) {
    if(!file) return DfcModelMalformed;
    memset(file, 0, sizeof(*file));
    DfcModelStatus status = length ? decode(file, data, length) : DfcModelMalformed;
    if(status != DfcModelOk) memset(file, 0, sizeof(*file));
    return status;
}

#endif // DFC_ENABLE_DER_DECODER

#endif // DFC_ENABLE_MIFARE_FILES && DFC_ENABLE_BINARY_CODEC

#endif // DFC_ENABLE_MIFARE || DFC_ENABLE_MIFARE_FILES
