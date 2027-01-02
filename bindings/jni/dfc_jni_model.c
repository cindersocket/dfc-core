// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
#include "dfc_jni_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// A credential model as one run of octets, numbers with the most significant octet first. An
// optional value is a flag and, when it is set, the value. Each function here moves its part
// either way, so that the two directions cannot differ. DfcModelWriter.java has the same order.
typedef struct {
    uint8_t* octets;
    size_t capacity;
    size_t length;
    // Set when a credential is read into `octets`, clear when one is made of them.
    bool reading_credential;
    int32_t status;
    const char* part;
} Packed;

static void fail(Packed* p, int32_t status) {
    if(p->status == DFC_FFI_OK) p->status = status;
}

// The next `length` octets, or NULL after a failure.
static uint8_t* span(Packed* p, size_t length) {
    if(p->status != DFC_FFI_OK) return NULL;
    if(length > p->capacity - p->length) {
        if(!p->reading_credential || length > SIZE_MAX / 2 - p->capacity) {
            fail(p, DFC_FFI_INVALID_ARGUMENT);
            return NULL;
        }
        size_t capacity = 2 * (p->capacity + length);
        uint8_t* grown = malloc(capacity);
        if(grown == NULL) {
            fail(p, DFC_FFI_OUT_OF_MEMORY);
            return NULL;
        }
        if(p->length != 0) memcpy(grown, p->octets, p->length);
        secure_free(p->octets, p->capacity);
        p->octets = grown;
        p->capacity = capacity;
    }
    uint8_t* result = p->octets + p->length;
    p->length += length;
    return result;
}

static void move_octets(Packed* p, uint8_t* value, size_t length) {
    uint8_t* packed = span(p, length);
    if(packed == NULL) return;
    if(p->reading_credential)
        memcpy(packed, value, length);
    else
        memcpy(value, packed, length);
}

static void move_u8(Packed* p, uint8_t* value) {
    move_octets(p, value, 1);
}

static void move_u16(Packed* p, uint16_t* value) {
    uint8_t octets[2] = {(uint8_t)(*value >> 8), (uint8_t)*value};
    move_octets(p, octets, sizeof(octets));
    *value = (uint16_t)(octets[0] << 8 | octets[1]);
}

static void move_u32(Packed* p, uint32_t* value) {
    uint16_t high = (uint16_t)(*value >> 16);
    uint16_t low = (uint16_t)*value;
    move_u16(p, &high);
    move_u16(p, &low);
    *value = (uint32_t)high << 16 | low;
}

static void move_i32(Packed* p, int32_t* value) {
    uint32_t bits = (uint32_t)*value;
    move_u32(p, &bits);
    memcpy(value, &bits, sizeof(bits));
}

// A length of one octet, which the structure keeps in 32 bits.
static void move_length(Packed* p, uint32_t* value) {
    uint8_t length = (uint8_t)*value;
    move_u8(p, &length);
    *value = length;
}

static void move_optional(Packed* p, uint8_t* present, uint8_t* value, size_t length) {
    move_u8(p, present);
    if(*present) move_octets(p, value, length);
}

static void move_optional_u32(Packed* p, uint8_t* present, uint32_t* value) {
    move_u8(p, present);
    if(*present) move_u32(p, value);
}

static void move_card(Packed* p, DfcFfiCredential* credential) {
    DfcFfiCard card = {0};
    p->part = "the card";
    if(p->reading_credential) fail(p, dfc_ffi_credential_get_card(credential, &card));
    move_u32(p, &card.generation);
    move_u32(p, &card.storage);
    move_u32(p, &card.uid_provenance);
    move_length(p, &card.uid_len);
    move_octets(p, card.uid, sizeof(card.uid));
    move_optional(
        p, &card.has_hardware_version, card.hardware_version, sizeof(card.hardware_version));
    move_optional(
        p, &card.has_software_version, card.software_version, sizeof(card.software_version));
    move_optional(
        p, &card.has_static_signature, card.static_signature, sizeof(card.static_signature));
    move_u32(p, &card.nonvolatile_memory_high_water);
    move_u8(p, &card.ev2_nonfirst_resets_command_counter);
    move_optional(
        p, &card.has_production_data, card.production_data, sizeof(card.production_data));
    if(!p->reading_credential && p->status == DFC_FFI_OK)
        fail(p, dfc_ffi_credential_set_card(credential, &card));
}

static void move_keys(
    Packed* p,
    DfcFfiCredential* credential,
    int32_t owner,
    uint32_t key_set,
    uint32_t count) {
    p->part = "a key";
    for(uint32_t slot = 0; slot < count && p->status == DFC_FFI_OK; slot++) {
        DfcFfiKey key = {0};
        if(p->reading_credential)
            fail(p, dfc_ffi_credential_get_key(credential, owner, key_set, slot, &key));
        move_length(p, &key.len);
        move_octets(p, key.value, sizeof(key.value));
        move_u8(p, &key.version);
        if(!p->reading_credential && p->status == DFC_FFI_OK)
            fail(p, dfc_ffi_credential_set_key(credential, owner, key_set, slot, &key));
        dfc_ffi_secure_zero(&key, sizeof(key));
    }
}

// `auth_command`, here and in an application, is for format versions 4 and 5. The version that a
// Java credential holds has the accepted and preferred commands in its place.
static void move_picc(Packed* p, DfcFfiCredential* credential) {
    DfcFfiPiccSettings picc = {0};
    p->part = "the PICC settings";
    if(p->reading_credential) fail(p, dfc_ffi_credential_get_picc(credential, &picc));
    move_u8(p, &picc.key_settings_1);
    move_u8(p, &picc.key_settings_2);
    move_optional(p, &picc.has_auth_commands, &picc.auth_commands, 1);
    move_optional(p, &picc.has_preferred_auth_command, &picc.preferred_auth_command, 1);
    move_u32(p, &picc.num_keys);
    move_u32(p, &picc.key_len);
    move_u8(p, &picc.random_id);
    move_u8(p, &picc.random_id_legacy);
    move_u8(p, &picc.format_disabled);
    move_u8(p, &picc.ats_len);
    move_octets(p, picc.ats, sizeof(picc.ats));
    move_optional(p, &picc.has_sak, &picc.sak, 1);
    move_optional(p, &picc.has_atqa, picc.atqa, sizeof(picc.atqa));
    move_optional(p, &picc.has_sm_disable, &picc.sm_disable, 1);
    move_optional(
        p, &picc.has_ev2_capabilities, picc.ev2_capabilities, sizeof(picc.ev2_capabilities));
    uint8_t has_proximity = picc.has_proximity_key || picc.proximity_option != 0 ||
                            picc.proximity_published_response_time != 0 ||
                            picc.has_proximity_bitrate;
    move_u8(p, &has_proximity);
    if(has_proximity) {
        move_optional(p, &picc.has_proximity_key, picc.proximity_key, sizeof(picc.proximity_key));
        move_u8(p, &picc.proximity_option);
        move_optional(p, &picc.has_proximity_bitrate, &picc.proximity_bitrate, 1);
        move_u16(p, &picc.proximity_published_response_time);
    }
    move_u8(p, &picc.virtual_card_configured);
    if(picc.virtual_card_configured) {
        move_u8(p, &picc.virtual_card_installation_id_len);
        move_octets(
            p, picc.virtual_card_installation_id, sizeof(picc.virtual_card_installation_id));
        move_u8(p, &picc.virtual_card_information);
        move_octets(p, picc.virtual_card_capabilities, sizeof(picc.virtual_card_capabilities));
        move_u8(p, &picc.virtual_card_uid_len);
        move_octets(p, picc.virtual_card_uid, sizeof(picc.virtual_card_uid));
        move_octets(p, picc.virtual_card_select_mac_key, sizeof(picc.virtual_card_select_mac_key));
        move_octets(
            p,
            picc.virtual_card_select_encryption_key,
            sizeof(picc.virtual_card_select_encryption_key));
        move_u8(p, &picc.virtual_card_authentication_mandatory);
    }
    move_u8(p, &picc.virtual_card_proximity_mandatory);
    move_u8(p, &picc.has_dam_keys);
    if(picc.has_dam_keys) {
        move_octets(p, picc.dam_auth_key, sizeof(picc.dam_auth_key));
        move_octets(p, picc.dam_mac_key, sizeof(picc.dam_mac_key));
        move_octets(p, picc.dam_encryption_key, sizeof(picc.dam_encryption_key));
    }
    if(!p->reading_credential && p->status == DFC_FFI_OK)
        fail(p, dfc_ffi_credential_set_picc(credential, &picc));
    uint32_t keys = picc.num_keys;
    dfc_ffi_secure_zero(&picc, sizeof(picc));
    move_keys(p, credential, DFC_FFI_OWNER_PICC, 0, keys);
}

static void move_application(Packed* p, DfcFfiCredential* credential, uint32_t index) {
    DfcFfiApplication app = {0};
    p->part = "an application";
    if(p->reading_credential) fail(p, dfc_ffi_credential_get_application(credential, index, &app));
    move_octets(p, app.aid, sizeof(app.aid));
    move_u8(p, &app.key_settings_1);
    move_u8(p, &app.key_settings_2);
    move_optional(p, &app.has_auth_commands, &app.auth_commands, 1);
    move_optional(p, &app.has_preferred_auth_command, &app.preferred_auth_command, 1);
    move_u32(p, &app.num_keys);
    move_u32(p, &app.key_len);
    move_u8(p, &app.has_iso_file_id);
    if(app.has_iso_file_id) move_u16(p, &app.iso_file_id);
    move_length(p, &app.df_name_len);
    move_octets(p, app.df_name, sizeof(app.df_name));
    move_optional(p, &app.has_sm_disable, &app.sm_disable, 1);
    move_u8(p, &app.delete_with_app_master);
    move_optional(p, &app.has_capability_data, app.capability_data, sizeof(app.capability_data));
    move_u8(p, &app.delegated);
    if(app.delegated) {
        move_u16(p, &app.delegated_slot_number);
        move_u8(p, &app.delegated_slot_version);
        move_u16(p, &app.delegated_quota_limit);
        move_u16(p, &app.delegated_free_blocks);
        move_u8(p, &app.delegated_format_disabled);
    }
    move_u32(p, &app.num_key_sets);
    if(app.num_key_sets > sizeof(app.key_set_types)) fail(p, DFC_FFI_INVALID_ARGUMENT);
    if(app.num_key_sets != 0) {
        move_u8(p, &app.key_set_max_size);
        move_u8(p, &app.key_set_settings);
    }
    for(uint32_t i = 0; i < app.num_key_sets && p->status == DFC_FFI_OK; i++) {
        move_u8(p, &app.key_set_versions[i]);
        move_u8(p, &app.key_set_types[i]);
        move_u8(p, &app.key_set_initialized[i]);
    }
    if(!p->reading_credential && p->status == DFC_FFI_OK)
        fail(p, dfc_ffi_credential_add_application(credential, &app, &index));
    uint32_t sets = app.num_key_sets != 0 ? app.num_key_sets : 1;
    for(uint32_t set = 0; set < sets && p->status == DFC_FFI_OK; set++)
        move_keys(p, credential, (int32_t)index, set, app.num_keys);
}

static void move_sdm(Packed* p, DfcFfiFile* file) {
    move_u8(p, &file->sdm_enabled);
    if(!file->sdm_enabled) return;
    move_u8(p, &file->sdm_options);
    move_u16(p, &file->sdm_access_rights);
    move_optional_u32(p, &file->sdm_has_uid_offset, &file->sdm_uid_offset);
    move_optional_u32(p, &file->sdm_has_counter_offset, &file->sdm_counter_offset);
    move_optional_u32(p, &file->sdm_has_picc_data_offset, &file->sdm_picc_data_offset);
    move_optional_u32(p, &file->sdm_has_mac_input_offset, &file->sdm_mac_input_offset);
    move_optional_u32(p, &file->sdm_has_mac_offset, &file->sdm_mac_offset);
    move_optional_u32(p, &file->sdm_has_encrypted_file_offset, &file->sdm_encrypted_file_offset);
    move_u32(p, &file->sdm_encrypted_file_length);
    move_optional_u32(p, &file->sdm_has_counter_limit, &file->sdm_counter_limit);
    move_u32(p, &file->sdm_read_counter);
}

static void move_file(Packed* p, DfcFfiCredential* credential, uint32_t index) {
    DfcFfiFile file = {0};
    p->part = "a file";
    if(p->reading_credential) {
        fail(p, dfc_ffi_credential_get_file(credential, index, &file));
        // An encoded credential holds committed state, and the Java model has only that.
        if(file.transaction_pending || file.value_pending || file.value_pending_delta != 0)
            fail(p, DFC_FFI_UNSUPPORTED);
    }
    move_i32(p, &file.owner);
    move_u8(p, &file.number);
    move_u8(p, &file.type);
    move_u8(p, &file.comm_settings);
    move_u16(p, &file.access_rights);
    move_u8(p, &file.has_iso_file_id);
    if(file.has_iso_file_id) move_u16(p, &file.iso_file_id);
    move_u8(p, &file.additional_access_rights_count);
    if(file.additional_access_rights_count > DFC_FFI_MAX_ADDITIONAL_ACCESS_RIGHTS)
        fail(p, DFC_FFI_INVALID_ARGUMENT);
    for(size_t i = 0; i < file.additional_access_rights_count && p->status == DFC_FFI_OK; i++)
        move_u16(p, &file.additional_access_rights[i]);

    const uint8_t* data = NULL;
    switch(file.type) {
    case 0: // Standard data
    case 1: // Backup data
    case 3: // Linear record
    case 4: // Cyclic record
        if(file.type <= 1) {
            move_u32(p, &file.declared_size);
        } else {
            move_u32(p, &file.record_size);
            move_u32(p, &file.max_records);
            move_u32(p, &file.record_count);
        }
        move_u8(p, &file.contents_complete);
        move_u32(p, &file.data_len);
        uint8_t* packed = span(p, file.data_len);
        if(packed != NULL && p->reading_credential) {
            size_t length = 0;
            fail(
                p,
                dfc_ffi_credential_get_file_data(
                    credential, index, packed, file.data_len, &length));
            if(length != file.data_len) fail(p, DFC_FFI_INVALID_ARGUMENT);
        }
        data = packed;
        break;
    case 2: // Value
        move_i32(p, &file.value_lower_limit);
        move_i32(p, &file.value_upper_limit);
        move_i32(p, &file.value);
        move_u8(p, &file.limited_credit);
        move_i32(p, &file.limited_credit_value);
        break;
    case 5: // Transaction MAC
        move_u8(p, &file.transaction_mac_key_type);
        move_octets(p, file.transaction_mac_key, sizeof(file.transaction_mac_key));
        move_u8(p, &file.transaction_mac_key_version);
        move_u32(p, &file.transaction_counter);
        move_octets(p, file.transaction_mac, sizeof(file.transaction_mac));
        move_octets(p, file.previous_reader_id, sizeof(file.previous_reader_id));
        break;
    default:
        fail(p, DFC_FFI_UNSUPPORTED);
        break;
    }
    move_sdm(p, &file);
    if(!p->reading_credential && p->status == DFC_FFI_OK) {
        fail(p, dfc_ffi_credential_add_file(credential, &file, &index));
        if(p->status == DFC_FFI_OK && file.data_len != 0)
            fail(p, dfc_ffi_credential_set_file_data(credential, index, data, file.data_len));
    }
    dfc_ffi_secure_zero(&file, sizeof(file));
}

static void move_optional_fields(Packed* p, DfcFfiCredential* credential) {
    size_t length = 0;
    p->part = "the optional fields";
    if(p->reading_credential)
        fail(p, dfc_ffi_credential_get_optional_fields(credential, NULL, 0, &length));
    uint32_t packed_length = (uint32_t)length;
    move_u32(p, &packed_length);
    uint8_t* packed = span(p, packed_length);
    if(packed == NULL) return;
    if(p->reading_credential)
        fail(
            p, dfc_ffi_credential_get_optional_fields(credential, packed, packed_length, &length));
    else
        fail(p, dfc_ffi_credential_set_optional_fields(credential, packed, packed_length));
}

static void move_model(Packed* p, DfcFfiCredential* credential) {
    move_card(p, credential);
    move_picc(p, credential);
    uint32_t count = p->reading_credential ? dfc_ffi_credential_application_count(credential) : 0;
    move_u32(p, &count);
    for(uint32_t i = 0; i < count && p->status == DFC_FFI_OK; i++)
        move_application(p, credential, i);
    count = p->reading_credential ? dfc_ffi_credential_file_count(credential) : 0;
    move_u32(p, &count);
    for(uint32_t i = 0; i < count && p->status == DFC_FFI_OK; i++)
        move_file(p, credential, i);
    if(p->status == DFC_FFI_OK) move_optional_fields(p, credential);
}

static void throw_part(JNIEnv* env, const Packed* p) {
    char message[DFC_FFI_MESSAGE_MAX];
    snprintf(message, sizeof(message), "%s cannot be represented", p->part);
    throw_dfc(env, p->status, 0, 0, message);
}

JNIEXPORT jbyteArray JNICALL Java_com_cindersocket_dfc_DfcNative_credentialModel(
    JNIEnv* env,
    jclass type,
    jbyteArray content) {
    (void)type;
    DfcFfiCredential* credential = NULL;
    if(!load_credential(env, content, &credential)) return NULL;
    Packed packed = {.reading_credential = true};
    move_model(&packed, credential);
    dfc_ffi_credential_free(credential);
    jbyteArray result = NULL;
    if(packed.status == DFC_FFI_OK)
        result = make_array(env, packed.octets, packed.length);
    else
        throw_part(env, &packed);
    secure_free(packed.octets, packed.capacity);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_com_cindersocket_dfc_DfcNative_credentialBuild(
    JNIEnv* env,
    jclass type,
    jbyteArray model) {
    (void)type;
    Packed packed = {0};
    packed.octets = copy_array(env, model, &packed.capacity, false);
    if((*env)->ExceptionCheck(env)) return NULL;
    DfcFfiCredential* credential = NULL;
    DfcFfiError error = {0};
    jbyteArray result = NULL;
    packed.part = "the credential";
    fail(&packed, dfc_ffi_credential_new(&credential));
    if(packed.status == DFC_FFI_OK) move_model(&packed, credential);
    if(packed.status == DFC_FFI_OK && packed.length != packed.capacity)
        fail(&packed, DFC_FFI_INVALID_ARGUMENT);
    if(packed.status != DFC_FFI_OK) {
        throw_part(env, &packed);
    } else {
        int32_t status = dfc_ffi_credential_finish(credential, &error);
        if(status == DFC_FFI_OK)
            result = encode_credential(env, credential);
        else
            throw_dfc(env, status, error.line, 0, error.message);
    }
    secure_free(packed.octets, packed.capacity);
    dfc_ffi_credential_free(credential);
    return result;
}
