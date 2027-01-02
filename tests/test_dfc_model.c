// Cross-codec properties and negative mutations for the credential model.

#include "munit/munit.h"

#include "dfc_credential.h"
#include "dfc_der.h"
#include "dfc_model.h"
#include "dfc_port_host.h"
#include "dfc_secure_messaging.h"
#include "dfc_text.h"

#include <string.h>

_Static_assert(sizeof(((DfcApplication*)0)->iso_aid_len) == 1, "DF name length is one octet");
_Static_assert(sizeof(((DfcApplication*)0)->key_refs[0]) <= 2, "key ref uses bounded storage");
_Static_assert(sizeof(((DfcApplication*)0)->num_keys) == 1, "key count is one octet");
_Static_assert(sizeof(((DfcApplication*)0)->key_len) == 1, "key length is one octet");
#if DFC_ENABLE_KEY_SETS
_Static_assert(sizeof(((DfcApplication*)0)->key_storage_len) == 1, "stored key width is one octet");
#endif
_Static_assert(sizeof(((DfcFile*)0)->app_index) == 1, "file owner uses one octet");
#if DFC_FILE_POOL_SIZE <= UINT16_MAX
_Static_assert(sizeof(((DfcFile*)0)->data_offset) == 2, "file offset follows target pool width");
_Static_assert(sizeof(((DfcFile*)0)->data_len) == 2, "file length follows target pool width");
#endif
_Static_assert(sizeof(((DfcCredential*)0)->uid_len) == 1, "UID length is one octet");
_Static_assert(sizeof(((DfcCredential*)0)->picc_key_refs[0]) <= 2, "PICC key ref is bounded");
_Static_assert(sizeof(((DfcCredential*)0)->picc_num_keys) == 1, "PICC key count is one octet");
_Static_assert(sizeof(((DfcCredential*)0)->picc_key_len) == 1, "PICC key length is one octet");
_Static_assert(sizeof(((DfcCredential*)0)->picc_ats_len) == 1, "ATS length is one octet");
_Static_assert(sizeof(((DfcCredential*)0)->num_apps) == 1, "application count is one octet");
#if DFC_MAX_FILES <= UINT8_MAX
_Static_assert(sizeof(((DfcCredential*)0)->num_files) == 1, "target file count is one octet");
#endif
#if DFC_FILE_POOL_SIZE <= UINT16_MAX
_Static_assert(sizeof(((DfcCredential*)0)->file_pool_used) == 2, "file pool usage is bounded");
#endif
_Static_assert(sizeof(((DfcCredential*)0)->key_pool_16_count) <= 2, "key pool count is bounded");
_Static_assert(sizeof(((DfcCredential*)0)->key_pool_24_count) <= 2, "key pool count is bounded");
#if DFC_ENABLE_KEY_SETS
_Static_assert(
    sizeof(((DfcCredential*)0)->key_set_metadata_pool_used) == 2,
    "key-set metadata usage is bounded");
#endif
#if DFC_ENABLE_VIRTUAL_CARD
_Static_assert(
    sizeof(((DfcCredential*)0)->virtual_card_installation_id_len) == 1,
    "installation identifier length is one octet");
_Static_assert(
    sizeof(((DfcCredential*)0)->virtual_card_uid_len) == 1,
    "virtual UID length is one octet");
#endif
_Static_assert(
    sizeof(((DfcSecureMessaging*)0)->session_key_len) == 1,
    "session key length is one octet");

static void observe_zeroed_sm(const void* ptr, void* context) {
    bool* zeroed = context;
    const uint8_t* bytes = ptr;
    *zeroed = true;
    for(size_t index = 0; index < sizeof(DfcSecureMessaging); index++)
        *zeroed = *zeroed && bytes[index] == 0;
}

static MunitResult
    test_secure_messaging_wiped_before_free(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    const uint8_t key[DFC_AES_KEY_LENGTH] = {1};
    DfcSecureMessaging* sm =
        dfc_secure_messaging_alloc(DFC_CMD_AUTHENTICATE_AES, key, sizeof(key), NULL);
    munit_assert_not_null(sm);
    bool zeroed = false;
    dfc_host_set_free_observer(observe_zeroed_sm, &zeroed);
    dfc_secure_messaging_free(sm);
    dfc_host_set_free_observer(NULL, NULL);
    munit_assert_true(zeroed);
    return MUNIT_OK;
}

static void build_model(
    DfcCredential* credential,
    size_t uid_length,
    uint8_t picc_key_type,
    uint8_t app_key_type) {
    dfc_credential_clear(credential);
    credential->card.generation = DfcGenerationEv3;
    credential->card.storage = 8192;
    credential->uid_len = uid_length;
    for(size_t i = 0; i < uid_length; i++)
        credential->uid[i] = (uint8_t)(0x10 + i);

    credential->picc_key_settings_2 = picc_key_type | 2;
    size_t picc_key_length = dfc_credential_key_length(credential->picc_key_settings_2);
    munit_assert_true(dfc_credential_keys_resize(credential, NULL, 2, picc_key_length));
    for(size_t slot = 0; slot < 2; slot++) {
        uint8_t key[DFC_MAX_KEY_LEN];
        memset(key, (int)(0x20 + slot), sizeof(key));
        munit_assert_true(dfc_credential_set_key(credential, NULL, slot, key, picc_key_length));
    }

    const uint8_t aid[3] = {0x01, 0x00, 0x00};
    DfcApplication* app =
        dfc_credential_create_application_desfire_order(credential, aid, 0x0F, app_key_type | 2);
    munit_assert_not_null(app);
    app->has_iso_file_id = true;
    app->iso_file_id = 0x1001;
    for(size_t slot = 0; slot < app->num_keys; slot++) {
        uint8_t key[DFC_MAX_KEY_LEN];
        memset(key, (int)(0x40 + slot), sizeof(key));
        munit_assert_true(dfc_credential_set_key(credential, app, slot, key, app->key_len));
    }

    DfcFile* file = dfc_credential_create_file(credential, 0, 1);
    munit_assert_not_null(file);
    file->type = DFC_FILE_TYPE_STANDARD_DATA;
    file->access_rights = 0xEEEE;
    file->has_iso_file_id = true;
    file->iso_file_id = 0x1002;
    munit_assert_true(dfc_file_set_declared_size(file, 4));
    file->contents_complete = true;
    munit_assert_true(dfc_file_resize(credential, file, 4));
    memcpy(dfc_file_data(credential, file), "\x01\x02\x03\x04", 4);
}

static void assert_round_trips(const DfcCredential* source) {
    static uint8_t binary[DFC_DER_MAX_SIZE];
    static uint8_t binary_again[DFC_DER_MAX_SIZE];
    static char text[DFC_TEXT_MAX_SIZE];
    static char text_again[DFC_TEXT_MAX_SIZE];
    static DfcCredential copy;
    static DfcCredential decoded;
    static DfcCredential parsed;
    DfcTextError detail = {0};
    size_t binary_length = 0;
    size_t binary_again_length = 0;
    size_t text_length = 0;
    size_t text_again_length = 0;

    munit_assert_int(dfc_credential_validate_model(source), ==, DfcModelOk);
    dfc_credential_copy_model(&copy, source);
    munit_assert_int(dfc_credential_validate_model(&copy), ==, DfcModelOk);

    munit_assert_int(dfc_der_encode(source, binary, sizeof(binary), &binary_length), ==, DfcDerOk);
    munit_assert_int(dfc_der_decode(&decoded, binary, binary_length), ==, DfcDerOk);
    munit_assert_int(
        dfc_der_encode(&decoded, binary_again, sizeof(binary_again), &binary_again_length),
        ==,
        DfcDerOk);
    munit_assert_size(binary_again_length, ==, binary_length);
    munit_assert_memory_equal(binary_length, binary_again, binary);

    munit_assert_int(dfc_text_write(source, text, sizeof(text), &text_length), ==, DfcTextOk);
    munit_assert_int(dfc_text_parse(&parsed, text, text_length, &detail), ==, DfcTextOk);
    munit_assert_int(
        dfc_text_write(&parsed, text_again, sizeof(text_again), &text_again_length),
        ==,
        DfcTextOk);
    munit_assert_size(text_again_length, ==, text_length);
    munit_assert_memory_equal(text_length, text_again, text);

    munit_assert_int(
        dfc_der_encode(&copy, binary_again, sizeof(binary_again), &binary_again_length),
        ==,
        DfcDerOk);
    munit_assert_size(binary_again_length, ==, binary_length);
    munit_assert_memory_equal(binary_length, binary_again, binary);

    munit_assert_int(
        dfc_der_encode(&parsed, binary_again, sizeof(binary_again), &binary_again_length),
        ==,
        DfcDerOk);
    munit_assert_size(binary_again_length, ==, binary_length);
    munit_assert_memory_equal(binary_length, binary_again, binary);

    munit_assert_int(
        dfc_text_write(&decoded, text_again, sizeof(text_again), &text_again_length),
        ==,
        DfcTextOk);
    munit_assert_size(text_again_length, ==, text_length);
    munit_assert_memory_equal(text_length, text_again, text);
}

static MunitResult test_copy_preserves_complete_value(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static DfcCredential source;
    static DfcCredential copy;
    memset(&source, 0xA5, sizeof(source));
    dfc_credential_clear(&source);

    // Poison inactive tails to represent future inline fields. Copying only the
    // active model would silently drop them.
    memset(
        source.apps + source.num_apps,
        0x3C,
        sizeof(source.apps) - (source.num_apps * sizeof(source.apps[0])));
    memset(
        source.files + source.num_files,
        0xC3,
        sizeof(source.files) - (source.num_files * sizeof(source.files[0])));
    memset(
        source.file_pool + source.file_pool_used,
        0x5A,
        sizeof(source.file_pool) - source.file_pool_used);
    memset(
        source.key_pool + ((size_t)source.key_pool_16_count * 16u),
        0xA5,
        sizeof(source.key_pool) - dfc_credential_key_pool_used(&source));
#if DFC_ENABLE_KEY_SETS
    memset(
        source.key_set_metadata_pool + source.key_set_metadata_pool_used,
        0x69,
        sizeof(source.key_set_metadata_pool) - source.key_set_metadata_pool_used);
#endif

    memset(&copy, 0, sizeof(copy));
    dfc_credential_copy_model(&copy, &source);
    munit_assert_memory_equal(sizeof(source), &copy, &source);
    return MUNIT_OK;
}

static void assert_model_rejected(const DfcCredential* credential) {
    static uint8_t binary[DFC_DER_MAX_SIZE];
    static char text[DFC_TEXT_MAX_SIZE];
    size_t length = 0;
    munit_assert_int(dfc_credential_validate_model(credential), ==, DfcModelMalformed);
    munit_assert_int(
        dfc_der_encode(credential, binary, sizeof(binary), &length), ==, DfcDerMalformed);
    munit_assert_int(
        dfc_text_write(credential, text, sizeof(text), &length), ==, DfcTextMalformed);
}

static bool access_nibble_is_valid_for_keys(uint8_t nibble, size_t key_count) {
    return nibble >= DFC_ACCESS_FREE || nibble < key_count;
}

static bool ordinary_access_rights_are_valid(uint16_t rights, size_t key_count) {
    for(size_t shift = 0; shift < 16; shift += 4) {
        if(!access_nibble_is_valid_for_keys((uint8_t)(rights >> shift) & 0x0F, key_count)) {
            return false;
        }
    }
    return true;
}

static MunitResult test_serialized_domain_sweeps(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential source;
    build_model(&source, DFC_DESFIRE_UID_LEN, DFC_KEY_TYPE_AES, DFC_KEY_TYPE_AES);

    for(unsigned value = 0; value <= UINT8_MAX; value++) {
        DfcCredential candidate;
        dfc_credential_copy_model(&candidate, &source);
        candidate.files[0].comm_settings = (uint8_t)value;
        // A genuine EV3 stores every mode value 0-3 and the additional-access-rights flag
        // (bit 7). It also stores the SDM flag (bit 6) at creation, before the file has any
        // SDM state (hardware_physical_ev3_2k_create_comm_bytes.vec).
        const unsigned sdm = DFC_ENABLE_SDM ? DFC_SDM_ENABLED_MASK : 0;
        bool valid = (value & ~(DFC_COMM_MODE_MASK | DFC_FILE_OPTION_ADDITIONAL_RIGHTS | sdm)) ==
                     0;
        munit_assert_int(
            dfc_credential_validate_model(&candidate), ==, valid ? DfcModelOk : DfcModelMalformed);
    }

    for(uint32_t rights = 0; rights <= UINT16_MAX; rights++) {
        DfcCredential candidate;
        dfc_credential_copy_model(&candidate, &source);
        candidate.files[0].access_rights = (uint16_t)rights;
        munit_assert_int(
            dfc_credential_validate_model(&candidate),
            ==,
            ordinary_access_rights_are_valid((uint16_t)rights, 2) ? DfcModelOk :
                                                                    DfcModelMalformed);
    }

    DfcCredential value_file;
    dfc_credential_copy_model(&value_file, &source);
    DfcFile* value = &value_file.files[0];
    munit_assert_true(dfc_file_resize(&value_file, value, 0));
    value->type = DFC_FILE_TYPE_VALUE;
    value->contents_complete = false;
    value->state.value.lower_limit = -1;
    value->state.value.upper_limit = 1;
    value->state.value.current = 0;
    for(unsigned setting = 0; setting <= UINT8_MAX; setting++) {
        value->state.value.limited_credit = (uint8_t)setting;
        munit_assert_int(
            dfc_credential_validate_model(&value_file),
            ==,
            setting <= 3 ? DfcModelOk : DfcModelMalformed);
    }

#if DFC_ENABLE_TRANSACTION_MAC
    DfcCredential transaction_mac;
    dfc_credential_copy_model(&transaction_mac, &source);
    DfcFile* transaction_file = &transaction_mac.files[0];
    munit_assert_true(dfc_file_resize(&transaction_mac, transaction_file, 0));
    transaction_file->type = DFC_FILE_TYPE_TRANSACTION_MAC;
    transaction_file->contents_complete = false;
    transaction_file->state.transaction_mac.key_type = DFC_TRANSACTION_MAC_KEY_TYPE_AES;
    transaction_file->access_rights = 0xEFFE;
    munit_assert_int(dfc_credential_validate_model(&transaction_mac), ==, DfcModelOk);

    for(unsigned value = 0; value <= UINT8_MAX; value++) {
        transaction_file->state.transaction_mac.key_type = (uint8_t)value;
        munit_assert_int(
            dfc_credential_validate_model(&transaction_mac),
            ==,
            value == DFC_TRANSACTION_MAC_KEY_TYPE_AES ? DfcModelOk : DfcModelMalformed);
    }

    transaction_file->state.transaction_mac.key_type = DFC_TRANSACTION_MAC_KEY_TYPE_AES;
    for(uint32_t rights = 0; rights <= UINT16_MAX; rights++) {
        transaction_file->access_rights = (uint16_t)rights;
        bool valid = ordinary_access_rights_are_valid((uint16_t)rights, 2) &&
                     (((rights >> 8) & 0x0F) == DFC_ACCESS_DENY);
        munit_assert_int(
            dfc_credential_validate_model(&transaction_mac),
            ==,
            valid ? DfcModelOk : DfcModelMalformed);
    }
#endif

#if DFC_ENABLE_SDM
    DfcCredential sdm;
    dfc_credential_copy_model(&sdm, &source);
    DfcFile* sdm_file = &sdm.files[0];
    dfc_file_sdm_flag_set(sdm_file, DfcSdmFlagEnabled, true);
    sdm_file->comm_settings = DFC_SDM_ENABLED_MASK | DFC_COMM_PLAIN;
    sdm_file->state.data.sdm.access_rights = 0xEFFE;
    const uint8_t sdm_option_mask = DFC_SDM_UID_MIRROR_MASK | DFC_SDM_COUNTER_MIRROR_MASK |
                                    DFC_SDM_COUNTER_LIMIT_MASK | DFC_SDM_ENCRYPTED_FILE_MASK |
                                    DFC_SDM_ASCII_ENCODING_MASK;
    for(unsigned options = 0; options <= UINT8_MAX; options++) {
        sdm_file->state.data.sdm.options = (uint8_t)options;
        munit_assert_int(
            dfc_credential_validate_model(&sdm),
            ==,
            (options & ~sdm_option_mask) == 0 ? DfcModelOk : DfcModelMalformed);
    }
    sdm_file->state.data.sdm.options = 0;
    for(uint32_t rights = 0; rights <= UINT16_MAX; rights++) {
        sdm_file->state.data.sdm.access_rights = (uint16_t)rights;
        uint8_t meta = (uint8_t)(rights >> 12);
        uint8_t file_read = (uint8_t)(rights >> 8) & 0x0F;
        uint8_t reserved = (uint8_t)(rights >> 4) & 0x0F;
        uint8_t counter = (uint8_t)rights & 0x0F;
        bool valid = access_nibble_is_valid_for_keys(meta, 2) &&
                     access_nibble_is_valid_for_keys(file_read, 2) &&
                     reserved == DFC_ACCESS_DENY && access_nibble_is_valid_for_keys(counter, 2);
        munit_assert_int(
            dfc_credential_validate_model(&sdm), ==, valid ? DfcModelOk : DfcModelMalformed);
    }
#endif
    return MUNIT_OK;
}

static MunitResult test_valid_matrix(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    const size_t uid_lengths[] = {
        DFC_DESFIRE_UID_SHORT_LEN, DFC_DESFIRE_UID_LEN, DFC_DESFIRE_UID_LONG_LEN};
    const uint8_t key_types[] = {DFC_KEY_TYPE_DES_2K3DES, DFC_KEY_TYPE_3K3DES, DFC_KEY_TYPE_AES};
    DfcCredential credential;
    for(size_t uid = 0; uid < sizeof(uid_lengths) / sizeof(uid_lengths[0]); uid++) {
        for(size_t picc = 0; picc < sizeof(key_types) / sizeof(key_types[0]); picc++) {
            for(size_t app = 0; app < sizeof(key_types) / sizeof(key_types[0]); app++) {
                build_model(&credential, uid_lengths[uid], key_types[picc], key_types[app]);
                assert_round_trips(&credential);
            }
        }
    }
    return MUNIT_OK;
}

#if DFC_ENABLE_KEY_SETS
static MunitResult test_mixed_key_set_matrix(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    const uint8_t active_types[] = {DFC_KEY_TYPE_AES, DFC_KEY_TYPE_3K3DES};
    const uint8_t set_types[][3] = {
        {DFC_KEY_SET_TYPE_AES, DFC_KEY_SET_TYPE_3K3DES, DFC_KEY_SET_TYPE_2K3DES},
        {DFC_KEY_SET_TYPE_3K3DES, DFC_KEY_SET_TYPE_AES, DFC_KEY_SET_TYPE_2K3DES},
    };
    for(size_t variant = 0; variant < 2; variant++) {
        DfcCredential credential;
        build_model(&credential, DFC_DESFIRE_UID_LEN, DFC_KEY_TYPE_AES, active_types[variant]);
        DfcApplication* app = &credential.apps[0];
        munit_assert_true(dfc_credential_key_sets_resize(
            &credential,
            app,
            3,
            2,
            dfc_credential_key_length(app->key_settings_2),
            DFC_KEY_SET_MAXIMUM_24_BYTE));
        for(size_t set = 0; set < 3; set++) {
            *dfc_credential_key_set_type(&credential, app, set) = set_types[variant][set];
            munit_assert_true(dfc_credential_key_set_set_initialized(&credential, app, set, true));
            size_t width = dfc_key_set_type_length(set_types[variant][set]);
            for(size_t slot = 0; slot < app->num_keys; slot++) {
                uint8_t key[DFC_MAX_KEY_LEN];
                memset(key, (int)(0x50 + set * 4 + slot), width);
                munit_assert_true(
                    dfc_credential_set_key_in_set(&credential, app, set, slot, key, width));
            }
        }
        assert_round_trips(&credential);
    }
    return MUNIT_OK;
}

static MunitResult
    test_roll_key_set_updates_active_type(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential credential;
    build_model(&credential, DFC_DESFIRE_UID_LEN, DFC_KEY_TYPE_AES, DFC_KEY_TYPE_AES);
    DfcApplication* app = &credential.apps[0];
    munit_assert_true(dfc_credential_key_sets_resize(
        &credential, app, 2, 2, DFC_AES_KEY_LENGTH, DFC_KEY_SET_MAXIMUM_24_BYTE));
    *dfc_credential_key_set_type(&credential, app, 0) = DFC_KEY_SET_TYPE_AES;
    *dfc_credential_key_set_type(&credential, app, 1) = DFC_KEY_SET_TYPE_3K3DES;
    *dfc_credential_key_set_version(&credential, app, 0) = 0x11;
    *dfc_credential_key_set_version(&credential, app, 1) = 0x22;
    munit_assert_true(dfc_credential_key_set_set_initialized(&credential, app, 0, false));
    munit_assert_true(dfc_credential_key_set_set_initialized(&credential, app, 1, true));
    *dfc_credential_key_version_in_set(&credential, app, 0, 0) = 0x31;
    *dfc_credential_key_version_in_set(&credential, app, 1, 0) = 0x42;
    uint8_t expected_target[DFC_KEY_SET_MAXIMUM_24_BYTE];
    memset(expected_target, 0xA5, sizeof(expected_target));
    munit_assert_true(dfc_credential_set_key_in_set(
        &credential, app, 1, 0, expected_target, sizeof(expected_target)));

    munit_assert_true(dfc_credential_roll_key_set(&credential, app, 1));
    munit_assert_size(app->key_len, ==, DFC_KEY_SET_MAXIMUM_24_BYTE);
    munit_assert_uint8(app->key_settings_2 & DFC_KEY_TYPE_MASK, ==, DFC_KEY_TYPE_3K3DES);
    munit_assert_uint8(
        *dfc_credential_key_set_type(&credential, app, 0), ==, DFC_KEY_SET_TYPE_3K3DES);
    munit_assert_uint8(*dfc_credential_key_set_version(&credential, app, 0), ==, 0x22);
    munit_assert_true(dfc_credential_key_set_is_initialized(&credential, app, 0));
    munit_assert_false(dfc_credential_key_set_is_initialized(&credential, app, 1));
    munit_assert_uint8(*dfc_credential_key_version_in_set(&credential, app, 0, 0), ==, 0x42);
    munit_assert_memory_equal(
        DFC_KEY_SET_MAXIMUM_24_BYTE,
        dfc_credential_key_in_set_const(&credential, app, 0, 0),
        expected_target);
    munit_assert_int(dfc_credential_validate_model(&credential), ==, DfcModelOk);
    return MUNIT_OK;
}
#endif

static MunitResult test_shared_primitive_boundaries(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    for(size_t length = 0; length <= DFC_DESFIRE_UID_MAX_LENGTH + 1; length++) {
        bool expected = length == DFC_DESFIRE_UID_SHORT_LEN || length == DFC_DESFIRE_UID_LEN ||
                        length == DFC_DESFIRE_UID_LONG_LEN;
        munit_assert_int(dfc_uid_length_is_valid(length), ==, expected);
    }
    const uint16_t reserved[] = {0x0000, 0x3F00, 0x3FFF, 0xFFFF};
    for(size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
        munit_assert_true(dfc_iso_file_id_is_reserved(reserved[i]));
    }
    munit_assert_false(dfc_iso_file_id_is_reserved(0x0001));
    munit_assert_false(dfc_iso_file_id_is_reserved(0x3EFF));
    munit_assert_false(dfc_iso_file_id_is_reserved(0x3F01));
    munit_assert_false(dfc_iso_file_id_is_reserved(0xFFFE));
    for(unsigned type = 0; type <= UINT8_MAX; type++) {
        size_t expected =
            type == DFC_KEY_SET_TYPE_3K3DES ?
                24 :
                (type == DFC_KEY_SET_TYPE_2K3DES || type == DFC_KEY_SET_TYPE_AES ? 16 : 0);
        munit_assert_size(dfc_key_set_type_length((uint8_t)type), ==, expected);
    }
    uint8_t left[32];
    uint8_t right[32];
    for(size_t index = 0; index < sizeof(left); index++) {
        left[index] = (uint8_t)index;
    }
    memcpy(right, left, sizeof(right));
    munit_assert_true(dfc_ct_equal(left, right, sizeof(left)));
    munit_assert_true(dfc_ct_equal(left, right, 0));
    for(size_t length = 1; length <= sizeof(left); length++) {
        for(size_t mismatch = 0; mismatch < length; mismatch++) {
            right[mismatch] ^= 1;
            munit_assert_false(dfc_ct_equal(left, right, length));
            right[mismatch] ^= 1;
        }
        if(length < sizeof(left)) {
            right[length] ^= 1;
            munit_assert_true(dfc_ct_equal(left, right, length));
            right[length] ^= 1;
        }
    }
    dfc_secure_wipe(right, sizeof(right));
    munit_assert_memory_equal(sizeof(right), right, ((uint8_t[32]){0}));
    return MUNIT_OK;
}

static MunitResult test_invalid_mutations(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential source;
    build_model(&source, DFC_DESFIRE_UID_LEN, DFC_KEY_TYPE_3K3DES, DFC_KEY_TYPE_AES);
    munit_assert_int(dfc_credential_validate_model(&source), ==, DfcModelOk);

    const uint16_t reserved[] = {0x0000, 0x3F00, 0x3FFF, 0xFFFF};
    for(size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
        DfcCredential bad;
        dfc_credential_copy_model(&bad, &source);
        bad.apps[0].iso_file_id = reserved[i];
        assert_model_rejected(&bad);
        dfc_credential_copy_model(&bad, &source);
        bad.files[0].iso_file_id = reserved[i];
        assert_model_rejected(&bad);
    }

#if DFC_ENABLE_VIRTUAL_CARD
    const size_t invalid_uid_lengths[] = {0, 1, 3, 5, 6, 8, 9, 11};
    for(size_t i = 0; i < sizeof(invalid_uid_lengths) / sizeof(invalid_uid_lengths[0]); i++) {
        DfcCredential bad;
        dfc_credential_copy_model(&bad, &source);
        bad.virtual_card_configured = true;
        bad.virtual_card_uid_len = invalid_uid_lengths[i];
        assert_model_rejected(&bad);
    }
#endif

    DfcCredential bad;
    dfc_credential_copy_model(&bad, &source);
    bad.picc_key_refs[0] = (DfcKeyRef)(bad.key_pool_16_count + 1u);
    assert_model_rejected(&bad);

    dfc_credential_copy_model(&bad, &source);
    bad.apps[0].key_refs[0] = (DfcKeyRef)(bad.key_pool_16_count + 1u);
    assert_model_rejected(&bad);

    dfc_credential_copy_model(&bad, &source);
    bad.files[0].data_offset = bad.file_pool_used;
    assert_model_rejected(&bad);

    dfc_credential_copy_model(&bad, &source);
    bad.key_pool_16_count = (uint16_t)(DFC_KEY_POOL_SIZE / 16u);
    bad.key_pool_24_count = 1u;
    assert_model_rejected(&bad);

    // Orphaned non-zero pool entry with zero live references must be rejected
    // whether or not key sets are compiled in.
    dfc_credential_copy_model(&bad, &source);
    bad.key_pool_24_count = 1u;
    assert_model_rejected(&bad);

#if DFC_ENABLE_KEY_SETS
    dfc_credential_copy_model(&bad, &source);
    DfcApplication* app = &bad.apps[0];
    munit_assert_true(dfc_credential_key_sets_resize(&bad, app, 2, 2, 16, 24));
    *dfc_credential_key_set_type(&bad, app, 0) = DFC_KEY_SET_TYPE_AES;
    *dfc_credential_key_set_type(&bad, app, 1) = 0xFF;
    assert_model_rejected(&bad);

    dfc_credential_copy_model(&bad, &source);
    app = &bad.apps[0];
    munit_assert_true(dfc_credential_key_sets_resize(&bad, app, 2, 2, 16, 16));
    app->key_settings_2 =
        (uint8_t)((app->key_settings_2 & ~DFC_KEY_TYPE_MASK) | DFC_KEY_TYPE_3K3DES);
    app->key_len = 24;
    *dfc_credential_key_set_type(&bad, app, 0) = DFC_KEY_SET_TYPE_3K3DES;
    *dfc_credential_key_set_type(&bad, app, 1) = DFC_KEY_SET_TYPE_AES;
    munit_assert_true(dfc_credential_key_set_set_initialized(&bad, app, 0, true));
    munit_assert_true(dfc_credential_key_set_set_initialized(&bad, app, 1, true));
    assert_model_rejected(&bad);
#endif

#if DFC_ENABLE_SDM
    dfc_credential_copy_model(&bad, &source);
    DfcFile* file = &bad.files[0];
    dfc_file_sdm_flag_set(file, DfcSdmFlagEnabled, true);
    dfc_file_sdm_flag_set(file, DfcSdmFlagEncryptedFile, true);
    file->state.data.sdm.encrypted_file_offset = 2;
    file->state.data.sdm.encrypted_file_length = UINT32_MAX;
    assert_model_rejected(&bad);
#endif
    return MUNIT_OK;
}

static MunitResult test_declared_size_is_data_only(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcFile file = {0};
    uint32_t size = UINT32_MAX;

    file.type = DFC_FILE_TYPE_STANDARD_DATA;
    munit_assert_true(dfc_file_set_declared_size(&file, 0xFFFFFFu));
    munit_assert_true(dfc_file_get_declared_size(&file, &size));
    munit_assert_uint32(size, ==, 0xFFFFFFu);

    file.type = DFC_FILE_TYPE_VALUE;
    file.state.value.current = 42;
    munit_assert_false(dfc_file_set_declared_size(&file, 12));
    munit_assert_int32(file.state.value.current, ==, 42);
    size = UINT32_MAX;
    munit_assert_false(dfc_file_get_declared_size(&file, &size));
    munit_assert_uint32(size, ==, UINT32_MAX);
    return MUNIT_OK;
}

static MunitResult
    test_model_indexing_and_format_boundaries(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static DfcCredential credential;
    dfc_credential_clear(&credential);

    DfcApplication outside = {0};
    munit_assert_size(dfc_credential_application_index(&credential, NULL), ==, SIZE_MAX);
    munit_assert_size(dfc_credential_application_index(&credential, &outside), ==, SIZE_MAX);

    const uint8_t aes_aid[3] = {0x01, 0x02, 0x03};
    DfcApplication* aes = dfc_credential_create_application_desfire_order(
        &credential, aes_aid, 0x0F, DFC_KEY_TYPE_AES);
    munit_assert_not_null(aes);
    munit_assert_uint8(aes->auth_command, ==, DFC_CMD_AUTHENTICATE_AES);
    munit_assert_size(dfc_credential_application_index(&credential, aes), ==, 0);
    munit_assert_null(dfc_credential_create_application_desfire_order(
        &credential, aes_aid, 0x0F, DFC_KEY_TYPE_AES));

    const uint8_t iso_aid[3] = {0x04, 0x05, 0x06};
    DfcApplication* iso = dfc_credential_create_application_desfire_order(
        &credential, iso_aid, 0x0F, DFC_KEY_TYPE_3K3DES);
    munit_assert_not_null(iso);
    munit_assert_uint8(iso->auth_command, ==, DFC_CMD_AUTHENTICATE_ISO);

    const uint8_t d40_aid[3] = {0x07, 0x08, 0x09};
    DfcApplication* d40 = dfc_credential_create_application_desfire_order(
        &credential, d40_aid, 0x0F, DFC_KEY_TYPE_DES_2K3DES);
    munit_assert_not_null(d40);
    munit_assert_uint8(d40->auth_command, ==, DFC_CMD_AUTHENTICATE_LEGACY);

    dfc_credential_reset_application(NULL);
    munit_assert_null(dfc_credential_get_application_const(&credential, credential.num_apps));
    munit_assert_ptr_equal(dfc_credential_get_primary_application_const(&credential), aes);
    const uint8_t missing_aid[3] = {0xAA, 0xBB, 0xCC};
    munit_assert_null(dfc_credential_find_application(&credential, missing_aid));
    uint8_t saved_num_apps = credential.num_apps;
    credential.num_apps = DFC_MAX_APPS;
    munit_assert_null(dfc_credential_create_application_desfire_order(
        &credential, missing_aid, 0x0F, DFC_KEY_TYPE_AES));
    credential.num_apps = saved_num_apps;
    munit_assert_null(dfc_credential_create_application_desfire_order(
        &credential,
        missing_aid,
        0x0F,
        (uint8_t)(DFC_KEY_TYPE_AES | (DFC_EV1_MAX_KEYS_PER_APP + 1u))));
    munit_assert_false(dfc_credential_delete_application_at(&credential, credential.num_apps));

    munit_assert_null(dfc_credential_create_file(&credential, credential.num_apps, 1));
    DfcFile* file = dfc_credential_create_file(&credential, 0, 1);
    munit_assert_not_null(file);
    munit_assert_null(dfc_credential_create_file(&credential, 0, 1));
    uint8_t saved_num_files = credential.num_files;
    credential.num_files = DFC_MAX_FILES;
    munit_assert_null(dfc_credential_create_file(&credential, 0, 2));
    credential.num_files = saved_num_files;

    munit_assert_null(dfc_file_data(NULL, file));
    munit_assert_null(dfc_file_data(&credential, NULL));
    munit_assert_null(dfc_file_data(&credential, file));
    file->data_offset = 0;
    file->data_len = 1;
    munit_assert_null(dfc_file_data(&credential, file));
    credential.file_pool_used = 4;
    file->data_offset = 1;
    file->data_len = 2;
    credential.file_pool[1] = 0xA5;
    munit_assert_ptr_equal(dfc_file_data(&credential, file), credential.file_pool + 1);

    uint8_t app_key[16];
    memset(app_key, 0xCC, sizeof(app_key));
    munit_assert_true(dfc_credential_keys_resize(&credential, &credential.apps[0], 1, 16));
    munit_assert_true(dfc_credential_set_key(&credential, &credential.apps[0], 0, app_key, 16));
    uint8_t expected_picc_key[16];
    memset(expected_picc_key, 0x5A, sizeof(expected_picc_key));
    munit_assert_true(dfc_credential_set_key(&credential, NULL, 0, expected_picc_key, 8));
#if DFC_ENABLE_KEY_SETS
    credential.key_set_metadata_pool_used = 4;
    memset(credential.key_set_metadata_pool, 0xA5, 4);
#endif
    dfc_credential_format_picc(&credential);
    munit_assert_size(dfc_credential_key_pool_used(&credential), ==, 16);
    munit_assert_memory_equal(
        8, dfc_credential_key_const(&credential, NULL, 0), expected_picc_key);
    munit_assert_uint8(credential.num_apps, ==, 0);
    munit_assert_uint8(credential.num_files, ==, 0);
    munit_assert_size(credential.file_pool_used, ==, 0);

    munit_assert_true(dfc_credential_keys_resize(&credential, NULL, 0, 0));
    dfc_credential_format_picc(&credential);
    munit_assert_size(dfc_credential_key_pool_used(&credential), ==, 0);
    return MUNIT_OK;
}

#if DFC_ENABLE_SDM
static MunitResult test_sdm_flags_are_independent(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const DfcSdmFlag flags[] = {
        DfcSdmFlagEnabled,
        DfcSdmFlagUidOffset,
        DfcSdmFlagCounterOffset,
        DfcSdmFlagPiccDataOffset,
        DfcSdmFlagMacInputOffset,
        DfcSdmFlagEncryptedFile,
        DfcSdmFlagMacOffset,
        DfcSdmFlagCounterLimit,
    };
    DfcFile file = {.type = DFC_FILE_TYPE_STANDARD_DATA};
    for(size_t index = 0; index < sizeof(flags) / sizeof(flags[0]); index++) {
        dfc_file_sdm_flag_set(&file, flags[index], true);
        munit_assert_uint8(file.state.data.sdm.flags, ==, (uint8_t)flags[index]);
        munit_assert_true(dfc_file_sdm_flag_is_set(&file, flags[index]));
        dfc_file_sdm_flag_set(&file, flags[index], false);
        munit_assert_uint8(file.state.data.sdm.flags, ==, 0);
    }
    file.type = DFC_FILE_TYPE_BACKUP_DATA;
    dfc_file_sdm_flag_set(&file, DfcSdmFlagEnabled, true);
    munit_assert_uint8(file.state.data.sdm.flags, ==, 0);
    munit_assert_false(dfc_file_sdm_flag_is_set(&file, DfcSdmFlagEnabled));
    return MUNIT_OK;
}
#endif

// A binary that is handed a model checks the layout before it looks at the model.
static MunitResult test_accepting_a_handed_model(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential model;
    build_model(&model, DFC_DESFIRE_UID_LEN, DFC_KEY_TYPE_3K3DES, DFC_KEY_TYPE_AES);
    munit_assert_int(dfc_model_accept(&model, DFC_MODEL_LAYOUT), ==, DfcModelOk);
    munit_assert_int(dfc_model_accept(&model, DFC_MODEL_LAYOUT + 1u), ==, DfcModelUnsupported);
    munit_assert_int(dfc_model_accept(NULL, DFC_MODEL_LAYOUT + 1u), ==, DfcModelUnsupported);
    munit_assert_int(dfc_model_accept(NULL, DFC_MODEL_LAYOUT), ==, DfcModelMalformed);
    model.num_apps = DFC_MAX_APPS + 1u;
    munit_assert_int(dfc_model_accept(&model, DFC_MODEL_LAYOUT), ==, DfcModelMalformed);
#if DFC_ENABLE_DELEGATED_APPLICATIONS
    build_model(&model, DFC_DESFIRE_UID_LEN, DFC_KEY_TYPE_3K3DES, DFC_KEY_TYPE_AES);
    model.picc_delegated_slot_count = DFC_DELEGATED_EMPTY_SLOTS + 1;
    munit_assert_int(dfc_model_accept(&model, DFC_MODEL_LAYOUT), ==, DfcModelMalformed);
#endif
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/accepting-a-handed-model",
     test_accepting_a_handed_model,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/secure-messaging-wiped-before-free",
     test_secure_messaging_wiped_before_free,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/valid-matrix", test_valid_matrix, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/serialized-domain-sweeps",
     test_serialized_domain_sweeps,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#if DFC_ENABLE_KEY_SETS
    {"/mixed-key-set-matrix", test_mixed_key_set_matrix, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/roll-key-set-updates-active-type",
     test_roll_key_set_updates_active_type,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
    {"/shared-primitive-boundaries",
     test_shared_primitive_boundaries,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/copy-preserves-complete-value",
     test_copy_preserves_complete_value,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/invalid-mutations", test_invalid_mutations, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/declared-size-is-data-only",
     test_declared_size_is_data_only,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/model-indexing-and-format-boundaries",
     test_model_indexing_and_format_boundaries,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#if DFC_ENABLE_SDM
    {"/sdm-flags-are-independent",
     test_sdm_flags_are_independent,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {
    "/dfc_model",
    tests,
    NULL,
    1,
    MUNIT_SUITE_OPTION_NONE,
};

int main(int argc, char* argv[MUNIT_ARRAY_PARAM(argc + 1)]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
