#include "dfc_jni_internal.h"

#include <stdlib.h>

#include "dfc_ffi_layout.h"

JNIEXPORT jlong JNICALL
    Java_com_cindersocket_dfc_DfcNative_expectedLayoutFingerprint(JNIEnv* env, jclass type) {
    (void)env;
    (void)type;
    return (jlong)dfc_ffi_expected_layout_fingerprint();
}

JNIEXPORT jlong JNICALL Java_com_cindersocket_dfc_DfcNative_capabilities(JNIEnv* env, jclass type) {
    (void)env;
    (void)type;
    DfcFfiCapabilities capabilities = {0};
    dfc_ffi_capabilities(&capabilities);
    const uint8_t* flags = &capabilities.generation_ev1;
    size_t count = offsetof(DfcFfiCapabilities, max_applications) -
                   offsetof(DfcFfiCapabilities, generation_ev1);
    uint64_t bits = 0;
    for(size_t i = 0; i < count && i < 64; i++)
        if(flags[i] != 0) bits |= UINT64_C(1) << i;
    return (jlong)bits;
}

JNIEXPORT jlongArray JNICALL
    Java_com_cindersocket_dfc_DfcNative_capabilityReport(JNIEnv* env, jclass type) {
    (void)type;
    DfcFfiCapabilities capabilities = {0};
    dfc_ffi_capabilities(&capabilities);
    const uint8_t* flags = &capabilities.generation_ev1;
    size_t count = offsetof(DfcFfiCapabilities, max_applications) -
                   offsetof(DfcFfiCapabilities, generation_ev1);
    uint64_t bits = 0;
    for(size_t i = 0; i < count && i < 64; i++)
        if(flags[i] != 0) bits |= UINT64_C(1) << i;
    jlong values[] = {
        capabilities.abi_version,
        capabilities.build_role,
        capabilities.build_profile,
        (jlong)bits,
        capabilities.max_applications,
        capabilities.max_files,
        capabilities.max_keys,
        capabilities.file_pool_size,
        capabilities.key_pool_size,
    };
    jlongArray result = (*env)->NewLongArray(env, (jsize)(sizeof(values) / sizeof(values[0])));
    if(result != NULL)
        (*env)->SetLongArrayRegion(
            env, result, 0, (jsize)(sizeof(values) / sizeof(values[0])), values);
    dfc_ffi_secure_zero(&capabilities, sizeof(capabilities));
    dfc_ffi_secure_zero(values, sizeof(values));
    return result;
}

JNIEXPORT jbyteArray JNICALL
    Java_com_cindersocket_dfc_DfcNative_credentialParse(JNIEnv* env, jclass type, jbyteArray text) {
    (void)type;
    size_t length = 0;
    uint8_t* bytes = copy_array(env, text, &length, false);
    if((*env)->ExceptionCheck(env)) return NULL;
    DfcFfiCredential* credential = NULL;
    DfcFfiError error = {0};
    int32_t status =
        dfc_ffi_credential_parse_text((const char*)bytes, length, &credential, &error);
    secure_free(bytes, length);
    if(status != DFC_FFI_OK) {
        throw_dfc(env, status, error.line, 0, error.message);
        return NULL;
    }
    jbyteArray result = encode_credential(env, credential);
    dfc_ffi_credential_free(credential);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_com_cindersocket_dfc_DfcNative_credentialLoad(
    JNIEnv* env,
    jclass type,
    jbyteArray content) {
    (void)type;
    DfcFfiCredential* credential = NULL;
    if(!load_credential(env, content, &credential)) return NULL;
    jbyteArray result = encode_credential(env, credential);
    dfc_ffi_credential_free(credential);
    return result;
}

JNIEXPORT jstring JNICALL Java_com_cindersocket_dfc_DfcNative_credentialText(
    JNIEnv* env,
    jclass type,
    jbyteArray content) {
    (void)type;
    DfcFfiCredential* credential = NULL;
    if(!load_credential(env, content, &credential)) return NULL;
    size_t length = 0;
    int32_t status = dfc_ffi_credential_write_text(credential, NULL, 0, &length);
    size_t capacity = length + 1;
    char* text = status == DFC_FFI_OK ? malloc(capacity) : NULL;
    if(status == DFC_FFI_OK && text == NULL) status = DFC_FFI_OUT_OF_MEMORY;
    if(status == DFC_FFI_OK)
        status = dfc_ffi_credential_write_text(credential, text, length, &length);
    dfc_ffi_credential_free(credential);
    if(status != DFC_FFI_OK) {
        secure_free(text, capacity);
        throw_dfc(env, status, 0, 0, "could not write credential text");
        return NULL;
    }
    text[length] = '\0';
    jstring result = (*env)->NewStringUTF(env, text);
    secure_free(text, capacity);
    return result;
}

JNIEXPORT void JNICALL Java_com_cindersocket_dfc_DfcNative_credentialValidate(
    JNIEnv* env,
    jclass type,
    jbyteArray content) {
    (void)type;
    DfcFfiCredential* credential = NULL;
    if(!load_credential(env, content, &credential)) return;
    int32_t status = dfc_ffi_credential_validate(credential);
    dfc_ffi_credential_free(credential);
    if(status != DFC_FFI_OK) throw_dfc(env, status, 0, 0, "credential validation failed");
}

JNIEXPORT jboolean JNICALL
    Java_com_cindersocket_dfc_DfcNative_credentialDeleteWithApplicationMaster(
        JNIEnv* env,
        jclass type,
        jbyteArray content,
        jint application) {
    (void)type;
    uint32_t index = 0;
    if(!jint_to_u32(env, application, "application index out of range", &index)) return JNI_FALSE;
    DfcFfiCredential* credential = NULL;
    if(!load_credential(env, content, &credential)) return JNI_FALSE;
    DfcFfiApplication value = {0};
    int32_t status = dfc_ffi_credential_get_application(credential, index, &value);
    dfc_ffi_credential_free(credential);
    bool enabled = value.delete_with_app_master != 0;
    dfc_ffi_secure_zero(&value, sizeof(value));
    if(status != DFC_FFI_OK) {
        throw_dfc(env, status, 0, 0, "application index out of range");
        return JNI_FALSE;
    }
    return enabled ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jintArray JNICALL Java_com_cindersocket_dfc_DfcNative_credentialAdditionalAccessRights(
    JNIEnv* env,
    jclass type,
    jbyteArray content,
    jint owner,
    jint file_number) {
    (void)type;
    if(owner < DFC_FFI_OWNER_PICC || file_number < 0 || file_number > 31) {
        throw_dfc(env, DFC_FFI_INVALID_ARGUMENT, 0, 0, "file owner or number is invalid");
        return NULL;
    }
    DfcFfiCredential* credential = NULL;
    if(!load_credential(env, content, &credential)) return NULL;
    DfcFfiFile value = {0};
    int32_t status = DFC_FFI_INVALID_ARGUMENT;
    uint32_t count = dfc_ffi_credential_file_count(credential);
    for(uint32_t index = 0; index < count; index++) {
        status = dfc_ffi_credential_get_file(credential, index, &value);
        if(status != DFC_FFI_OK || (value.owner == owner && value.number == file_number)) break;
        dfc_ffi_secure_zero(&value, sizeof(value));
    }
    dfc_ffi_credential_free(credential);
    if(status != DFC_FFI_OK || value.owner != owner || value.number != file_number ||
       value.additional_access_rights_count > DFC_FFI_MAX_ADDITIONAL_ACCESS_RIGHTS) {
        dfc_ffi_secure_zero(&value, sizeof(value));
        throw_dfc(
            env,
            status != DFC_FFI_OK ? status : DFC_FFI_INVALID_ARGUMENT,
            0,
            0,
            "file identity or additional access-right count is invalid");
        return NULL;
    }
    jint packed[DFC_FFI_MAX_ADDITIONAL_ACCESS_RIGHTS] = {0};
    for(size_t i = 0; i < value.additional_access_rights_count; i++)
        packed[i] = value.additional_access_rights[i];
    jintArray result = (*env)->NewIntArray(env, value.additional_access_rights_count);
    if(result != NULL && value.additional_access_rights_count != 0)
        (*env)->SetIntArrayRegion(env, result, 0, value.additional_access_rights_count, packed);
    dfc_ffi_secure_zero(packed, sizeof(packed));
    dfc_ffi_secure_zero(&value, sizeof(value));
    return result;
}

JNIEXPORT jlongArray JNICALL Java_com_cindersocket_dfc_DfcNative_credentialCardRuntimePolicy(
    JNIEnv* env,
    jclass type,
    jbyteArray content) {
    (void)type;
    DfcFfiCredential* credential = NULL;
    if(!load_credential(env, content, &credential)) return NULL;
    DfcFfiCard card = {0};
    int32_t status = dfc_ffi_credential_get_card(credential, &card);
    dfc_ffi_credential_free(credential);
    if(status != DFC_FFI_OK) {
        dfc_ffi_secure_zero(&card, sizeof(card));
        throw_dfc(env, status, 0, 0, "could not read card-runtime policy");
        return NULL;
    }
    jlong values[] = {
        card.nonvolatile_memory_high_water,
        card.ev2_nonfirst_resets_command_counter != 0,
    };
    jlongArray result = (*env)->NewLongArray(env, 2);
    if(result != NULL) (*env)->SetLongArrayRegion(env, result, 0, 2, values);
    dfc_ffi_secure_zero(values, sizeof(values));
    dfc_ffi_secure_zero(&card, sizeof(card));
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_com_cindersocket_dfc_DfcNative_credentialProductionData(
    JNIEnv* env,
    jclass type,
    jbyteArray content) {
    (void)type;
    DfcFfiCredential* credential = NULL;
    if(!load_credential(env, content, &credential)) return NULL;
    DfcFfiCard card = {0};
    int32_t status = dfc_ffi_credential_get_card(credential, &card);
    dfc_ffi_credential_free(credential);
    jbyteArray result = NULL;
    if(status == DFC_FFI_OK)
        result = make_array(
            env,
            card.production_data,
            card.has_production_data ? sizeof(card.production_data) : 0u);
    else
        throw_dfc(env, status, 0, 0, "could not read the production data");
    dfc_ffi_secure_zero(&card, sizeof(card));
    return result;
}
