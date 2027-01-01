#include "dfc_jni_internal.h"

#include <stdlib.h>
#include <string.h>

#include "dfc_common.h"
#include "dfc_jni_layout.h"

static void destroy_reader(void* pointer) {
    JniReader* wrapper = pointer;
    reader_clear_pending(wrapper);
    dfc_ffi_reader_exchange_free(wrapper->exchange);
    dfc_ffi_reader_session_free(wrapper->session);
    secure_free(wrapper, sizeof(*wrapper));
}

JNIEXPORT jlong JNICALL Java_com_cindersocket_dfc_DfcNative_readerCreate(JNIEnv* env, jclass type) {
    (void)type;
    JniReader* wrapper = calloc(1, sizeof(*wrapper));
    if(wrapper == NULL) {
        throw_dfc(env, DFC_FFI_OUT_OF_MEMORY, 0, 0, "out of memory");
        return 0;
    }
    int32_t status = dfc_ffi_reader_session_new(&wrapper->session);
    if(status == DFC_FFI_OK) status = dfc_ffi_reader_exchange_new(&wrapper->exchange);
    if(status != DFC_FFI_OK) {
        dfc_ffi_reader_exchange_free(wrapper->exchange);
        dfc_ffi_reader_session_free(wrapper->session);
        secure_free(wrapper, sizeof(*wrapper));
        throw_dfc(env, status, 0, 0, "could not create reader");
        return 0;
    }
    jlong handle = jni_handle_register(env, JniHandleReader, wrapper);
    if(handle == 0) {
        dfc_ffi_reader_exchange_free(wrapper->exchange);
        dfc_ffi_reader_session_free(wrapper->session);
        secure_free(wrapper, sizeof(*wrapper));
    }
    return handle;
}

JNIEXPORT void JNICALL
    Java_com_cindersocket_dfc_DfcNative_readerFree(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    jni_handle_close(env, handle, JniHandleReader, "invalid reader handle", destroy_reader);
}

JNIEXPORT void JNICALL
    Java_com_cindersocket_dfc_DfcNative_readerClear(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper != NULL) {
        dfc_ffi_reader_session_clear(wrapper->session);
        reader_clear_pending(wrapper);
        jni_handle_release(handle, JniHandleReader);
    }
}

JNIEXPORT void JNICALL Java_com_cindersocket_dfc_DfcNative_readerBegin(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jint framing,
    jint instruction,
    jbyteArray data,
    jint communication,
    jint header_length) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return;
    uint8_t ins = 0, comm_mode = 0;
    uint32_t framing_id = 0;
    if(!jint_to_u32(env, framing, "framing out of range", &framing_id) ||
       !jint_to_u8(env, instruction, "instruction out of range", &ins) ||
       !jint_to_u8(env, communication, "communication mode out of range", &comm_mode)) {
        jni_handle_release(handle, JniHandleReader);
        return;
    }
    size_t length = 0;
    uint8_t* bytes = copy_array(env, data, &length, false);
    if((*env)->ExceptionCheck(env)) {
        jni_handle_release(handle, JniHandleReader);
        return;
    }
    reader_clear_pending(wrapper);
    wrapper->pending_data = bytes;
    wrapper->pending_data_len = length;
    int32_t status = dfc_ffi_reader_exchange_begin(
        wrapper->exchange,
        wrapper->session,
        framing_id,
        ins,
        wrapper->pending_data,
        length,
        comm_mode,
        (int32_t)header_length);
    if(status != DFC_FFI_OK) {
        reader_clear_pending(wrapper);
        throw_dfc(env, status, 0, 0, "could not begin reader exchange");
    }
    jni_handle_release(handle, JniHandleReader);
}

JNIEXPORT void JNICALL Java_com_cindersocket_dfc_DfcNative_readerAuthenticate(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jint framing,
    jint cipher,
    jint key_number,
    jbyteArray key,
    jbyteArray random_a) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return;
    uint8_t cipher_id = 0, key_no = 0;
    uint32_t framing_id = 0;
    if(!jint_to_u32(env, framing, "framing out of range", &framing_id) ||
       !jint_to_u8(env, cipher, "cipher out of range", &cipher_id) ||
       !jint_to_u8(env, key_number, "key number out of range", &key_no)) {
        jni_handle_release(handle, JniHandleReader);
        return;
    }
    uint8_t key_bytes[DFC_MAX_KEY_LEN];
    uint8_t random_bytes[DFC_ISO7816_AUTH_CHALLENGE_LONG];
    size_t key_len = 0, random_len = 0;
    if(!copy_bounded_array(
           env, key, key_bytes, sizeof(key_bytes), &key_len, "authentication key is too large") ||
       !copy_bounded_array(
           env,
           random_a,
           random_bytes,
           sizeof(random_bytes),
           &random_len,
           "authentication challenge is too large"))
        goto cleanup;
    int32_t status = dfc_ffi_reader_authenticate_begin(
        wrapper->exchange,
        wrapper->session,
        framing_id,
        cipher_id,
        key_no,
        key_bytes,
        key_len,
        random_bytes,
        random_len);
    if(status != DFC_FFI_OK) throw_dfc(env, status, 0, 0, "could not begin authentication");
cleanup:
    dfc_ffi_secure_zero(key_bytes, sizeof(key_bytes));
    dfc_ffi_secure_zero(random_bytes, sizeof(random_bytes));
    jni_handle_release(handle, JniHandleReader);
}

JNIEXPORT void JNICALL Java_com_cindersocket_dfc_DfcNative_readerAuthenticateIso7816(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jint key_reference,
    jint algorithm,
    jbyteArray key,
    jbyteArray random_first,
    jbyteArray random_second) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return;
    uint8_t key_ref = 0, algorithm_id = 0;
    if(!jint_to_u8(env, key_reference, "key reference out of range", &key_ref) ||
       !jint_to_u8(env, algorithm, "algorithm out of range", &algorithm_id)) {
        jni_handle_release(handle, JniHandleReader);
        return;
    }
    uint8_t key_bytes[DFC_MAX_KEY_LEN];
    uint8_t first_bytes[DFC_ISO7816_AUTH_CHALLENGE_LONG];
    uint8_t second_bytes[DFC_ISO7816_AUTH_CHALLENGE_LONG];
    size_t key_len = 0, first_len = 0, second_len = 0;
    if(!copy_bounded_array(
           env, key, key_bytes, sizeof(key_bytes), &key_len, "authentication key is too large") ||
       !copy_bounded_array(
           env,
           random_first,
           first_bytes,
           sizeof(first_bytes),
           &first_len,
           "authentication challenge is too large") ||
       !copy_bounded_array(
           env,
           random_second,
           second_bytes,
           sizeof(second_bytes),
           &second_len,
           "authentication challenge is too large"))
        goto cleanup;
    if(first_len != second_len) {
        throw_dfc(env, DFC_FFI_INVALID_ARGUMENT, 0, 0, "ISO 7816 challenge lengths differ");
        goto cleanup;
    }
    int32_t status = dfc_ffi_reader_authenticate_iso7816_begin(
        wrapper->exchange,
        wrapper->session,
        key_ref,
        key_bytes,
        key_len,
        algorithm_id,
        first_bytes,
        second_bytes,
        first_len);
    if(status != DFC_FFI_OK)
        throw_dfc(env, status, 0, 0, "could not begin ISO 7816 authentication");
cleanup:
    dfc_ffi_secure_zero(key_bytes, sizeof(key_bytes));
    dfc_ffi_secure_zero(first_bytes, sizeof(first_bytes));
    dfc_ffi_secure_zero(second_bytes, sizeof(second_bytes));
    jni_handle_release(handle, JniHandleReader);
}

JNIEXPORT void JNICALL Java_com_cindersocket_dfc_DfcNative_readerAuthenticateEv2(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jint framing,
    jboolean first,
    jint key_number,
    jbyteArray key,
    jbyteArray random_a,
    jbyteArray capabilities) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return;
    uint8_t key_no = 0;
    uint32_t framing_id = 0;
    if(!jint_to_u32(env, framing, "framing out of range", &framing_id) ||
       !jint_to_u8(env, key_number, "key number out of range", &key_no)) {
        jni_handle_release(handle, JniHandleReader);
        return;
    }
    uint8_t key_bytes[DFC_AES_KEY_LENGTH];
    uint8_t random_bytes[DFC_EV2_RANDOM_LENGTH];
    uint8_t capability_bytes[DFC_EV2_CAPABILITY_LENGTH];
    size_t key_len = 0, random_len = 0, capabilities_len = 0;
    if(!copy_bounded_array(
           env, key, key_bytes, sizeof(key_bytes), &key_len, "EV2 key is too large") ||
       !copy_bounded_array(
           env,
           random_a,
           random_bytes,
           sizeof(random_bytes),
           &random_len,
           "EV2 challenge is too large") ||
       !copy_bounded_array(
           env,
           capabilities,
           capability_bytes,
           sizeof(capability_bytes),
           &capabilities_len,
           "EV2 capabilities are too large"))
        goto cleanup;
    if(key_len != 16 || random_len != 16) {
        throw_dfc(env, DFC_FFI_INVALID_ARGUMENT, 0, 0, "EV2 keys and challenges must be 16 bytes");
        goto cleanup;
    }
    int32_t status = dfc_ffi_reader_authenticate_ev2_begin(
        wrapper->exchange,
        wrapper->session,
        framing_id,
        first ? 1 : 0,
        key_no,
        key_bytes,
        random_bytes,
        capabilities_len == 0 ? NULL : capability_bytes,
        capabilities_len);
    if(status != DFC_FFI_OK) throw_dfc(env, status, 0, 0, "could not begin EV2 authentication");
cleanup:
    dfc_ffi_secure_zero(key_bytes, sizeof(key_bytes));
    dfc_ffi_secure_zero(random_bytes, sizeof(random_bytes));
    dfc_ffi_secure_zero(capability_bytes, sizeof(capability_bytes));
    jni_handle_release(handle, JniHandleReader);
}

JNIEXPORT void JNICALL Java_com_cindersocket_dfc_DfcNative_readerSetCard(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jint card) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return;
    uint32_t flags = 0;
    if(jint_to_u32(env, card, "card flags out of range", &flags)) {
        int32_t status = dfc_ffi_reader_session_set_card(wrapper->session, flags);
        if(status != DFC_FFI_OK) throw_dfc(env, status, 0, 0, "could not set reader card");
    }
    jni_handle_release(handle, JniHandleReader);
}

JNIEXPORT void JNICALL Java_com_cindersocket_dfc_DfcNative_readerWrite(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jint framing,
    jint instruction,
    jint file_number,
    jint record_number,
    jint offset,
    jbyteArray data,
    jint communication) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return;
    uint8_t ins = 0, file = 0, comm_mode = 0;
    uint32_t framing_id = 0, record = 0, position = 0;
    if(!jint_to_u32(env, framing, "framing out of range", &framing_id) ||
       !jint_to_u8(env, instruction, "instruction out of range", &ins) ||
       !jint_to_u8(env, file_number, "file number out of range", &file) ||
       !jint_to_u32(env, record_number, "record number out of range", &record) ||
       !jint_to_u32(env, offset, "offset out of range", &position) ||
       !jint_to_u8(env, communication, "communication mode out of range", &comm_mode)) {
        jni_handle_release(handle, JniHandleReader);
        return;
    }
    size_t length = 0;
    uint8_t* bytes = copy_array(env, data, &length, false);
    if((*env)->ExceptionCheck(env)) {
        jni_handle_release(handle, JniHandleReader);
        return;
    }
    // The exchange reads the payload until its last step.
    reader_clear_pending(wrapper);
    wrapper->pending_data = bytes;
    wrapper->pending_data_len = length;
    int32_t status = DFC_FFI_INVALID_ARGUMENT;
    if(ins == DFC_CMD_WRITE_DATA) {
        status = dfc_ffi_reader_write_data_begin(
            wrapper->exchange,
            wrapper->session,
            framing_id,
            file,
            position,
            bytes,
            length,
            comm_mode);
    } else if(ins == DFC_CMD_WRITE_RECORD) {
        status = dfc_ffi_reader_write_record_begin(
            wrapper->exchange,
            wrapper->session,
            framing_id,
            file,
            position,
            bytes,
            length,
            comm_mode);
    } else if(ins == DFC_CMD_UPDATE_RECORD) {
        status = dfc_ffi_reader_update_record_begin(
            wrapper->exchange,
            wrapper->session,
            framing_id,
            file,
            record,
            position,
            bytes,
            length,
            comm_mode);
    }
    if(status != DFC_FFI_OK) {
        reader_clear_pending(wrapper);
        throw_dfc(env, status, 0, 0, "could not begin write");
    }
    jni_handle_release(handle, JniHandleReader);
}

JNIEXPORT void JNICALL Java_com_cindersocket_dfc_DfcNative_readerChangeKey(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jint framing,
    jint key_number,
    jbyteArray new_key,
    jbyteArray current_key,
    jboolean aes_key,
    jint new_version) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return;
    uint8_t key_no = 0, version = 0;
    uint32_t framing_id = 0;
    if(!jint_to_u32(env, framing, "framing out of range", &framing_id) ||
       !jint_to_u8(env, key_number, "key number out of range", &key_no) ||
       !jint_to_u8(env, new_version, "key version out of range", &version)) {
        jni_handle_release(handle, JniHandleReader);
        return;
    }
    uint8_t new_bytes[DFC_MAX_KEY_LEN];
    uint8_t current_bytes[DFC_MAX_KEY_LEN];
    uint8_t command_data[JNI_CHANGE_KEY_DATA_MAX];
    size_t new_len = 0, current_len = 0, cryptogram_len = 0;
    if(!copy_bounded_array(
           env, new_key, new_bytes, sizeof(new_bytes), &new_len, "new key is too large") ||
       !copy_bounded_array(
           env,
           current_key,
           current_bytes,
           sizeof(current_bytes),
           &current_len,
           "current key is too large"))
        goto cleanup;
    if(current_len != 0 && current_len != new_len) {
        throw_dfc(env, DFC_FFI_INVALID_ARGUMENT, 0, 0, "ChangeKey key lengths differ");
        goto cleanup;
    }
    command_data[0] = key_no;
    int32_t status = dfc_ffi_reader_change_key_cryptogram(
        wrapper->session,
        key_no,
        new_bytes,
        new_len,
        current_len == 0 ? NULL : current_bytes,
        aes_key ? 1 : 0,
        version,
        command_data + 1,
        sizeof(command_data) - 1,
        &cryptogram_len);
    if(status == DFC_FFI_OK) {
        reader_clear_pending(wrapper);
        status = dfc_ffi_reader_exchange_begin(
            wrapper->exchange,
            wrapper->session,
            framing_id,
            DFC_CMD_CHANGE_KEY,
            command_data,
            1 + cryptogram_len,
            DFC_FFI_COMM_PLAIN,
            -1);
    }
    if(status != DFC_FFI_OK) throw_dfc(env, status, 0, 0, "could not begin ChangeKey");
cleanup:
    dfc_ffi_secure_zero(new_bytes, sizeof(new_bytes));
    dfc_ffi_secure_zero(current_bytes, sizeof(current_bytes));
    dfc_ffi_secure_zero(command_data, sizeof(command_data));
    jni_handle_release(handle, JniHandleReader);
}

JNIEXPORT void JNICALL Java_com_cindersocket_dfc_DfcNative_readerChangeKeyEv2(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jint framing,
    jint key_set_number,
    jint key_number,
    jbyteArray new_key,
    jbyteArray current_key,
    jint new_version) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return;
    uint8_t key_set = 0, key_no = 0, version = 0;
    uint32_t framing_id = 0;
    if(!jint_to_u32(env, framing, "framing out of range", &framing_id) ||
       !jint_to_u8(env, key_set_number, "key set number out of range", &key_set) ||
       !jint_to_u8(env, key_number, "key number out of range", &key_no) ||
       !jint_to_u8(env, new_version, "key version out of range", &version)) {
        jni_handle_release(handle, JniHandleReader);
        return;
    }
    uint8_t new_bytes[DFC_AES_KEY_LENGTH];
    uint8_t current_bytes[DFC_AES_KEY_LENGTH];
    uint8_t command_data[JNI_CHANGE_KEY_DATA_MAX];
    size_t new_len = 0, current_len = 0, data_len = 0;
    if(!copy_bounded_array(
           env, new_key, new_bytes, sizeof(new_bytes), &new_len, "new EV2 key is too large") ||
       !copy_bounded_array(
           env,
           current_key,
           current_bytes,
           sizeof(current_bytes),
           &current_len,
           "current EV2 key is too large"))
        goto cleanup;
    if(new_len != DFC_AES_KEY_LENGTH || (current_len != 0 && current_len != DFC_AES_KEY_LENGTH)) {
        throw_dfc(env, DFC_FFI_INVALID_ARGUMENT, 0, 0, "EV2 keys must be 16 bytes");
        goto cleanup;
    }
    int32_t status = dfc_ffi_reader_change_key_ev2_data(
        wrapper->session,
        key_set,
        key_no,
        new_bytes,
        current_len == 0 ? NULL : current_bytes,
        version,
        command_data,
        sizeof(command_data),
        &data_len);
    if(status == DFC_FFI_OK) {
        reader_clear_pending(wrapper);
        status = dfc_ffi_reader_exchange_begin(
            wrapper->exchange,
            wrapper->session,
            framing_id,
            DFC_CMD_CHANGE_KEY_EV2,
            command_data,
            data_len,
            DFC_FFI_COMM_PLAIN,
            -1);
    }
    if(status != DFC_FFI_OK) throw_dfc(env, status, 0, 0, "could not begin ChangeKeyEV2");
cleanup:
    dfc_ffi_secure_zero(new_bytes, sizeof(new_bytes));
    dfc_ffi_secure_zero(current_bytes, sizeof(current_bytes));
    dfc_ffi_secure_zero(command_data, sizeof(command_data));
    jni_handle_release(handle, JniHandleReader);
}

JNIEXPORT void JNICALL Java_com_cindersocket_dfc_DfcNative_readerCreateDelegatedApplication(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jint framing,
    jbyteArray header,
    jbyteArray dam_encryption_key,
    jbyteArray dam_mac_key,
    jbyteArray random_prefix,
    jbyteArray initial_key,
    jint initial_version) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return;
    uint8_t version = 0;
    uint32_t framing_id = 0;
    if(!jint_to_u32(env, framing, "framing out of range", &framing_id) ||
       !jint_to_u8(env, initial_version, "key version out of range", &version)) {
        jni_handle_release(handle, JniHandleReader);
        return;
    }
    uint8_t header_bytes[JNI_DELEGATED_HEADER_LENGTH];
    uint8_t encryption_bytes[DFC_AES_KEY_LENGTH];
    uint8_t mac_bytes[DFC_AES_KEY_LENGTH];
    uint8_t prefix_bytes[DFC_DELEGATED_RANDOM_PREFIX_LENGTH];
    uint8_t initial_bytes[DFC_MAX_KEY_LEN];
    size_t header_len = 0, encryption_len = 0, mac_len = 0, prefix_len = 0, initial_len = 0;
    if(!copy_bounded_array(
           env,
           header,
           header_bytes,
           sizeof(header_bytes),
           &header_len,
           "delegated header is too large") ||
       !copy_bounded_array(
           env,
           dam_encryption_key,
           encryption_bytes,
           sizeof(encryption_bytes),
           &encryption_len,
           "DAM encryption key is too large") ||
       !copy_bounded_array(
           env, dam_mac_key, mac_bytes, sizeof(mac_bytes), &mac_len, "DAM MAC key is too large") ||
       !copy_bounded_array(
           env,
           random_prefix,
           prefix_bytes,
           sizeof(prefix_bytes),
           &prefix_len,
           "delegated random prefix is too large") ||
       !copy_bounded_array(
           env,
           initial_key,
           initial_bytes,
           sizeof(initial_bytes),
           &initial_len,
           "initial key is too large"))
        goto cleanup;
    if(header_len != sizeof(header_bytes) || encryption_len != sizeof(encryption_bytes) ||
       mac_len != sizeof(mac_bytes) || prefix_len != sizeof(prefix_bytes)) {
        throw_dfc(env, DFC_FFI_INVALID_ARGUMENT, 0, 0, "delegated-application field length");
        goto cleanup;
    }
    reader_clear_pending(wrapper);
    int32_t status = dfc_ffi_reader_create_delegated_application_begin(
        wrapper->exchange,
        wrapper->session,
        framing_id,
        header_bytes,
        header_len,
        encryption_bytes,
        mac_bytes,
        prefix_bytes,
        initial_bytes,
        initial_len,
        version);
    if(status != DFC_FFI_OK)
        throw_dfc(env, status, 0, 0, "could not begin delegated application creation");
cleanup:
    dfc_ffi_secure_zero(header_bytes, sizeof(header_bytes));
    dfc_ffi_secure_zero(encryption_bytes, sizeof(encryption_bytes));
    dfc_ffi_secure_zero(mac_bytes, sizeof(mac_bytes));
    dfc_ffi_secure_zero(prefix_bytes, sizeof(prefix_bytes));
    dfc_ffi_secure_zero(initial_bytes, sizeof(initial_bytes));
    jni_handle_release(handle, JniHandleReader);
}

JNIEXPORT jbyteArray JNICALL Java_com_cindersocket_dfc_DfcNative_readerStep(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jbyteArray answer) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return NULL;
    uint8_t answer_bytes[JNI_READER_FRAME_MAX];
    size_t answer_len = 0;
    if(!copy_bounded_array_or_null(
           env,
           answer,
           answer_bytes,
           sizeof(answer_bytes),
           &answer_len,
           true,
           "reader answer is too large")) {
        dfc_ffi_secure_zero(answer_bytes, sizeof(answer_bytes));
        jni_handle_release(handle, JniHandleReader);
        return NULL;
    }
    uint8_t frame[JNI_READER_FRAME_MAX];
    size_t frame_len = 0;
    int32_t status = dfc_ffi_reader_step(
        wrapper->exchange, answer_bytes, answer_len, frame, sizeof(frame), &frame_len);
    dfc_ffi_secure_zero(answer_bytes, sizeof(answer_bytes));
    if(status == 1) {
        jbyteArray result = make_array_and_wipe(env, frame, frame_len, sizeof(frame));
        jni_handle_release(handle, JniHandleReader);
        return result;
    }
    dfc_ffi_secure_zero(frame, sizeof(frame));
    if(status == 0) {
        reader_clear_pending(wrapper);
        jni_handle_release(handle, JniHandleReader);
        return NULL;
    }
    reader_clear_pending(wrapper);
    throw_dfc(
        env, status, 0, dfc_ffi_reader_result_status(wrapper->exchange), "reader exchange failed");
    jni_handle_release(handle, JniHandleReader);
    return NULL;
}

JNIEXPORT jbyteArray JNICALL
    Java_com_cindersocket_dfc_DfcNative_readerResult(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return NULL;
    size_t length = 0;
    int32_t status = dfc_ffi_reader_result_data(wrapper->exchange, NULL, 0, &length);
    if(status != DFC_FFI_OK && status != DFC_FFI_BUFFER_TOO_SMALL) {
        throw_dfc(
            env,
            status,
            0,
            dfc_ffi_reader_result_status(wrapper->exchange),
            "could not read reader result");
        jni_handle_release(handle, JniHandleReader);
        return NULL;
    }
    size_t capacity = length;
    uint8_t* result = capacity == 0 ? NULL : malloc(capacity);
    if(capacity != 0 && result == NULL) {
        throw_dfc(env, DFC_FFI_OUT_OF_MEMORY, 0, 0, "out of memory");
        jni_handle_release(handle, JniHandleReader);
        return NULL;
    }
    status = dfc_ffi_reader_result_data(wrapper->exchange, result, capacity, &length);
    if(status != DFC_FFI_OK) {
        secure_free(result, capacity);
        throw_dfc(env, status, 0, 0, "could not read reader result");
        jni_handle_release(handle, JniHandleReader);
        return NULL;
    }
    jbyteArray output = make_array(env, result, length);
    secure_free(result, capacity);
    jni_handle_release(handle, JniHandleReader);
    return output;
}

JNIEXPORT jint JNICALL
    Java_com_cindersocket_dfc_DfcNative_readerStatus(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return 0;
    jint result = (jint)dfc_ffi_reader_result_status(wrapper->exchange);
    jni_handle_release(handle, JniHandleReader);
    return result;
}

JNIEXPORT void JNICALL Java_com_cindersocket_dfc_DfcNative_readerIsoExchange(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jbyteArray apdu,
    jint communication) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return;
    uint8_t comm = 0;
    uint8_t bytes[JNI_READER_FRAME_MAX];
    size_t length = 0;
    if(!jint_to_u8(env, communication, "communication mode out of range", &comm) ||
       !copy_bounded_array(env, apdu, bytes, sizeof(bytes), &length, "APDU is too large")) {
        jni_handle_release(handle, JniHandleReader);
        return;
    }
    reader_clear_pending(wrapper);
    int32_t status = dfc_ffi_reader_iso_exchange_begin(
        wrapper->exchange, wrapper->session, bytes, length, comm);
    dfc_ffi_secure_zero(bytes, sizeof(bytes));
    if(status != DFC_FFI_OK) throw_dfc(env, status, 0, 0, "could not begin ISO 7816 exchange");
    jni_handle_release(handle, JniHandleReader);
}

JNIEXPORT jint JNICALL
    Java_com_cindersocket_dfc_DfcNative_readerStatusWord(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return 0;
    jint result = (jint)dfc_ffi_reader_result_status_word(wrapper->exchange);
    jni_handle_release(handle, JniHandleReader);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_com_cindersocket_dfc_DfcNative_readerDeleteDelegatedData(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jbyteArray aid,
    jbyteArray dam_mac_key) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return NULL;
    uint8_t aid_bytes[3];
    uint8_t key[DFC_AES_KEY_LENGTH];
    uint8_t data[JNI_CHANGE_KEY_DATA_MAX];
    size_t aid_len = 0, key_len = 0, data_len = 0;
    jbyteArray result = NULL;
    if(!copy_bounded_array(env, aid, aid_bytes, sizeof(aid_bytes), &aid_len, "AID is too large") ||
       !copy_bounded_array(env, dam_mac_key, key, sizeof(key), &key_len, "DAM key is too large"))
        goto cleanup;
    if(aid_len != sizeof(aid_bytes) || key_len != sizeof(key)) {
        throw_dfc(env, DFC_FFI_INVALID_ARGUMENT, 0, 0, "AID or DAM key has the wrong length");
        goto cleanup;
    }
    int32_t status = dfc_ffi_reader_delete_delegated_application_data(
        wrapper->session, aid_bytes, key, data, sizeof(data), &data_len);
    if(status != DFC_FFI_OK)
        throw_dfc(env, status, 0, 0, "could not build DeleteApplication data");
    else
        result = make_array(env, data, data_len);
cleanup:
    dfc_ffi_secure_zero(key, sizeof(key));
    dfc_ffi_secure_zero(data, sizeof(data));
    jni_handle_release(handle, JniHandleReader);
    return result;
}

JNIEXPORT jbyteArray JNICALL
    Java_com_cindersocket_dfc_DfcNative_readerState(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    JniReader* wrapper = reader_handle(env, handle);
    if(wrapper == NULL) return NULL;
    DfcFfiReaderState state = {0};
    int32_t status = dfc_ffi_reader_session_state(wrapper->session, &state);
    if(status != DFC_FFI_OK) {
        dfc_ffi_secure_zero(&state, sizeof(state));
        throw_dfc(env, status, 0, 0, "could not read reader state");
        jni_handle_release(handle, JniHandleReader);
        return NULL;
    }
    uint8_t packed[DFC_JNI_READER_STATE_SIZE] = {0};
    packed[DFC_JNI_READER_STATE_AUTH_MODE_OFFSET] = state.auth_mode;
    packed[DFC_JNI_READER_STATE_KEY_OFFSET] = state.key_no;
    put_u32_be(packed + DFC_JNI_READER_STATE_COMMAND_COUNTER_OFFSET, state.ev2_command_counter);
    memcpy(
        packed + DFC_JNI_READER_STATE_TRANSACTION_ID_OFFSET,
        state.ev2_transaction_identifier,
        sizeof(state.ev2_transaction_identifier));
    memcpy(
        packed + DFC_JNI_READER_STATE_CARD_CAPABILITIES_OFFSET,
        state.ev2_card_capabilities,
        sizeof(state.ev2_card_capabilities));
    memcpy(
        packed + DFC_JNI_READER_STATE_READER_CAPABILITIES_OFFSET,
        state.ev2_reader_capabilities,
        sizeof(state.ev2_reader_capabilities));
    jbyteArray result = make_array_and_wipe(env, packed, sizeof(packed), sizeof(packed));
    dfc_ffi_secure_zero(&state, sizeof(state));
    jni_handle_release(handle, JniHandleReader);
    return result;
}
