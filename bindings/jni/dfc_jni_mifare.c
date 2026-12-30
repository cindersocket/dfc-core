/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_jni_internal.h"

#include <stdlib.h>
#include <string.h>

#include "dfc_ffi_mifare.h"

typedef struct {
    DfcFfiMifare* card;
    uint8_t* random; // Scripted octets; NULL leaves the operating system's source
    size_t random_len;
    size_t random_offset;
} JniMifare;

#define JNI_MIFARE(name) JNIEXPORT name JNICALL
// The longest frame. A buffer the library found too small would be refused, not overrun.
#define FRAME_MAX        DFC_FFI_MIFARE_READER_DATA_MAX
#define PARITY_MAX       ((FRAME_MAX + 7u) / 8u)

static int32_t scripted_octets(void* context, uint8_t* buffer, size_t length) {
    JniMifare* wrapper = context;
    if(wrapper->random_len - wrapper->random_offset < length) return DFC_FFI_RANDOM_FAILED;
    if(length != 0) memcpy(buffer, wrapper->random + wrapper->random_offset, length);
    wrapper->random_offset += length;
    return DFC_FFI_OK;
}

static void destroy_mifare(void* pointer) {
    JniMifare* wrapper = pointer;
    dfc_ffi_mifare_free(wrapper->card);
    secure_free(wrapper->random, wrapper->random_len);
    secure_free(wrapper, sizeof(*wrapper));
}

static void destroy_mifare_reader(void* pointer) {
    dfc_ffi_mifare_reader_free(pointer);
}

static jlong
    register_mifare(JNIEnv* env, JniMifare* wrapper, int32_t status, const char* message) {
    if(status != DFC_FFI_OK) {
        destroy_mifare(wrapper);
        throw_dfc(env, status, 0, 0, message);
        return 0;
    }
    jlong handle = jni_handle_register(env, JniHandleMifare, wrapper);
    if(handle == 0) destroy_mifare(wrapper);
    return handle;
}

static JniMifare* mifare_handle(JNIEnv* env, jlong handle) {
    return jni_handle_lookup(env, handle, JniHandleMifare, "invalid MIFARE card handle");
}

static DfcFfiMifareReader* mifare_reader_handle(JNIEnv* env, jlong handle) {
    return jni_handle_lookup(env, handle, JniHandleMifareReader, "invalid MIFARE reader handle");
}

JNI_MIFARE(jint) Java_com_cindersocket_dfc_DfcNative_mifareAbiVersion(JNIEnv* env, jclass type) {
    (void)env;
    (void)type;
    return (jint)dfc_ffi_mifare_abi_version();
}

JNI_MIFARE(jint) Java_com_cindersocket_dfc_DfcNative_mifareTypes(JNIEnv* env, jclass type) {
    (void)env;
    (void)type;
    return (jint)dfc_ffi_mifare_types();
}

JNI_MIFARE(jint) Java_com_cindersocket_dfc_DfcNative_mifareReaderTypes(JNIEnv* env, jclass type) {
    (void)env;
    (void)type;
    return (jint)dfc_ffi_mifare_reader_types();
}

JNI_MIFARE(jbyteArray)
Java_com_cindersocket_dfc_DfcNative_mifareProbe(JNIEnv* env, jclass type, jbyteArray head) {
    (void)type;
    size_t length = 0;
    uint8_t* bytes = copy_array(env, head, &length, false);
    if((*env)->ExceptionCheck(env)) return NULL;
    DfcFfiFileInfo info = {0};
    int32_t status = dfc_ffi_mifare_probe_file(bytes, length, &info);
    secure_free(bytes, length);
    // Unsupported still says what was read.
    if(status != DFC_FFI_MODEL_OK && status != DFC_FFI_MODEL_UNSUPPORTED) {
        throw_dfc(env, status, 0, 0, "not a recognised credential file");
        return NULL;
    }
    uint8_t packed[] = {info.is_text, info.version, info.card_type};
    return make_array_and_wipe(env, packed, sizeof(packed), sizeof(packed));
}

JNI_MIFARE(jlong)
Java_com_cindersocket_dfc_DfcNative_mifareCreate(
    JNIEnv* env,
    jclass type,
    jint card_type,
    jint behaviors,
    jint static_nonce,
    jint static_nonce_b,
    jbyteArray uid,
    jbyteArray atqa,
    jint sak,
    jbyteArray image,
    jbyteArray record,
    jbyteArray ats,
    jbyteArray backdoor_key,
    jshortArray nested_seeds,
    jbyteArray random_script) {
    (void)type;
    DfcFfiMifareOptions options = {
        .type = (uint32_t)card_type,
        .behavior = (uint32_t)behaviors,
        .static_nonce = (uint32_t)static_nonce,
        .static_nonce_b = (uint32_t)static_nonce_b,
        .sak = (uint8_t)sak,
    };
    size_t uid_length = 0, atqa_length = 0, ats_length = 0, key_length = 0, seed_count = 0;
    uint8_t* image_bytes = NULL;
    uint8_t* record_bytes = NULL;
    uint16_t* seeds = NULL;
    JniMifare* wrapper = NULL;
    jlong handle = 0;
    if(!copy_bounded_array(
           env, uid, options.uid, sizeof(options.uid), &uid_length, "UID is too long") ||
       !copy_bounded_array(
           env, atqa, options.atqa, sizeof(options.atqa), &atqa_length, "ATQA is too long") ||
       !copy_bounded_array(
           env, ats, options.ats, sizeof(options.ats), &ats_length, "ATS is too long") ||
       !copy_bounded_array(
           env,
           backdoor_key,
           options.backdoor_key,
           sizeof(options.backdoor_key),
           &key_length,
           "backdoor key is too long"))
        goto cleanup;
    if(atqa_length != sizeof(options.atqa) || key_length != sizeof(options.backdoor_key)) {
        throw_dfc(env, DFC_FFI_INVALID_ARGUMENT, 0, 0, "a field of the card has the wrong length");
        goto cleanup;
    }
    options.uid_length = (uint8_t)uid_length;
    image_bytes = copy_array(env, image, &options.image_length, false);
    if((*env)->ExceptionCheck(env)) goto cleanup;
    record_bytes = copy_array(env, record, &options.record_length, true);
    if((*env)->ExceptionCheck(env)) goto cleanup;
    options.image = image_bytes;
    options.record = record_bytes;
    seed_count = (size_t)(*env)->GetArrayLength(env, nested_seeds);
    if(seed_count != 0) {
        seeds = calloc(seed_count, sizeof(*seeds));
        if(seeds == NULL) {
            throw_dfc(env, DFC_FFI_OUT_OF_MEMORY, 0, 0, "out of memory");
            goto cleanup;
        }
        (*env)->GetShortArrayRegion(env, nested_seeds, 0, (jsize)seed_count, (jshort*)seeds);
        if((*env)->ExceptionCheck(env)) goto cleanup;
        options.nested_seeds = seeds;
        options.nested_seed_count = seed_count;
    }
    wrapper = calloc(1, sizeof(*wrapper));
    if(wrapper == NULL) {
        throw_dfc(env, DFC_FFI_OUT_OF_MEMORY, 0, 0, "out of memory");
        goto cleanup;
    }
    if(random_script != NULL) {
        wrapper->random = copy_array(env, random_script, &wrapper->random_len, false);
        if((*env)->ExceptionCheck(env)) {
            destroy_mifare(wrapper);
            goto cleanup;
        }
        options.random = scripted_octets;
        options.random_context = wrapper;
    }
    handle = register_mifare(
        env,
        wrapper,
        dfc_ffi_mifare_create(&options, &wrapper->card),
        "could not create the MIFARE card");

cleanup:
    secure_free(image_bytes, options.image_length);
    secure_free(record_bytes, options.record_length);
    secure_free(seeds, seed_count * sizeof(*seeds));
    dfc_ffi_secure_zero(options.backdoor_key, sizeof(options.backdoor_key));
    return handle;
}

JNI_MIFARE(jlong)
Java_com_cindersocket_dfc_DfcNative_mifareLoad(JNIEnv* env, jclass type, jbyteArray content) {
    (void)type;
    size_t length = 0;
    uint8_t* bytes = copy_array(env, content, &length, false);
    if((*env)->ExceptionCheck(env)) return 0;
    JniMifare* wrapper = calloc(1, sizeof(*wrapper));
    if(wrapper == NULL) {
        secure_free(bytes, length);
        throw_dfc(env, DFC_FFI_OUT_OF_MEMORY, 0, 0, "out of memory");
        return 0;
    }
    DfcFfiError error = {0};
    int32_t status = dfc_ffi_mifare_load(bytes, length, NULL, NULL, &wrapper->card, &error);
    secure_free(bytes, length);
    if(status != DFC_FFI_OK) {
        destroy_mifare(wrapper);
        throw_dfc(env, status, error.line, 0, error.message);
        return 0;
    }
    return register_mifare(env, wrapper, status, "");
}

JNI_MIFARE(void)
Java_com_cindersocket_dfc_DfcNative_mifareFree(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    jni_handle_close(env, handle, JniHandleMifare, "invalid MIFARE card handle", destroy_mifare);
}

JNI_MIFARE(jint)
Java_com_cindersocket_dfc_DfcNative_mifareType(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    JniMifare* wrapper = mifare_handle(env, handle);
    if(wrapper == NULL) return 0;
    uint32_t card_type = 0;
    int32_t status = dfc_ffi_mifare_type(wrapper->card, &card_type);
    jni_handle_release(handle, JniHandleMifare);
    if(status != DFC_FFI_OK) throw_dfc(env, status, 0, 0, "could not read the card type");
    return (jint)card_type;
}

// A frame from Java. `parity` may be NULL; an empty one still counts as present.
typedef struct {
    uint8_t data[FRAME_MAX];
    uint8_t parity[PARITY_MAX];
    bool has_parity;
    size_t bits;
} JniFrame;

static bool
    read_frame(JNIEnv* env, jbyteArray data, jbyteArray parity, jint bits, JniFrame* frame) {
    size_t data_length = 0, parity_length = 0;
    memset(frame, 0, sizeof(*frame));
    if(!copy_bounded_array(
           env, data, frame->data, sizeof(frame->data), &data_length, "frame is too long") ||
       !copy_bounded_array_or_null(
           env,
           parity,
           frame->parity,
           sizeof(frame->parity),
           &parity_length,
           true,
           "parity is too long"))
        return false;
    // The library reads as far as the bit count says.
    if(bits < 0 || data_length < ((size_t)bits + 7u) / 8u ||
       (parity != NULL && parity_length < ((size_t)bits / 8u + 7u) / 8u)) {
        throw_dfc(env, DFC_FFI_INVALID_ARGUMENT, 0, 0, "frame is shorter than its bit count");
        return false;
    }
    frame->has_parity = parity != NULL;
    frame->bits = (size_t)bits;
    return true;
}

// Two octets of bit count, then the octets and their parity.
static jbyteArray pack_frame(JNIEnv* env, const JniFrame* frame) {
    uint8_t packed[2 + FRAME_MAX + PARITY_MAX];
    size_t length = (frame->bits + 7u) / 8u;
    size_t parity_length = (frame->bits / 8u + 7u) / 8u;
    packed[0] = (uint8_t)(frame->bits >> 8);
    packed[1] = (uint8_t)frame->bits;
    memcpy(packed + 2, frame->data, length);
    memcpy(packed + 2 + length, frame->parity, parity_length);
    return make_array_and_wipe(env, packed, 2 + length + parity_length, sizeof(packed));
}

JNI_MIFARE(jbyteArray)
Java_com_cindersocket_dfc_DfcNative_mifareExchange(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jbyteArray data,
    jbyteArray parity,
    jint bits) {
    (void)type;
    JniFrame request, reply = {0};
    if(!read_frame(env, data, parity, bits, &request)) return NULL;
    JniMifare* wrapper = mifare_handle(env, handle);
    if(wrapper == NULL) return NULL;
    int32_t status = dfc_ffi_mifare_exchange(
        wrapper->card,
        request.data,
        request.has_parity ? request.parity : NULL,
        request.bits,
        reply.data,
        reply.parity,
        sizeof(reply.data),
        &reply.bits);
    jni_handle_release(handle, JniHandleMifare);
    dfc_ffi_secure_zero(&request, sizeof(request));
    if(status != DFC_FFI_OK) {
        throw_dfc(env, status, 0, 0, "the MIFARE card could not answer");
        return NULL;
    }
    jbyteArray result = pack_frame(env, &reply);
    dfc_ffi_secure_zero(&reply, sizeof(reply));
    return result;
}

JNI_MIFARE(void)
Java_com_cindersocket_dfc_DfcNative_mifareFieldOff(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    JniMifare* wrapper = mifare_handle(env, handle);
    if(wrapper == NULL) return;
    int32_t status = dfc_ffi_mifare_field_off(wrapper->card);
    jni_handle_release(handle, JniHandleMifare);
    if(status != DFC_FFI_OK) throw_dfc(env, status, 0, 0, "could not end the field");
}

// In the order of the constants in DfcMifareCard.
static int32_t mifare_output(
    const DfcFfiMifare* card,
    jint what,
    uint8_t* out,
    size_t capacity,
    size_t* length) {
    switch(what) {
    case 0:
        return dfc_ffi_mifare_export_image(card, out, capacity, length);
    case 1:
        return dfc_ffi_mifare_export_record(card, out, capacity, length);
    case 2:
        return dfc_ffi_mifare_encode(card, out, capacity, length);
    default:
        return dfc_ffi_mifare_write_text(card, (char*)out, capacity, length);
    }
}

JNI_MIFARE(jbyteArray)
Java_com_cindersocket_dfc_DfcNative_mifareExport(JNIEnv* env, jclass type, jlong handle, jint what) {
    (void)type;
    JniMifare* wrapper = mifare_handle(env, handle);
    if(wrapper == NULL) return NULL;
    size_t length = 0;
    int32_t status = mifare_output(wrapper->card, what, NULL, 0, &length);
    uint8_t* bytes = NULL;
    // The sizing call of an image or record reports a buffer too small.
    if(status == DFC_FFI_OK || status == DFC_FFI_BUFFER_TOO_SMALL) {
        size_t capacity = length;
        status = DFC_FFI_OK;
        if(capacity != 0) {
            bytes = malloc(capacity);
            status = bytes == NULL ? DFC_FFI_OUT_OF_MEMORY :
                                     mifare_output(wrapper->card, what, bytes, capacity, &length);
        }
    }
    jni_handle_release(handle, JniHandleMifare);
    jbyteArray result = NULL;
    if(status == DFC_FFI_OK)
        result = make_array(env, bytes, length);
    else
        throw_dfc(env, status, 0, 0, "could not export the card");
    secure_free(bytes, length);
    return result;
}

JNI_MIFARE(jlong)
Java_com_cindersocket_dfc_DfcNative_mifareReaderCreate(JNIEnv* env, jclass type, jint card_type) {
    (void)type;
    DfcFfiMifareReader* reader = NULL;
    int32_t status = dfc_ffi_mifare_reader_new((uint32_t)card_type, &reader);
    if(status != DFC_FFI_OK) {
        throw_dfc(env, status, 0, 0, "could not create the MIFARE reader");
        return 0;
    }
    jlong handle = jni_handle_register(env, JniHandleMifareReader, reader);
    if(handle == 0) dfc_ffi_mifare_reader_free(reader);
    return handle;
}

JNI_MIFARE(void)
Java_com_cindersocket_dfc_DfcNative_mifareReaderFree(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    jni_handle_close(
        env, handle, JniHandleMifareReader, "invalid MIFARE reader handle", destroy_mifare_reader);
}

JNI_MIFARE(void)
Java_com_cindersocket_dfc_DfcNative_mifareReaderBegin(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jint op,
    jint address,
    jint count,
    jint amount,
    jint option,
    jbyteArray key,
    jbyteArray random,
    jbyteArray data) {
    (void)type;
    DfcFfiMifareOperation operation = {
        .operation = (uint32_t)op,
        .address = (uint32_t)address,
        .count = (uint32_t)count,
        .amount = (uint32_t)amount,
        .option = (uint32_t)option,
    };
    uint8_t* key_bytes = copy_array(env, key, &operation.key_length, false);
    uint8_t* random_bytes = NULL;
    uint8_t* data_bytes = NULL;
    if(!(*env)->ExceptionCheck(env))
        random_bytes = copy_array(env, random, &operation.random_length, false);
    if(!(*env)->ExceptionCheck(env))
        data_bytes = copy_array(env, data, &operation.data_length, false);
    DfcFfiMifareReader* reader = (*env)->ExceptionCheck(env) ? NULL :
                                                               mifare_reader_handle(env, handle);
    if(reader != NULL) {
        operation.key = key_bytes;
        operation.random = random_bytes;
        operation.data = data_bytes;
        int32_t status = dfc_ffi_mifare_reader_begin(reader, &operation);
        jni_handle_release(handle, JniHandleMifareReader);
        if(status != DFC_FFI_OK)
            throw_dfc(env, status, 0, 0, "the operation does not fit the card or the session");
    }
    secure_free(key_bytes, operation.key_length);
    secure_free(random_bytes, operation.random_length);
    secure_free(data_bytes, operation.data_length);
}

JNI_MIFARE(jbyteArray)
Java_com_cindersocket_dfc_DfcNative_mifareReaderStep(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jbyteArray data,
    jbyteArray parity,
    jint bits) {
    (void)type;
    JniFrame answer, request = {0};
    if(!read_frame(env, data, parity, bits, &answer)) return NULL;
    DfcFfiMifareReader* reader = mifare_reader_handle(env, handle);
    if(reader == NULL) return NULL;
    int32_t status = dfc_ffi_mifare_reader_step(
        reader,
        answer.data,
        answer.has_parity ? answer.parity : NULL,
        answer.bits,
        request.data,
        request.parity,
        sizeof(request.data),
        &request.bits);
    uint8_t refusal = dfc_ffi_mifare_reader_refusal(reader);
    jni_handle_release(handle, JniHandleMifareReader);
    dfc_ffi_secure_zero(&answer, sizeof(answer));
    if(status != DFC_FFI_OK && status != DFC_FFI_READER_PENDING) {
        throw_dfc(env, status, 0, refusal, "the MIFARE operation failed");
        return NULL;
    }
    jbyteArray result = pack_frame(env, &request);
    dfc_ffi_secure_zero(&request, sizeof(request));
    return result;
}

JNI_MIFARE(jbyteArray)
Java_com_cindersocket_dfc_DfcNative_mifareReaderResult(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    DfcFfiMifareReader* reader = mifare_reader_handle(env, handle);
    if(reader == NULL) return NULL;
    uint8_t bytes[DFC_FFI_MIFARE_READER_DATA_MAX];
    size_t length = 0;
    int32_t status = dfc_ffi_mifare_reader_result(reader, bytes, sizeof(bytes), &length);
    jni_handle_release(handle, JniHandleMifareReader);
    if(status != DFC_FFI_OK) {
        throw_dfc(env, status, 0, 0, "could not read the result");
        return NULL;
    }
    return make_array_and_wipe(env, bytes, length, sizeof(bytes));
}

JNI_MIFARE(void)
Java_com_cindersocket_dfc_DfcNative_mifareReaderAbort(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    DfcFfiMifareReader* reader = mifare_reader_handle(env, handle);
    if(reader == NULL) return;
    dfc_ffi_mifare_reader_abort(reader);
    jni_handle_release(handle, JniHandleMifareReader);
}

JNI_MIFARE(void)
Java_com_cindersocket_dfc_DfcNative_mifareReaderAssumeSelected(
    JNIEnv* env,
    jclass type,
    jlong handle,
    jbyteArray uid,
    jbyteArray atqa,
    jint sak) {
    (void)type;
    DfcFfiMifareIdentity identity = {.sak = (uint8_t)sak};
    size_t uid_length = 0, atqa_length = 0;
    if(!copy_bounded_array(
           env, uid, identity.uid, sizeof(identity.uid), &uid_length, "UID is too long") ||
       !copy_bounded_array(
           env, atqa, identity.atqa, sizeof(identity.atqa), &atqa_length, "ATQA is too long"))
        return;
    identity.uid_length = (uint8_t)uid_length;
    DfcFfiMifareReader* reader = mifare_reader_handle(env, handle);
    if(reader == NULL) return;
    int32_t status = atqa_length == sizeof(identity.atqa) ?
                         dfc_ffi_mifare_reader_assume_selected(reader, &identity) :
                         DFC_FFI_INVALID_ARGUMENT;
    jni_handle_release(handle, JniHandleMifareReader);
    if(status != DFC_FFI_OK) throw_dfc(env, status, 0, 0, "not a valid identity");
}

JNI_MIFARE(jbyteArray)
Java_com_cindersocket_dfc_DfcNative_mifareReaderIdentity(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    DfcFfiMifareReader* reader = mifare_reader_handle(env, handle);
    if(reader == NULL) return NULL;
    DfcFfiMifareIdentity identity = {0};
    int32_t status = dfc_ffi_mifare_reader_identity(reader, &identity);
    jni_handle_release(handle, JniHandleMifareReader);
    if(status != DFC_FFI_OK || identity.uid_length > sizeof(identity.uid)) {
        throw_dfc(env, status, 0, 0, "no card is selected");
        return NULL;
    }
    // SAK, ATQA, then the UID.
    uint8_t packed[3 + sizeof(identity.uid)] = {identity.sak, identity.atqa[0], identity.atqa[1]};
    memcpy(packed + 3, identity.uid, identity.uid_length);
    return make_array_and_wipe(env, packed, 3u + identity.uid_length, sizeof(packed));
}

JNI_MIFARE(jint)
Java_com_cindersocket_dfc_DfcNative_mifareReaderRefusal(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    DfcFfiMifareReader* reader = mifare_reader_handle(env, handle);
    if(reader == NULL) return 0;
    uint8_t refusal = dfc_ffi_mifare_reader_refusal(reader);
    jni_handle_release(handle, JniHandleMifareReader);
    return refusal;
}

JNI_MIFARE(jint)
Java_com_cindersocket_dfc_DfcNative_mifareReaderExtraTime(JNIEnv* env, jclass type, jlong handle) {
    (void)type;
    DfcFfiMifareReader* reader = mifare_reader_handle(env, handle);
    if(reader == NULL) return 0;
    uint32_t extra = dfc_ffi_mifare_reader_extra_time(reader);
    jni_handle_release(handle, JniHandleMifareReader);
    return (jint)extra;
}
