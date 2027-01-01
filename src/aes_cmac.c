#include "aes_cmac.h"

#include "dfc_build_config.h"
#include "dfc_common.h"

#if DFC_ENABLE_AES_CRYPTO
#include "cmac_internal.h"
#if defined(DFC_CRYPTO_BACKEND_TINY) && !defined(DFC_CMAC_TEST_BLOCK_HOOKS)
#include "cmac_tiny.h"
#else
#include "cmac_common.h"
#endif

#define BLOCK_SIZE 16

#define TAG "AESCMAC"

#if !defined(DFC_CRYPTO_BACKEND_TINY) || defined(DFC_CMAC_TEST_BLOCK_HOOKS)
static bool aes_cmac_encrypt_block(void* cipher, const uint8_t* input, uint8_t* output) {
    return dfc_crypto_aes_block_encrypt(cipher, input, output);
}
#endif

bool dfc_aes_cmac_context_init(DfcAesCmacContext* context, const uint8_t* key, size_t key_len) {
    if(!context) return false;
    memset(context, 0, sizeof(*context));
#if defined(DFC_CRYPTO_BACKEND_TINY) && !defined(DFC_CMAC_TEST_BLOCK_HOOKS)
    // compute() expands the schedule and derives the subkeys. Doing it here as
    // well only to validate the key would double that work for every CMAC.
    if(!key || key_len != TC_AES_KEYLEN) return false;
    memcpy(context->key, key, key_len);
    context->key_len = key_len;
#else
    if(!dfc_crypto_aes_block_init(&context->cipher, key, key_len)) {
        dfc_secure_wipe(context, sizeof(*context));
        return false;
    }
    if(!dfc_cmac_generate_subkeys(
           &context->cipher,
           aes_cmac_encrypt_block,
           BLOCK_SIZE,
           0x87,
           context->subkey1,
           context->subkey2)) {
        dfc_aes_cmac_context_clear(context);
        return false;
    }
#endif
    context->initialized = true;
    return true;
}

void dfc_aes_cmac_context_clear(DfcAesCmacContext* context) {
    if(!context) return;
#if !defined(DFC_CRYPTO_BACKEND_TINY) || defined(DFC_CMAC_TEST_BLOCK_HOOKS)
    dfc_secure_wipe(context->subkey1, sizeof(context->subkey1));
    dfc_secure_wipe(context->subkey2, sizeof(context->subkey2));
    dfc_crypto_aes_block_clear(&context->cipher);
#endif
    dfc_secure_wipe(context, sizeof(*context));
}

bool aes_cmac_with_iv(
    uint8_t* key,
    size_t key_len,
    uint8_t* message,
    size_t message_len,
    uint8_t* iv,
    uint8_t* cmac) {
    DfcCryptoSegment segment = {.data = message, .length = message_len};
    return aes_cmac_segments_with_iv(key, key_len, &segment, 1, iv, cmac);
}

bool aes_cmac_segments_with_iv(
    uint8_t* key,
    size_t key_len,
    const DfcCryptoSegment* segments,
    size_t segment_count,
    uint8_t* iv,
    uint8_t* cmac) {
    DfcAesCmacContext context;
    if(!dfc_aes_cmac_context_init(&context, key, key_len)) {
        if(cmac) memset(cmac, 0, BLOCK_SIZE);
        return false;
    }
    bool success = dfc_aes_cmac_context_compute(
        &context, segments, segment_count, iv, DfcCmacFinalStandard, cmac);
    dfc_aes_cmac_context_clear(&context);
    return success;
}

bool dfc_aes_cmac_context_compute(
    DfcAesCmacContext* context,
    const DfcCryptoSegment* segments,
    size_t segment_count,
    const uint8_t iv[BLOCK_SIZE],
    DfcCmacFinalMode final_mode,
    uint8_t cmac[BLOCK_SIZE]) {
    if(!context || !context->initialized) {
        if(cmac) memset(cmac, 0, BLOCK_SIZE);
        return false;
    }
#if defined(DFC_CRYPTO_BACKEND_TINY) && !defined(DFC_CMAC_TEST_BLOCK_HOOKS)
    size_t input_length;
    bool success = false;
    struct TC_AES_CMAC_ctx tiny;
    if(!iv || !cmac ||
       !dfc_cmac_tiny_input_length(segments, segment_count, BLOCK_SIZE, final_mode, &input_length))
        goto failed;
    if(TC_AES_CMAC_init(&tiny, (TC_bytes){context->key, context->key_len}) != TC_OK) goto failed;
    if(TC_AES_CMAC_set_iv(&tiny, (TC_bytes){iv, BLOCK_SIZE}) != TC_OK) goto clear;
    for(size_t i = 0; i < segment_count && input_length; i++) {
        size_t take = segments[i].length < input_length ? segments[i].length : input_length;
        if(TC_AES_CMAC_update(&tiny, (TC_bytes){segments[i].data, take}) != TC_OK) goto clear;
        input_length -= take;
    }
    success = TC_AES_CMAC_final(&tiny, (TC_buffer){cmac, BLOCK_SIZE}) == TC_OK;
clear:
    TC_AES_CMAC_ctx_clear(&tiny);
    if(success) return true;
failed:
    if(cmac) memset(cmac, 0, BLOCK_SIZE);
    return false;
#else
    return dfc_cmac_compute(
        &context->cipher,
        aes_cmac_encrypt_block,
        context->subkey1,
        context->subkey2,
        BLOCK_SIZE,
        segments,
        segment_count,
        iv,
        final_mode,
        cmac);
#endif
}

bool aes_cmac(uint8_t* key, size_t key_len, uint8_t* message, size_t message_len, uint8_t* cmac) {
    uint8_t iv[BLOCK_SIZE] = {0};
    return aes_cmac_with_iv(key, key_len, message, message_len, iv, cmac);
}

#endif
