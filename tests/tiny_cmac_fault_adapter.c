// The CMAC adapters, built for Tiny-Crypto with its CMAC calls routed to the
// block ciphers a fault test supplies.
//
// Tiny-Crypto computes a whole CMAC itself, so a test that replaces the block
// cipher cannot reach it. The adapter sources below are the shipped ones; only
// the calls they make are replaced. A CMAC then uses the same block operations,
// in the same order, as it does with the other backend, and one set of fault
// positions serves both.
#include "cmac_common.h"
#include "dfc_build_config.h"

#include <tiny_crypto/aes.h>
#include <tiny_crypto/des.h>

#define FAULT_MAX_SEGMENTS 8

// One CMAC runs at a time, and its input outlives it.
static struct {
    void* cipher;
    uint8_t key[24];
    size_t key_len;
    uint8_t subkey1[16];
    uint8_t subkey2[16];
    uint8_t iv[16];
    DfcCryptoSegment segments[FAULT_MAX_SEGMENTS];
    size_t segment_count;
    bool started;
    // The adapter checks a key by initializing and clearing a context, then
    // initializes again to compute. Both belong to one operation.
    bool checked;
} cmac;

static TC_status fault_set_iv(TC_bytes iv) {
    if(iv.length > sizeof(cmac.iv)) return TC_ERROR;
    memcpy(cmac.iv, iv.data, iv.length);
    cmac.started = true;
    return TC_OK;
}

static TC_status fault_update(TC_bytes data) {
    if(cmac.segment_count == FAULT_MAX_SEGMENTS) return TC_ERROR;
    cmac.segments[cmac.segment_count++] =
        (DfcCryptoSegment){.data = data.data, .length = data.length};
    return TC_OK;
}

static void fault_clear(void) {
    if(cmac.started) {
        memset(&cmac, 0, sizeof(cmac));
    } else {
        cmac.checked = true;
    }
}

#if DFC_ENABLE_AES_CRYPTO
static bool fault_aes_encrypt(void* cipher, const uint8_t* input, uint8_t* output) {
    return dfc_crypto_aes_block_encrypt(cipher, input, output);
}

static TC_status fault_aes_init(struct TC_AES_CMAC_ctx* ctx, TC_bytes key) {
    (void)ctx;
    static DfcCryptoAesBlock cipher;
    if(cmac.checked && cmac.cipher == &cipher && key.length == cmac.key_len &&
       memcmp(key.data, cmac.key, key.length) == 0) {
        cmac.checked = false;
        return TC_OK;
    }
    memset(&cmac, 0, sizeof(cmac));
    if(!dfc_crypto_aes_block_init(&cipher, key.data, key.length) ||
       !dfc_cmac_generate_subkeys(&cipher, fault_aes_encrypt, 16, 0x87, cmac.subkey1, cmac.subkey2))
        return TC_ERROR;
    cmac.cipher = &cipher;
    cmac.key_len = key.length;
    memcpy(cmac.key, key.data, key.length);
    return TC_OK;
}

static TC_status fault_aes_set_iv(struct TC_AES_CMAC_ctx* ctx, TC_bytes iv) {
    (void)ctx;
    return fault_set_iv(iv);
}

static TC_status fault_aes_update(struct TC_AES_CMAC_ctx* ctx, TC_bytes data) {
    (void)ctx;
    return fault_update(data);
}

static TC_status fault_aes_final(struct TC_AES_CMAC_ctx* ctx, TC_buffer tag) {
    (void)ctx;
    return dfc_cmac_compute(
               cmac.cipher,
               fault_aes_encrypt,
               cmac.subkey1,
               cmac.subkey2,
               16,
               cmac.segments,
               cmac.segment_count,
               cmac.iv,
               DfcCmacFinalStandard,
               tag.data) ?
               TC_OK :
               TC_ERROR;
}

static void fault_aes_clear(struct TC_AES_CMAC_ctx* ctx) {
    (void)ctx;
    fault_clear();
}

#define TC_AES_CMAC_init      fault_aes_init
#define TC_AES_CMAC_set_iv    fault_aes_set_iv
#define TC_AES_CMAC_update    fault_aes_update
#define TC_AES_CMAC_final     fault_aes_final
#define TC_AES_CMAC_ctx_clear fault_aes_clear
#endif
#include "aes_cmac.c"
#undef BLOCK_SIZE
#undef TAG

#if DFC_ENABLE_DES_CRYPTO
static bool fault_des_encrypt(void* cipher, const uint8_t* input, uint8_t* output) {
    return dfc_crypto_des_block_crypt(cipher, input, output);
}

static TC_status fault_des_init(struct TC_DES_CMAC_ctx* ctx, TC_bytes key) {
    (void)ctx;
    static DfcCryptoDesBlock cipher;
    if(cmac.checked && cmac.cipher == &cipher && key.length == cmac.key_len &&
       memcmp(key.data, cmac.key, key.length) == 0) {
        cmac.checked = false;
        return TC_OK;
    }
    memset(&cmac, 0, sizeof(cmac));
    if(!dfc_crypto_des_block_init(&cipher, true, key.data, key.length) ||
       !dfc_cmac_generate_subkeys(&cipher, fault_des_encrypt, 8, 0x1b, cmac.subkey1, cmac.subkey2))
        return TC_ERROR;
    cmac.cipher = &cipher;
    cmac.key_len = key.length;
    memcpy(cmac.key, key.data, key.length);
    return TC_OK;
}

static TC_status fault_des_set_iv(struct TC_DES_CMAC_ctx* ctx, TC_bytes iv) {
    (void)ctx;
    return fault_set_iv(iv);
}

static TC_status fault_des_update(struct TC_DES_CMAC_ctx* ctx, TC_bytes data) {
    (void)ctx;
    return fault_update(data);
}

static TC_status fault_des_final(struct TC_DES_CMAC_ctx* ctx, TC_buffer tag) {
    (void)ctx;
    return dfc_cmac_compute(
               cmac.cipher,
               fault_des_encrypt,
               cmac.subkey1,
               cmac.subkey2,
               8,
               cmac.segments,
               cmac.segment_count,
               cmac.iv,
               DfcCmacFinalStandard,
               tag.data) ?
               TC_OK :
               TC_ERROR;
}

static void fault_des_clear(struct TC_DES_CMAC_ctx* ctx) {
    (void)ctx;
    fault_clear();
}

#define TC_DES_CMAC_init      fault_des_init
#define TC_DES_CMAC_set_iv    fault_des_set_iv
#define TC_DES_CMAC_update    fault_des_update
#define TC_DES_CMAC_final     fault_des_final
#define TC_DES_CMAC_ctx_clear fault_des_clear
#endif
#include "des_cmac.c"
#undef BLOCK_SIZE
#undef TAG
