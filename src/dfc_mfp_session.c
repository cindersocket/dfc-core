/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_mfp_session.h"

#include "dfc_build_config.h"

#if DFC_ENABLE_MIFARE_PLUS

#include <string.h>

#include "dfc_base.h"
#include "dfc_challenge.h"

bool dfc_mfp_aes(
    bool encrypt,
    const uint8_t key[16],
    const uint8_t* chaining,
    const uint8_t* input,
    uint8_t* output,
    size_t length) {
    uint8_t iv[16] = {0};
    if(chaining) memcpy(iv, chaining, sizeof(iv));
    return dfc_cipher_cbc(DfcCipherAes, encrypt, key, 16, iv, input, output, length);
}

// Five octets of each challenge, five of both mixed, and a label.
static bool derive_key(
    const uint8_t* key,
    const uint8_t* random_a,
    const uint8_t* random_b,
    size_t taken,
    size_t mixed,
    uint8_t label,
    uint8_t* output) {
    uint8_t seed[16];
    memcpy(seed, random_a + taken, 5);
    memcpy(seed + 5, random_b + taken, 5);
    for(size_t i = 0; i < 5; i++)
        seed[10 + i] = random_a[mixed + i] ^ random_b[mixed + i];
    seed[15] = label;
    bool success = dfc_mfp_aes(true, key, NULL, seed, output, sizeof(seed));
    dfc_secure_wipe(seed, sizeof(seed));
    return success;
}

bool dfc_mfp_session_keys(
    const uint8_t key[16],
    const uint8_t random_a[16],
    const uint8_t random_b[16],
    uint8_t cipher_key[16],
    uint8_t mac_key[16]) {
    return derive_key(key, random_a, random_b, 11, 4, 0x11, cipher_key) &&
           derive_key(key, random_a, random_b, 7, 0, 0x22, mac_key);
}

void dfc_mfp_chaining_value(
    const uint8_t transaction_id[4],
    uint16_t reads,
    uint16_t writes,
    bool reply,
    uint8_t output[16]) {
    memcpy(output + (reply ? 12 : 0), transaction_id, 4);
    uint8_t* counters = output + (reply ? 0 : 4);
    for(size_t i = 0; i < 12; i += 4) {
        counters[i] = (uint8_t)reads;
        counters[i + 1] = (uint8_t)(reads >> 8);
        counters[i + 2] = (uint8_t)writes;
        counters[i + 3] = (uint8_t)(writes >> 8);
    }
}

#endif // DFC_ENABLE_MIFARE_PLUS
