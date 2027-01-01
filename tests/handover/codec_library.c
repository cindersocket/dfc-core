/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "handover.h"

#include "dfc_der.h"
#include "dfc_model.h"

static int decode(void* model, const uint8_t* data, size_t length) {
    return dfc_der_decode(model, data, length);
}

static int encode(const void* model, uint8_t* out, size_t capacity, size_t* length) {
    if(!out) return dfc_der_encoded_size(model, length);
    return dfc_der_encode(model, out, capacity, length);
}

HANDOVER_EXPORT const HandoverCodec* handover_codec(void) {
    static const HandoverCodec codec = {
        .layout = DFC_MODEL_LAYOUT,
        .size = sizeof(DfcCredential),
        .decode = decode,
        .encode = encode,
    };
    return &codec;
}
