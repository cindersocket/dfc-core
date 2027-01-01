/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_file.h"

#include "dfc_tlv.h"

const char* dfc_der_status_name(DfcDerStatus status) {
    switch(status) {
    case DfcDerOk:
        return "ok";
    case DfcDerMalformed:
        return "malformed";
    case DfcDerUnsupported:
        return "unsupported";
    case DfcDerCapacity:
        return "capacity";
    }
    return "unknown";
}

#if DFC_ENABLE_DER_DECODER

size_t dfc_der_length(const uint8_t* data, size_t capacity) {
    if(!data) return 0;
    DfcTlvSlice input = {data, capacity};
    DfcTlv tlv;
    if(!dfc_tlv_next(&input, &tlv) || tlv.tag != DFC_DER_CREDENTIAL_TAG) return 0;
    size_t length = capacity - input.len;
    return length <= DFC_DER_MAX_SIZE ? length : 0;
}

#endif // DFC_ENABLE_DER_DECODER
