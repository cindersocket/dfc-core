/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_gen4_reader.h"

#if DFC_ENABLE_MIFARE_GEN4 && DFC_ENABLE_READER

#include <string.h>

#include "dfc_base.h"

#define NOT_A_FUNCTION SIZE_MAX

typedef struct {
    size_t takes;
    size_t brings; // Zero for a bare 90 00
} Shape;

static Shape shape_of(DfcGen4Function function) {
    switch(function) {
    case DfcGen4GetVersion:
        return (Shape){0, 5};
    case DfcGen4GetSettings:
        return (Shape){0, DFC_GEN4_SETTINGS_LENGTH + 2};
    case DfcGen4ReadBlock:
        return (Shape){1, DFC_MFC_BLOCK_LENGTH};
    case DfcGen4WriteBlock:
        return (Shape){1 + DFC_MFC_BLOCK_LENGTH, 0};
    case DfcGen4SetAts:
        return (Shape){1 + DFC_GEN4_ATS_MAX, 0};
    case DfcGen4SetAtqaSak:
        return (Shape){3, 0};
    case DfcGen4SetPassword:
        return (Shape){DFC_GEN4_PASSWORD_LENGTH, 0};
    case DfcGen4SetSettings:
        return (Shape){DFC_GEN4_SETTINGS_LENGTH, 0};
    case DfcGen4SetShadow:
    case DfcGen4SetUidLength:
    case DfcGen4SetType:
    case DfcGen4SetUltralightMode:
    case DfcGen4SetLastBlock:
    case DfcGen4SetBlock0Lock:
        return (Shape){1, 0};
    }
    return (Shape){NOT_A_FUNCTION, 0};
}

bool dfc_gen4_build_command(
    DfcTypeAFrame* request,
    const uint8_t password[DFC_GEN4_PASSWORD_LENGTH],
    DfcGen4Function function,
    const uint8_t* arguments,
    size_t length) {
    uint8_t message[6 + DFC_GEN4_SETTINGS_LENGTH] = {DFC_GEN4_COMMAND};
    dfc_type_a_silent(request);
    const size_t takes = shape_of(function).takes;
    if(takes == NOT_A_FUNCTION || length != takes || !password || (length && !arguments))
        return false;
    memcpy(message + 1, password, DFC_GEN4_PASSWORD_LENGTH);
    message[5] = (uint8_t)function;
    if(length) memcpy(message + 6, arguments, length);
    dfc_type_a_reply(request, message, 6 + length, true);
    dfc_secure_wipe(message, sizeof(message));
    return true;
}

DfcReaderStatus dfc_gen4_read_answer(
    const DfcTypeAFrame* answer,
    DfcGen4Function function,
    const uint8_t** data,
    size_t* length) {
    static const uint8_t accepted[] = {0x90, 0x00};
    Shape shape = shape_of(function);
    uint8_t code;
    size_t octets;
    *data = NULL;
    *length = 0;
    if(shape.takes == NOT_A_FUNCTION) return DfcReaderInvalid;
    switch(dfc_type_a_read_answer(answer, &code, &octets)) {
    case DfcTypeAAnswerData:
        break;
    case DfcTypeAAnswerDamaged:
        return DfcReaderIntegrityError;
    default:
        return DfcReaderCardError;
    }
    if(shape.brings == 0)
        return octets == sizeof(accepted) && memcmp(answer->data, accepted, octets) == 0 ?
                   DfcReaderOk :
                   DfcReaderProtocolError;
    if(octets != shape.brings) return DfcReaderProtocolError;
    *data = answer->data;
    *length = octets;
    return DfcReaderOk;
}

#endif // DFC_ENABLE_MIFARE_GEN4 && DFC_ENABLE_READER
