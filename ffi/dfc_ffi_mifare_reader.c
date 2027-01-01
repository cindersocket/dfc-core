/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_ffi_mifare.h"

#include <stdlib.h>
#include <string.h>

#include "dfc_base.h"
#include "dfc_ffi_internal.h"

#if DFC_ENABLE_MIFARE_READER

#include "dfc_gen4_reader.h"
#include "dfc_iso_dep.h"
#include "dfc_iso_dep_reader.h"
#include "dfc_mfc_reader.h"
#include "dfc_mfp_reader.h"
#include "dfc_mfu_reader.h"
#include "dfc_type_a_reader.h"

#define FAMILY_CLASSIC    (DFC_ENABLE_CRYPTO1)
#define FAMILY_ULTRALIGHT (DFC_ENABLE_ULTRALIGHT_FAMILY)
#define MESSAGE_MAX       256

// Which part of the reader has the operation under way.
typedef enum {
    RunsNothing,
    RunsSelection,
    RunsClassic,
    RunsUltralight,
    RunsSettings, // Of the magic card
    RunsLink, // Activation, deselection or one message
    RunsPlus,
} Running;

struct DfcFfiMifareReader {
    uint32_t type;
    Running running;
    uint32_t operation;
    bool unsent;
    bool selected;
    DfcTypeAReader selection;
    DfcTypeAFrame request; // Of a settings command
    DfcTypeAFrame answer; // What an Ultralight reader's data points into
    uint8_t refusal;
    size_t length; // Of `data`
    uint8_t data[DFC_FFI_MIFARE_READER_DATA_MAX];
#if FAMILY_CLASSIC
    DfcMfcReader classic;
#endif
#if FAMILY_ULTRALIGHT
    DfcMfuReader ultralight;
#endif
#if DFC_ENABLE_MIFARE_GEN4
    DfcGen4Function function;
#endif
#if DFC_ENABLE_MIFARE_PLUS
    DfcMfpReader plus;
    DfcIsoDepReader link;
    uint8_t message[MESSAGE_MAX];
    size_t message_length;
    uint8_t reply[MESSAGE_MAX];
#endif
};

_Static_assert(
    DFC_FFI_READER_PENDING == DfcReaderPending &&
        DFC_FFI_READER_UNSUPPORTED == DfcReaderUnsupported,
    "reader status values drifted");
_Static_assert(
    DFC_FFI_MIFARE_READER_DATA_MAX >= DFC_TYPE_A_FRAME_MAX,
    "a reader's result does not fit");

static bool type_is_built(uint32_t type) {
    switch(type) {
    case DFC_FFI_MIFARE_MINI:
        return DFC_ENABLE_MIFARE_MINI;
    case DFC_FFI_MIFARE_CLASSIC_1K:
    case DFC_FFI_MIFARE_CLASSIC_4K:
        return DFC_ENABLE_MIFARE_CLASSIC;
    case DFC_FFI_MIFARE_ULTRALIGHT:
        return DFC_ENABLE_MIFARE_ULTRALIGHT;
    case DFC_FFI_MIFARE_ULTRALIGHT_C:
        return DFC_ENABLE_MIFARE_ULTRALIGHT_C;
    case DFC_FFI_MIFARE_ULTRALIGHT_EV1:
        return DFC_ENABLE_MIFARE_ULTRALIGHT_EV1;
    case DFC_FFI_MIFARE_ULTRALIGHT_AES:
        return DFC_ENABLE_MIFARE_ULTRALIGHT_AES;
    case DFC_FFI_MIFARE_PLUS:
        return DFC_ENABLE_MIFARE_PLUS;
    case DFC_FFI_MIFARE_GEN4:
        return DFC_ENABLE_MIFARE_GEN4;
    default:
        return false;
    }
}

#if FAMILY_ULTRALIGHT
static bool is_ultralight(uint32_t type) {
    return type >= DFC_FFI_MIFARE_ULTRALIGHT && type <= DFC_FFI_MIFARE_ULTRALIGHT_AES;
}
#endif

uint32_t dfc_ffi_mifare_reader_types(void) {
    uint32_t types = 0;
    for(uint32_t type = 0; type <= DFC_FFI_MIFARE_GEN4; type++)
        types |= (uint32_t)type_is_built(type) << type;
    return types;
}

int32_t dfc_ffi_mifare_reader_new(uint32_t type, DfcFfiMifareReader** out) {
    if(!out) return DFC_FFI_INVALID_ARGUMENT;
    *out = NULL;
    if(type > DFC_FFI_MIFARE_GEN4) return DFC_FFI_INVALID_ARGUMENT;
    if(!type_is_built(type)) return DFC_FFI_UNSUPPORTED;
    DfcFfiMifareReader* reader = calloc(1, sizeof(*reader));
    if(!reader) return DFC_FFI_OUT_OF_MEMORY;
    reader->type = type;
    *out = reader;
    return DFC_FFI_OK;
}

void dfc_ffi_mifare_reader_free(DfcFfiMifareReader* reader) {
    if(!reader) return;
    dfc_secure_wipe(reader, sizeof(*reader));
    free(reader);
}

// Every part starts afresh with a card that was just selected.
static void forget(DfcFfiMifareReader* reader) {
#if FAMILY_CLASSIC
    dfc_mfc_reader_forget(&reader->classic);
    dfc_mfc_reader_init(&reader->classic, &reader->selection.identity);
#endif
#if FAMILY_ULTRALIGHT
    dfc_mfu_reader_forget(&reader->ultralight);
    if(is_ultralight(reader->type))
        dfc_mfu_reader_init(
            &reader->ultralight, (DfcMfuType)(reader->type - DFC_FFI_MIFARE_ULTRALIGHT));
#endif
#if DFC_ENABLE_MIFARE_PLUS
    dfc_mfp_reader_forget(&reader->plus);
    dfc_mfp_reader_init(&reader->plus);
    dfc_secure_wipe(reader->message, sizeof(reader->message));
    dfc_secure_wipe(reader->reply, sizeof(reader->reply));
    reader->link.active = false;
#endif
}

#if FAMILY_ULTRALIGHT
_Static_assert(
    DfcMfuOriginal == DFC_FFI_MIFARE_ULTRALIGHT - DFC_FFI_MIFARE_ULTRALIGHT &&
        DfcMfuC == DFC_FFI_MIFARE_ULTRALIGHT_C - DFC_FFI_MIFARE_ULTRALIGHT &&
        DfcMfuEv1 == DFC_FFI_MIFARE_ULTRALIGHT_EV1 - DFC_FFI_MIFARE_ULTRALIGHT &&
        DfcMfuAes == DFC_FFI_MIFARE_ULTRALIGHT_AES - DFC_FFI_MIFARE_ULTRALIGHT,
    "Ultralight types drifted");
#endif

static bool gives(const DfcFfiMifareOperation* operation, size_t length) {
    return operation->data && operation->data_length == length;
}

static DfcReaderStatus
    begin_selection(DfcFfiMifareReader* reader, const DfcFfiMifareOperation* operation) {
    if(operation->data_length == 0) {
        dfc_type_a_reader_begin(&reader->selection, operation->option != 0);
    } else {
        if(!operation->data || operation->data_length > DFC_TYPE_A_UID_MAX ||
           operation->data_length % 3 != 1)
            return DfcReaderInvalid;
        dfc_type_a_reader_begin_known(
            &reader->selection, operation->data, (uint8_t)operation->data_length);
    }
    reader->selected = false;
    reader->running = RunsSelection;
    return DfcReaderOk;
}

#if FAMILY_CLASSIC
static DfcReaderStatus
    begin_classic(DfcFfiMifareReader* reader, const DfcFfiMifareOperation* operation) {
    DfcMfcReader* classic = &reader->classic;
    uint8_t block = (uint8_t)operation->address;
    if(operation->address > UINT8_MAX) return DfcReaderInvalid;
    reader->running = RunsClassic;
    switch(operation->operation) {
    case DFC_FFI_MIFARE_OP_LOGIN:
        if(operation->key_length != DFC_CRYPTO1_KEY_LENGTH || operation->random_length != 4 ||
           operation->option > DfcMfcLoginBackdoorB - DfcMfcLoginA)
            return DfcReaderInvalid;
        return dfc_mfc_reader_begin_login(
            classic,
            (DfcMfcLogin)(DfcMfcLoginA + operation->option),
            block,
            operation->key,
            operation->random);
    case DFC_FFI_MIFARE_OP_READ:
        return operation->count == 1 ? dfc_mfc_reader_begin_read(classic, block) :
                                       DfcReaderInvalid;
    case DFC_FFI_MIFARE_OP_WRITE:
        return gives(operation, DFC_MFC_BLOCK_LENGTH) ?
                   dfc_mfc_reader_begin_write(classic, block, operation->data) :
                   DfcReaderInvalid;
    case DFC_FFI_MIFARE_OP_INCREMENT:
        return dfc_mfc_reader_begin_value(classic, DfcMfcIncrement, block, operation->amount);
    case DFC_FFI_MIFARE_OP_DECREMENT:
        return dfc_mfc_reader_begin_value(classic, DfcMfcDecrement, block, operation->amount);
    case DFC_FFI_MIFARE_OP_RESTORE:
        return dfc_mfc_reader_begin_value(classic, DfcMfcRestore, block, 0);
    case DFC_FFI_MIFARE_OP_TRANSFER:
        return dfc_mfc_reader_begin_transfer(classic, block);
    case DFC_FFI_MIFARE_OP_MODULATION:
        return dfc_mfc_reader_begin_modulation(classic, operation->option != 0);
    case DFC_FFI_MIFARE_OP_UNLOCK:
        return dfc_mfc_reader_begin_unlock(classic);
    case DFC_FFI_MIFARE_OP_HALT:
        return dfc_mfc_reader_begin_halt(classic);
    default:
        return DfcReaderUnsupported;
    }
}
#endif

#if FAMILY_ULTRALIGHT
static DfcReaderStatus
    begin_ultralight(DfcFfiMifareReader* reader, const DfcFfiMifareOperation* operation) {
    DfcMfuReader* card = &reader->ultralight;
    uint8_t page = (uint8_t)operation->address;
    if(operation->address > UINT8_MAX) return DfcReaderInvalid;
    reader->running = RunsUltralight;
    switch(operation->operation) {
#if DFC_ENABLE_MIFARE_ULTRALIGHT_C || DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    case DFC_FFI_MIFARE_OP_LOGIN:
        if(operation->key_length != DFC_MFU_KEY_LENGTH ||
           operation->random_length != (card->type == DfcMfuC ? 8u : 16u))
            return DfcReaderInvalid;
        return dfc_mfu_reader_begin_login(
            card, page, operation->key, operation->random, operation->option != 0);
#endif
    case DFC_FFI_MIFARE_OP_READ:
        return operation->count == 4 ? dfc_mfu_reader_begin_read(card, page) : DfcReaderInvalid;
    case DFC_FFI_MIFARE_OP_FAST_READ:
        if(operation->count == 0 || operation->count > UINT8_MAX + 1u - page)
            return DfcReaderInvalid;
        return dfc_mfu_reader_begin_fast_read(card, page, (uint8_t)(page + operation->count - 1));
    case DFC_FFI_MIFARE_OP_WRITE:
        if(!gives(operation, DFC_MFU_PAGE_LENGTH)) return DfcReaderInvalid;
        return operation->option ?
                   dfc_mfu_reader_begin_compatible_write(card, page, operation->data) :
                   dfc_mfu_reader_begin_write(card, page, operation->data);
    case DFC_FFI_MIFARE_OP_PASSWORD:
        return operation->key && operation->key_length == 4 ?
                   dfc_mfu_reader_begin_password(card, operation->key) :
                   DfcReaderInvalid;
    case DFC_FFI_MIFARE_OP_VERSION:
        return dfc_mfu_reader_begin_version(card);
    case DFC_FFI_MIFARE_OP_READ_SIGNATURE:
        return dfc_mfu_reader_begin_read_signature(card);
    case DFC_FFI_MIFARE_OP_READ_COUNTER:
        return dfc_mfu_reader_begin_read_counter(card, page);
    case DFC_FFI_MIFARE_OP_INCREMENT:
        return dfc_mfu_reader_begin_increment(card, page, operation->amount);
    case DFC_FFI_MIFARE_OP_CHECK_TEARING:
        return dfc_mfu_reader_begin_check_tearing(card, page);
    case DFC_FFI_MIFARE_OP_SELECT_VIRTUAL_CARD:
        return gives(operation, 20) ? dfc_mfu_reader_begin_select_virtual_card(
                                          card, operation->data, operation->data + 16) :
                                      DfcReaderInvalid;
    case DFC_FFI_MIFARE_OP_WRITE_SIGNATURE:
        return gives(operation, 4) ?
                   dfc_mfu_reader_begin_write_signature(card, page, operation->data) :
                   DfcReaderInvalid;
    case DFC_FFI_MIFARE_OP_LOCK_SIGNATURE:
        return operation->option <= DfcMfuSignatureFrozen ?
                   dfc_mfu_reader_begin_lock_signature(
                       card, (DfcMfuSignatureLock)operation->option) :
                   DfcReaderInvalid;
    case DFC_FFI_MIFARE_OP_HALT:
        return dfc_mfu_reader_begin_halt(card);
    default:
        return DfcReaderUnsupported;
    }
}
#endif

#if DFC_ENABLE_MIFARE_PLUS
// Level 1 belongs to the Classic reader, which is why this one leaves most operations of
// a card that ISO-DEP has not been started with to it.
static bool is_for_plus(const DfcFfiMifareReader* reader, const DfcFfiMifareOperation* operation) {
    switch(operation->operation) {
    case DFC_FFI_MIFARE_OP_ACTIVATE:
    case DFC_FFI_MIFARE_OP_DESELECT:
    case DFC_FFI_MIFARE_OP_MESSAGE:
    case DFC_FFI_MIFARE_OP_PERSONALIZE:
    case DFC_FFI_MIFARE_OP_COMMIT:
        return true;
    case DFC_FFI_MIFARE_OP_LOGIN:
        return operation->key_length == DFC_MFP_KEY_LENGTH;
    default:
        return reader->link.active;
    }
}

// The largest frame that both the radio and this build can take.
static uint8_t frame_size_code(uint32_t code) {
    while(code && dfc_iso_dep_max_inf((uint8_t)code) + 3u > DFC_TYPE_A_FRAME_MAX)
        code--;
    return (uint8_t)code;
}

static DfcReaderStatus
    begin_plus(DfcFfiMifareReader* reader, const DfcFfiMifareOperation* operation) {
    DfcMfpReader* plus = &reader->plus;
    uint16_t address = (uint16_t)operation->address;
    if(operation->address > UINT16_MAX) return DfcReaderInvalid;
    reader->running = RunsLink;
    reader->message_length = 0;
    switch(operation->operation) {
    case DFC_FFI_MIFARE_OP_ACTIVATE:
        if(operation->option > 8) return DfcReaderInvalid;
        dfc_iso_dep_reader_begin(&reader->link, frame_size_code(operation->option));
        return DfcReaderOk;
    case DFC_FFI_MIFARE_OP_DESELECT:
        return dfc_iso_dep_reader_begin_deselect(&reader->link);
    case DFC_FFI_MIFARE_OP_MESSAGE:
        if(!operation->data || operation->data_length == 0 ||
           operation->data_length > sizeof(reader->message))
            return DfcReaderInvalid;
        memcpy(reader->message, operation->data, operation->data_length);
        reader->message_length = operation->data_length;
        return dfc_iso_dep_reader_begin_message(
            &reader->link,
            reader->message,
            reader->message_length,
            reader->reply,
            sizeof(reader->reply));
    }
    reader->running = RunsPlus;
    switch(operation->operation) {
    case DFC_FFI_MIFARE_OP_PERSONALIZE:
        return gives(operation, DFC_MFC_BLOCK_LENGTH) ?
                   dfc_mfp_reader_begin_personalize(plus, address, operation->data) :
                   DfcReaderInvalid;
    case DFC_FFI_MIFARE_OP_COMMIT:
        return dfc_mfp_reader_begin_commit(plus);
    case DFC_FFI_MIFARE_OP_LOGIN:
        return operation->random_length == DFC_MFP_CHALLENGE ?
                   dfc_mfp_reader_begin_login(
                       plus, operation->option != 0, address, operation->key, operation->random) :
                   DfcReaderInvalid;
    case DFC_FFI_MIFARE_OP_READ:
        return operation->count <= DFC_MFP_READ_BLOCKS_MAX ?
                   dfc_mfp_reader_begin_read(
                       plus, address, (uint8_t)operation->count, operation->option != 0) :
                   DfcReaderInvalid;
    case DFC_FFI_MIFARE_OP_WRITE: {
        size_t blocks = operation->data_length / DFC_MFC_BLOCK_LENGTH;
        return operation->data_length % DFC_MFC_BLOCK_LENGTH == 0 &&
                       blocks <= DFC_MFP_WRITE_BLOCKS_MAX ?
                   dfc_mfp_reader_begin_write(plus, address, (uint8_t)blocks, operation->data) :
                   DfcReaderInvalid;
    }
    default:
        return DfcReaderUnsupported;
    }
}
#endif

static DfcReaderStatus begin(DfcFfiMifareReader* reader, const DfcFfiMifareOperation* operation) {
    if(operation->operation == DFC_FFI_MIFARE_OP_SELECT) return begin_selection(reader, operation);
    // Only the unlocking of a Gen 1a card comes without a selection.
    if(!reader->selected && operation->operation != DFC_FFI_MIFARE_OP_UNLOCK)
        return DfcReaderInvalid;
#if DFC_ENABLE_MIFARE_GEN4
    if(operation->operation == DFC_FFI_MIFARE_OP_SETTINGS) {
        if(reader->type != DFC_FFI_MIFARE_GEN4) return DfcReaderUnsupported;
        if(!operation->key || operation->key_length != DFC_GEN4_PASSWORD_LENGTH ||
           operation->address > UINT8_MAX)
            return DfcReaderInvalid;
        reader->function = (DfcGen4Function)operation->address;
        reader->running = RunsSettings;
        return dfc_gen4_build_command(
                   &reader->request,
                   operation->key,
                   reader->function,
                   operation->data,
                   operation->data_length) ?
                   DfcReaderOk :
                   DfcReaderInvalid;
    }
#endif
#if FAMILY_ULTRALIGHT
    if(is_ultralight(reader->type)) return begin_ultralight(reader, operation);
#endif
#if DFC_ENABLE_MIFARE_PLUS
    if(reader->type == DFC_FFI_MIFARE_PLUS && is_for_plus(reader, operation))
        return begin_plus(reader, operation);
#endif
#if FAMILY_CLASSIC
    return begin_classic(reader, operation);
#else
    return DfcReaderUnsupported;
#endif
}

int32_t dfc_ffi_mifare_reader_begin(
    DfcFfiMifareReader* reader,
    const DfcFfiMifareOperation* operation) {
    if(!reader || !operation || reader->running != RunsNothing) return DfcReaderInvalid;
    dfc_secure_wipe(reader->data, sizeof(reader->data));
    reader->length = 0;
    reader->refusal = DFC_READER_SILENCE;
    DfcReaderStatus status = begin(reader, operation);
    reader->unsent = true;
    reader->operation = operation->operation;
    if(status != DfcReaderOk) reader->running = RunsNothing;
    return status;
}

static void keep(DfcFfiMifareReader* reader, const uint8_t* data, size_t length) {
    if(length) memcpy(reader->data, data, length);
    reader->length = length;
}

#if DFC_ENABLE_MIFARE_PLUS
// The octets of an answer without their CRC. None when it is damaged or missing.
static size_t plain_octets(const DfcTypeAFrame* answer) {
    size_t length;
    uint8_t code;
    return dfc_type_a_read_answer(answer, &code, &length) == DfcTypeAAnswerData ? length : 0;
}

static DfcReaderStatus
    step_link(DfcFfiMifareReader* reader, const DfcTypeAFrame* answer, DfcTypeAFrame* request) {
    uint8_t output[DFC_ISO_DEP_READER_FRAME_MAX];
    size_t length;
    DfcReaderStatus status = dfc_iso_dep_reader_step(
        &reader->link, answer->data, plain_octets(answer), output, &length);
    if(status == DfcReaderPending) dfc_type_a_reply(request, output, length, true);
    return status;
}

static DfcReaderStatus
    step_plus(DfcFfiMifareReader* reader, const DfcTypeAFrame* answer, DfcTypeAFrame* request) {
    const uint8_t* reply = answer->data;
    size_t length = 0;
    if(!reader->link.active) {
        length = plain_octets(answer);
    } else if(!reader->unsent) {
        DfcReaderStatus status = step_link(reader, answer, request);
        if(status != DfcReaderOk) return status;
        reply = reader->reply;
        length = reader->link.answer_length;
    }
    DfcReaderStatus status = dfc_mfp_reader_step(
        &reader->plus, reply, length, reader->message, &reader->message_length);
    reader->refusal = reader->plus.refusal;
    if(status != DfcReaderPending) return status;
    if(!reader->link.active) {
        dfc_type_a_reply(request, reader->message, reader->message_length, true);
        return request->bits ? DfcReaderPending : DfcReaderInvalid;
    }
    static const DfcTypeAFrame silence;
    status = dfc_iso_dep_reader_begin_message(
        &reader->link,
        reader->message,
        reader->message_length,
        reader->reply,
        sizeof(reader->reply));
    return status == DfcReaderOk ? step_link(reader, &silence, request) : status;
}
#endif

static DfcReaderStatus
    step(DfcFfiMifareReader* reader, const DfcTypeAFrame* answer, DfcTypeAFrame* request) {
    DfcReaderStatus status = DfcReaderInvalid;
    switch(reader->running) {
    case RunsSelection:
        status = dfc_type_a_reader_step(&reader->selection, answer, request);
        if(status == DfcReaderOk) {
            forget(reader);
            keep(reader, reader->selection.identity.uid, reader->selection.identity.uid_length);
        }
        break;
#if FAMILY_CLASSIC
    case RunsClassic:
        status = dfc_mfc_reader_step(&reader->classic, answer, request);
        reader->refusal = reader->classic.refusal;
        if(status == DfcReaderOk && reader->operation == DFC_FFI_MIFARE_OP_READ)
            keep(reader, reader->classic.data, sizeof(reader->classic.data));
        break;
#endif
#if FAMILY_ULTRALIGHT
    case RunsUltralight:
        status = dfc_mfu_reader_step(&reader->ultralight, answer, request);
        reader->refusal = reader->ultralight.refusal;
        if(status == DfcReaderOk)
            keep(
                reader,
                reader->ultralight.data,
                reader->ultralight.data ? reader->ultralight.length : 0);
        break;
#endif
#if DFC_ENABLE_MIFARE_GEN4
    case RunsSettings:
        if(reader->unsent) {
            *request = reader->request;
            dfc_secure_wipe(&reader->request, sizeof(reader->request));
            return DfcReaderPending;
        } else {
            const uint8_t* data;
            size_t length;
            status = dfc_gen4_read_answer(answer, reader->function, &data, &length);
            if(status == DfcReaderOk) keep(reader, data, length);
            if(status == DfcReaderCardError) {
                uint8_t code;
                if(dfc_type_a_read_answer(answer, &code, &length) == DfcTypeAAnswerShort)
                    reader->refusal = code;
            }
        }
        break;
#endif
#if DFC_ENABLE_MIFARE_PLUS
    case RunsLink: {
        bool activating = !reader->link.active;
        status = step_link(reader, answer, request);
#if DFC_TYPE_A_FRAME_MAX - 3 < UINT8_MAX
        // A card may take longer frames than this build has room for.
        if(activating && reader->link.max_inf > DFC_TYPE_A_FRAME_MAX - 3)
            reader->link.max_inf = DFC_TYPE_A_FRAME_MAX - 3;
#endif
        if(status == DfcReaderOk && activating)
            keep(
                reader,
                reader->link.ats,
                reader->link.ats[0] < sizeof(reader->link.ats) ? reader->link.ats[0] :
                                                                 sizeof(reader->link.ats));
        else if(status == DfcReaderOk && reader->message_length)
            keep(reader, reader->reply, reader->link.answer_length);
        break;
    }
    case RunsPlus:
        status = step_plus(reader, answer, request);
        if(status == DfcReaderOk) keep(reader, reader->plus.data, reader->plus.length);
        break;
#endif
    default:
        break;
    }
    return status;
}

// A card in ISO-DEP stays there after a refusal, and only deselecting it or the loss of the
// field brings it out.
static bool link_is_active(const DfcFfiMifareReader* reader) {
#if DFC_ENABLE_MIFARE_PLUS
    return reader->link.active;
#else
    (void)reader;
    return false;
#endif
}

static bool leaves_selected(const DfcFfiMifareReader* reader) {
    switch(reader->operation) {
    case DFC_FFI_MIFARE_OP_HALT:
    case DFC_FFI_MIFARE_OP_DESELECT:
        return false;
#if DFC_ENABLE_MIFARE_GEN4
    case DFC_FFI_MIFARE_OP_SETTINGS:
        return reader->function != DfcGen4GetSettings;
#endif
    default:
        return true;
    }
}

int32_t dfc_ffi_mifare_reader_step(
    DfcFfiMifareReader* reader,
    const uint8_t* answer,
    const uint8_t* answer_parity,
    size_t answer_bits,
    uint8_t* request,
    uint8_t* request_parity,
    size_t request_capacity,
    size_t* request_bits) {
    if(!request_bits) return DfcReaderInvalid;
    *request_bits = 0;
    if(!reader || !request || !request_parity || (answer_bits && !answer) ||
       reader->running == RunsNothing)
        return DfcReaderInvalid;
    if(request_capacity < DFC_TYPE_A_FRAME_MAX) return DfcReaderBufferTooSmall;

    DfcTypeAFrame* received = &reader->answer;
    DfcTypeAFrame next;
    dfc_type_a_silent(&next);
    memset(received, 0, sizeof(*received));
    received->parity_unknown = !answer_parity;
    // No reader expects a longer one. Cut inside an octet, it counts as damaged.
    received->bits = (uint16_t)(answer_bits <= DFC_TYPE_A_FRAME_MAX * 8 ?
                                    answer_bits :
                                    DFC_TYPE_A_FRAME_MAX * 8 - 1);
    if(received->bits) memcpy(received->data, answer, (received->bits + 7u) / 8);
    if(answer_parity) memcpy(received->parity, answer_parity, (received->bits / 8 + 7u) / 8);

    DfcReaderStatus status = step(reader, received, &next);
    reader->unsent = false;
    if(status == DfcReaderPending) {
        memcpy(request, next.data, (next.bits + 7u) / 8);
        memcpy(request_parity, next.parity, (next.bits / 8 + 7u) / 8);
        *request_bits = next.bits;
    } else {
        if(status == DfcReaderBufferTooSmall) status = DfcReaderProtocolError; // Not ours
        reader->selected = (status == DfcReaderOk && leaves_selected(reader)) ||
                           link_is_active(reader);
        reader->running = RunsNothing;
        // Keys and sessions are of no more use without the card.
        if(!reader->selected) forget(reader);
        dfc_secure_wipe(received, sizeof(*received));
    }
    dfc_secure_wipe(&next, sizeof(next));
    return status;
}

void dfc_ffi_mifare_reader_abort(DfcFfiMifareReader* reader) {
    if(!reader || reader->running == RunsNothing) return;
    reader->running = RunsNothing;
    reader->selected = false;
    dfc_secure_wipe(&reader->request, sizeof(reader->request));
    dfc_secure_wipe(&reader->answer, sizeof(reader->answer));
    // Its keys and sessions are of no more use either.
    forget(reader);
}

int32_t
    dfc_ffi_mifare_reader_identity(const DfcFfiMifareReader* reader, DfcFfiMifareIdentity* out) {
    if(!out) return DFC_FFI_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    if(!reader || !reader->selected) return DFC_FFI_INVALID_ARGUMENT;
    const DfcTypeAIdentity* identity = &reader->selection.identity;
    memcpy(out->uid, identity->uid, identity->uid_length);
    out->uid_length = identity->uid_length;
    memcpy(out->atqa, identity->atqa, sizeof(out->atqa));
    out->sak = identity->sak;
    return DFC_FFI_OK;
}

int32_t dfc_ffi_mifare_reader_assume_selected(
    DfcFfiMifareReader* reader,
    const DfcFfiMifareIdentity* identity) {
    if(!reader || !identity || reader->running != RunsNothing) return DFC_FFI_INVALID_ARGUMENT;
    DfcTypeAIdentity known = {.uid_length = identity->uid_length, .sak = identity->sak};
    if(identity->uid_length > sizeof(known.uid)) return DFC_FFI_INVALID_ARGUMENT;
    memcpy(known.uid, identity->uid, identity->uid_length);
    memcpy(known.atqa, identity->atqa, sizeof(known.atqa));
    if(!dfc_type_a_identity_valid(&known)) return DFC_FFI_INVALID_ARGUMENT;
    reader->selection.identity = known;
    reader->selected = true;
    forget(reader);
    return DFC_FFI_OK;
}

int32_t dfc_ffi_mifare_reader_result(
    const DfcFfiMifareReader* reader,
    uint8_t* out,
    size_t capacity,
    size_t* length) {
    if(!length) return DFC_FFI_INVALID_ARGUMENT;
    *length = reader ? reader->length : 0;
    if(!reader || (!out && capacity)) return DFC_FFI_INVALID_ARGUMENT;
    if(capacity < *length) return DFC_FFI_BUFFER_TOO_SMALL;
    if(*length) memcpy(out, reader->data, *length);
    return DFC_FFI_OK;
}

uint8_t dfc_ffi_mifare_reader_refusal(const DfcFfiMifareReader* reader) {
    return reader ? reader->refusal : DFC_READER_SILENCE;
}

uint32_t dfc_ffi_mifare_reader_extra_time(const DfcFfiMifareReader* reader) {
#if DFC_ENABLE_MIFARE_PLUS
    return reader && reader->running != RunsNothing ? reader->link.extra_time : 0;
#else
    (void)reader;
    return 0;
#endif
}

#else // !DFC_ENABLE_MIFARE_READER

uint32_t dfc_ffi_mifare_reader_types(void) {
    return 0;
}

int32_t dfc_ffi_mifare_reader_new(uint32_t type, DfcFfiMifareReader** out) {
    (void)type;
    if(out) *out = NULL;
    return DFC_FFI_UNSUPPORTED;
}

void dfc_ffi_mifare_reader_free(DfcFfiMifareReader* reader) {
    (void)reader;
}

int32_t dfc_ffi_mifare_reader_begin(
    DfcFfiMifareReader* reader,
    const DfcFfiMifareOperation* operation) {
    (void)reader;
    (void)operation;
    return DFC_FFI_READER_UNSUPPORTED;
}

int32_t dfc_ffi_mifare_reader_step(
    DfcFfiMifareReader* reader,
    const uint8_t* answer,
    const uint8_t* answer_parity,
    size_t answer_bits,
    uint8_t* request,
    uint8_t* request_parity,
    size_t request_capacity,
    size_t* request_bits) {
    (void)reader;
    (void)answer;
    (void)answer_parity;
    (void)answer_bits;
    (void)request;
    (void)request_parity;
    (void)request_capacity;
    if(request_bits) *request_bits = 0;
    return DFC_FFI_READER_UNSUPPORTED;
}

void dfc_ffi_mifare_reader_abort(DfcFfiMifareReader* reader) {
    (void)reader;
}

int32_t
    dfc_ffi_mifare_reader_identity(const DfcFfiMifareReader* reader, DfcFfiMifareIdentity* out) {
    (void)reader;
    if(out) memset(out, 0, sizeof(*out));
    return DFC_FFI_UNSUPPORTED;
}

int32_t dfc_ffi_mifare_reader_assume_selected(
    DfcFfiMifareReader* reader,
    const DfcFfiMifareIdentity* identity) {
    (void)reader;
    (void)identity;
    return DFC_FFI_UNSUPPORTED;
}

int32_t dfc_ffi_mifare_reader_result(
    const DfcFfiMifareReader* reader,
    uint8_t* out,
    size_t capacity,
    size_t* length) {
    (void)reader;
    (void)out;
    (void)capacity;
    if(length) *length = 0;
    return DFC_FFI_UNSUPPORTED;
}

uint8_t dfc_ffi_mifare_reader_refusal(const DfcFfiMifareReader* reader) {
    (void)reader;
    return 0xFF;
}

uint32_t dfc_ffi_mifare_reader_extra_time(const DfcFfiMifareReader* reader) {
    (void)reader;
    return 0;
}

#endif // DFC_ENABLE_MIFARE_READER
