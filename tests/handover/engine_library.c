/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "handover.h"

#include "dfc_model.h"
#include "dfc_port_host.h"
#include "dfc_virtual_picc.h"
#if DFC_ENABLE_LOOPBACK
#include "dfc_loopback_card.h"
#endif

static int open_card(void* model, uint32_t layout, void** card) {
    *card = NULL;
    const DfcModelStatus status = dfc_model_accept(model, layout);
    if(status != DfcModelOk) return status;
    *card = dfc_virtual_picc_session_alloc(model);
    return *card ? DfcModelOk : DfcModelCapacity;
}

static void close_card(void* card) {
    dfc_virtual_picc_session_free(card);
}

static bool scan(void* card) {
    DfcVirtualPiccActivation activation;
    return dfc_virtual_picc_scan_iso14443a(card, &activation) == DfcVirtualPiccStatusOk;
}

static bool exchange(
    void* card,
    bool frame,
    const uint8_t* command,
    size_t command_length,
    uint8_t* response,
    size_t capacity,
    size_t* response_length) {
    const DfcVirtualPiccStatus status =
        frame ? dfc_virtual_picc_iso_dep_frame_exchange(
                    card, command, command_length, response, capacity, response_length) :
                dfc_virtual_picc_iso_dep_exchange(
                    card, command, command_length, response, capacity, response_length);
    return status == DfcVirtualPiccStatusOk;
}

static void field_off(void* card) {
    dfc_virtual_picc_field_off(card);
}

static bool advance_time(void* card, uint32_t milliseconds) {
    return dfc_virtual_picc_advance_time(card, milliseconds) == DfcVirtualPiccStatusOk;
}

// NULL goes back to the port's own source. An empty script makes every draw fail.
static void random_script(const uint8_t* data, size_t length) {
    if(data)
        dfc_host_set_random_buffer(data, length);
    else
        dfc_host_clear_random_buffer();
}

static bool dirty(const void* model) {
    return ((const DfcCredential*)model)->dirty;
}

static void clear_dirty(void* model) {
    dfc_credential_clear_dirty(model);
}

#if DFC_ENABLE_LOOPBACK
static bool loopback_refuses_to_save(void* card) {
    DfcLoopbackCard* loopback = dfc_loopback_card_attach_desfire(card);
    if(!loopback) return false;
    size_t length = 0;
    const bool refused = dfc_loopback_card_ops.encode(loopback, NULL, 0, &length) ==
                         DfcLoopbackUnsupported;
    dfc_loopback_card_free(loopback);
    return refused;
}
#endif

HANDOVER_EXPORT const HandoverEngine* handover_engine(void) {
    static const HandoverEngine engine = {
        .layout = DFC_MODEL_LAYOUT,
        .open = open_card,
        .close = close_card,
        .scan = scan,
        .exchange = exchange,
        .field_off = field_off,
        .advance_time = advance_time,
        .random_script = random_script,
        .dirty = dirty,
        .clear_dirty = clear_dirty,
#if DFC_ENABLE_LOOPBACK
        .loopback_refuses_to_save = loopback_refuses_to_save,
#endif
    };
    return &engine;
}
