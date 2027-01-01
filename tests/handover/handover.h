/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * A codec and an engine built as two libraries, the way an application loads two plugins.
 * The host that loads them knows nothing about the model but the size of its memory.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HANDOVER_EXPORT __attribute__((visibility("default")))

typedef struct {
    uint32_t layout;
    size_t size;
    // Both answer a DfcModelStatus. With `out` NULL, encode only measures.
    int (*decode)(void* model, const uint8_t* data, size_t length);
    int (*encode)(const void* model, uint8_t* out, size_t capacity, size_t* length);
} HandoverCodec;

typedef struct {
    uint32_t layout;
    // Answers a DfcModelStatus and leaves the card open only for DfcModelOk.
    int (*open)(void* model, uint32_t layout, void** card);
    void (*close)(void* card);
    bool (*scan)(void* card);
    bool (*exchange)(
        void* card,
        bool frame,
        const uint8_t* command,
        size_t command_length,
        uint8_t* response,
        size_t capacity,
        size_t* response_length);
    void (*field_off)(void* card);
    bool (*advance_time)(void* card, uint32_t milliseconds);
    void (*random_script)(const uint8_t* data, size_t length);
    bool (*dirty)(const void* model);
    void (*clear_dirty)(void* model);
    // Whether the loopback card of this engine refuses to save. NULL without loopback.
    bool (*loopback_refuses_to_save)(void* card);
} HandoverEngine;

const HandoverCodec* handover_codec(void);
const HandoverEngine* handover_engine(void);
