/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The loopback development interface: text lines that drive an emulated card in
 * process, without a radio. This half parses one line and writes one answer. It
 * knows no card, allocates nothing and reaches everything through the host's
 * tables, so it can sit in an application whose cards are loaded as plugins.
 * dfc_loopback_card.h is the other half. docs/loopback.md lists the lines.
 *
 * Built only with DFC_ENABLE_LOOPBACK. It is a development tool: whoever can
 * send lines can read and change the card.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_build_config.h"

// The application and a card plugin may be built with different options, so
// nothing that crosses between them may depend on one. These bounds are fixed.
#define DFC_LOOPBACK_UID_MAX    10
#define DFC_LOOPBACK_ATS_MAX    32
// Longest frame, in octets, and the parity bits that go with it.
#define DFC_LOOPBACK_FRAME_MAX  258
#define DFC_LOOPBACK_PARITY_MAX 33

// Each value but Ok is one error word of an `ERR` answer.
typedef enum {
    DfcLoopbackOk = 0,
    DfcLoopbackUsage, // `usage`: unknown verb or wrong arguments
    DfcLoopbackHex, // `hex`
    DfcLoopbackLength, // `length`: too long, too short, or the answer does not fit
    DfcLoopbackNoCard, // `nocard`
    DfcLoopbackNoFile, // `nofile`
    DfcLoopbackNoPlugin, // `noplugin`
    DfcLoopbackMemory, // `memory`
    DfcLoopbackFormat, // `format`
    DfcLoopbackVersion, // `version`
    DfcLoopbackUnsupported, // `unsupported`
    DfcLoopbackExists, // `exists`
    DfcLoopbackState, // `state`: not possible now
    DfcLoopbackCrc, // `crc`
} DfcLoopbackStatus;

// What `info` and `select` report.
typedef struct {
    // A short name without spaces, such as "desfire-ev1" or "classic-1k".
    const char* type;
    uint8_t uid[DFC_LOOPBACK_UID_MAX];
    uint8_t uid_length;
    uint8_t atqa[2]; // In transmission order
    uint8_t sak;
    uint8_t ats[DFC_LOOPBACK_ATS_MAX];
    uint8_t ats_length; // Zero for a card without ISO-DEP
    bool dirty; // Changed since it was opened or last saved
} DfcLoopbackInfo;

// The card's answer to a frame or a command.
typedef struct {
    uint8_t* data; // The caller's buffer
    size_t capacity;
    size_t bits; // Data bits of the answer, parity excluded. Zero is silence
    // For a frame, one bit for each whole octet, first octet in the most
    // significant bit. `parity_set` says that the card reported them.
    uint8_t parity[DFC_LOOPBACK_PARITY_MAX];
    bool parity_set;
} DfcLoopbackReply;

// One open card. A card plugin exports dfc_loopback_card_ops of
// dfc_loopback_card.h, which is this table for a DfcLoopbackCard.
typedef struct {
    DfcLoopbackStatus (*info)(void* card, DfcLoopbackInfo* info);
    DfcLoopbackStatus (*field)(void* card, bool on);
    // Selection from any state, and RATS when `rats` is set and the card has it.
    DfcLoopbackStatus (*select)(void* card, bool rats, DfcLoopbackInfo* info);
    // `parity` is NULL when the line named none. It then counts as right.
    DfcLoopbackStatus (*frame)(
        void* card,
        const uint8_t* data,
        size_t bits,
        const uint8_t* parity,
        DfcLoopbackReply* reply);
    DfcLoopbackStatus (
        *apdu)(void* card, const uint8_t* command, size_t length, DfcLoopbackReply* reply);
    DfcLoopbackStatus (
        *native)(void* card, const uint8_t* command, size_t length, DfcLoopbackReply* reply);
    DfcLoopbackStatus (*advance)(void* card, uint32_t milliseconds);
    // The card as .dfcb. With `out` NULL and no capacity it only sets `*length`.
    DfcLoopbackStatus (*encode)(void* card, uint8_t* out, size_t capacity, size_t* length);
    // Scripted randomness for replaying recordings. A NULL `data` clears the
    // queue: `script` then chooses between an empty queue and the port's source.
    DfcLoopbackStatus (*random)(void* card, const uint8_t* data, size_t length, bool script);
} DfcLoopbackCardOps;

// What the host program provides. A NULL function makes its verbs answer
// `ERR unsupported`, except `write` and `card`, which are required.
typedef struct {
    // Part of an answer. A line ends with "\n", and may come in several parts.
    void (*write)(void* context, const char* text, size_t length);
    // A free-running microsecond counter. It may wrap. Without it `us` is 0.
    uint32_t (*microseconds)(void* context);
    // The open card and its table, or NULL when no card is open.
    void* (*card)(void* context, const DfcLoopbackCardOps** ops);
    // Name of the file behind the card and free heap in octets, for `info`. Both
    // start out as NULL and 0 and may be left so.
    void (*status)(void* context, const char** name, size_t* free_heap);
    // Card types for `types` and `blank`, NULL past the last one.
    const char* (*type_name)(void* context, size_t index);
    // Each of these replaces the open card.
    DfcLoopbackStatus (*blank)(void* context, const char* type);
    DfcLoopbackStatus (*open)(void* context, const char* path);
    // `dfcb` is valid only during the call.
    DfcLoopbackStatus (*install)(void* context, const uint8_t* dfcb, size_t length);
    DfcLoopbackStatus (*save)(void* context, const char* path, bool force);
    DfcLoopbackStatus (*close)(void* context);
    // One block of memory at a time, for an upload or a dump. Required by `put`
    // and `dump`. This half wipes it before releasing it.
    uint8_t* (*buffer_get)(void* context, size_t size);
    void (*buffer_release)(void* context);
} DfcLoopbackHost;

// The host declares one and passes it to every call. The fields are private.
typedef struct {
    const DfcLoopbackHost* host;
    void* context;
    uint8_t* response;
    size_t response_capacity;
    uint8_t* upload;
    size_t upload_total;
    size_t upload_length;
    uint32_t upload_crc;
} DfcLoopback;

#if DFC_ENABLE_LOOPBACK

// `response` holds the card's answers. DFC_LOOPBACK_RESPONSE_MAX of
// dfc_loopback_card.h takes any of them; 512 octets take those of ordinary use.
// `host`, `context` and `response` must outlive `loopback`.
void dfc_loopback_init(
    DfcLoopback* loopback,
    const DfcLoopbackHost* host,
    void* context,
    uint8_t* response,
    size_t response_capacity);

// Runs one line, without its newline, and writes the answer. The line is used as
// scratch and is wiped before the call returns.
void dfc_loopback_line(DfcLoopback* loopback, char* line);

// Abandons an unfinished upload. Call it before `loopback` goes away.
void dfc_loopback_end(DfcLoopback* loopback);

#endif // DFC_ENABLE_LOOPBACK
