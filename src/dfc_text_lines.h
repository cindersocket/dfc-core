/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The line grammar of the .dfc text format: reading `Key: Value` lines in order,
 * and writing them. Nothing here knows about any card.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_build_config.h"
#include "dfc_file.h"

// Largest .dfc value this codec will handle. Text is an order of magnitude
// looser than the octets it compiles to, so this is generous rather than tight.
#define DFC_TEXT_MAX_SIZE 65536

// One error vocabulary for both encodings: the classes of section 2.4.
typedef DfcDerStatus DfcTextStatus;

#define DfcTextOk          DfcDerOk
#define DfcTextMalformed   DfcDerMalformed
#define DfcTextUnsupported DfcDerUnsupported
#define DfcTextCapacity    DfcDerCapacity

// Room for the longest key.
#define DFC_TEXT_KEY_MAX 96

#define DFC_TEXT_ERROR_MESSAGE_MAX 96

// Where a parse failed. `line` is 1-based and 0 when the fault belongs to the
// document rather than to one line, which is what a person authoring a .dfc by
// hand needs in order to find it.
typedef struct {
    size_t line;
    char message[DFC_TEXT_ERROR_MESSAGE_MAX];
} DfcTextError;

// A sink for streamed text: it receives successive chunks of the document in order
// and returns false to abort (for example on a storage error).
typedef bool (*DfcTextSink)(void* context, const char* data, size_t len);

// The other way: gives the next octets, up to `capacity`, and zero at the end.
// Returns false on a storage error.
typedef bool (*DfcTextSource)(void* context, char* out, size_t capacity, size_t* length);

#if DFC_ENABLE_TEXT_CODEC

const char* dfc_text_status_name(DfcTextStatus status);

typedef struct {
    const char* key;
    size_t key_len;
    const char* value;
    size_t value_len;
    size_t number;
} DfcTextLine;

typedef struct {
    const char* text;
    size_t len;
    void* model; // For the grammar that uses this reader
    unsigned format_version;

    // Set to read a file piece by piece. `text` then points at `window`, which
    // holds the octets from the cursor on, and must fit the longest line.
    DfcTextSource source;
    void* source_context;
    char* window;
    size_t window_capacity;
    bool source_ended;

    // Significant lines seen, and how many of them a rule claimed. Every claim
    // targets a distinct key, so equality at the end means every line was
    // recognised (rule 4).
    size_t total;
    size_t consumed;
    size_t cursor_pos;
    size_t cursor_line;
    size_t lookahead_end;
    DfcTextLine lookahead;
    const char* last_key;
    size_t last_key_len;
    bool has_lookahead;

    bool failed;
    DfcTextStatus status;
    DfcTextError err;
} DfcTextReader;

bool dfc_text_fail(DfcTextReader* p, size_t line, const char* fmt, ...);
bool dfc_text_fail_class(DfcTextReader* p, DfcTextStatus status, size_t line, const char* fmt, ...);
// The next line as it stands, from `*pos` on. For looking ahead without claiming.
bool dfc_text_raw_line(const DfcTextReader* p, size_t* pos, const char** start, size_t* n);
bool dfc_text_line_is_skipped(const char* s, size_t n);
bool dfc_text_split_line(DfcTextReader* p, const char* s, size_t n, size_t number, DfcTextLine* out);
// Filetype and Version, which start every file. Sets `format_version`.
bool dfc_text_header(DfcTextReader* p);
bool dfc_text_peek_line(DfcTextReader* p, DfcTextLine* out);
bool dfc_text_lookup(DfcTextReader* p, const char* key, DfcTextLine* out, bool claim);
bool dfc_text_required(DfcTextReader* p, const char* key, DfcTextLine* out);
bool dfc_text_hex_count(DfcTextReader* p, const DfcTextLine* l, const char* key, size_t* count);
void dfc_text_hex_decode(const DfcTextLine* l, uint8_t* out, size_t count);
bool dfc_text_req_hex(DfcTextReader* p, const char* key, uint8_t* out, size_t want);
bool dfc_text_opt_hex(
    DfcTextReader* p,
    const char* key,
    uint8_t* out,
    size_t cap,
    size_t max,
    size_t* len,
    bool* present);
bool dfc_text_opt_hex_exact(
    DfcTextReader* p,
    const char* key,
    uint8_t* out,
    size_t want,
    bool* present);
bool dfc_text_req_uint(DfcTextReader* p, const char* key, uint32_t lo, uint32_t hi, uint32_t* out);
bool dfc_text_req_int32(DfcTextReader* p, const char* key, int32_t* out);
bool dfc_text_opt_nonnegative_int32(DfcTextReader* p, const char* key, int32_t* out);
bool dfc_text_req_bool(DfcTextReader* p, const char* key, bool* out);
bool dfc_text_opt_bool(DfcTextReader* p, const char* key, bool* out);
bool dfc_text_opt_uint(
    DfcTextReader* p,
    const char* key,
    uint32_t lo,
    uint32_t hi,
    uint32_t* out,
    bool* present);
bool dfc_text_req_token(
    DfcTextReader* p,
    const char* key,
    const char* const* names,
    size_t count,
    size_t* index);
// The optional rows of `Extension Data`, which end a file.
bool dfc_text_opt_extensions(DfcTextReader* p, uint8_t* out, size_t capacity, size_t* length);
bool dfc_text_finish(DfcTextReader* p);

// Collects text, or counts it when `buf` is NULL. Sticky overflow, so one check
// at the end covers the whole write.
typedef struct {
    char* buf;
    size_t cap;
    size_t len;
    bool overflow;
    // Streaming sink. When set, w_raw flushes each chunk to it instead of
    // accumulating into buf, so the whole document never has to be resident.
    DfcTextSink sink;
    void* sink_ctx;
    bool sink_failed;
} DfcTextWriter;

void dfc_text_put_raw(DfcTextWriter* w, const char* s, size_t n);
void dfc_text_put_str(DfcTextWriter* w, const char* s);
void dfc_text_put_line(DfcTextWriter* w, const char* key, const char* value);
void dfc_text_put_uint(DfcTextWriter* w, const char* key, uint32_t value);
void dfc_text_put_int(DfcTextWriter* w, const char* key, int32_t value);
void dfc_text_put_hex(DfcTextWriter* w, const char* key, const uint8_t* bytes, size_t n);
void dfc_text_put_bool(DfcTextWriter* w, const char* key, bool value);
void dfc_text_put_extensions(DfcTextWriter* w, const uint8_t* data, size_t length);

// What both directions of every grammar use.
extern const char* const dfc_text_provenance_names[3];

#endif // DFC_ENABLE_TEXT_CODEC
