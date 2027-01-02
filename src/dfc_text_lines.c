/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_text_lines.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "dfc_port.h"

#if DFC_ENABLE_TEXT_CODEC

const char* const dfc_text_provenance_names[3] = {"Real", "Random", "Unknown"};

const char* dfc_text_status_name(DfcTextStatus status) {
    return dfc_der_status_name(status);
}

// ------------------------------------------------------------------ parser ---

bool dfc_text_fail(DfcTextReader* p, size_t line, const char* fmt, ...) {
    if(!p->failed) {
        p->failed = true;
        p->status = DfcTextMalformed;
        p->err.line = line;
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(p->err.message, sizeof(p->err.message), fmt, ap);
        va_end(ap);
    }
    return false;
}

bool dfc_text_fail_class(DfcTextReader* p, DfcTextStatus status, size_t line, const char* fmt, ...) {
    if(!p->failed) {
        p->failed = true;
        p->status = status;
        p->err.line = line;
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(p->err.message, sizeof(p->err.message), fmt, ap);
        va_end(ap);
    }
    return false;
}

// Next raw line, LF terminated. A final line without its LF is still a line.
bool dfc_text_raw_line(const DfcTextReader* p, size_t* pos, const char** start, size_t* n) {
    if(*pos >= p->len) return false;
    const char* s = p->text + *pos;
    size_t remaining = p->len - *pos;
    const char* nl = memchr(s, '\n', remaining);
    size_t l = nl ? (size_t)(nl - s) : remaining;
    *start = s;
    *n = l;
    *pos += nl ? l + 1 : l;
    return true;
}

bool dfc_text_line_is_skipped(const char* s, size_t n) {
    return n == 0 || s[0] == '#';
}

// Split one significant line into key and value under the lexical rules of
// section 2.1.1: a key, a colon, one space, a non-empty value, no trailing
// whitespace.
bool dfc_text_split_line(
    DfcTextReader* p,
    const char* s,
    size_t n,
    size_t number,
    DfcTextLine* out) {
    char last = s[n - 1];
    if(last == ' ' || last == '\t' || last == '\r') {
        return dfc_text_fail(p, number, "trailing whitespace");
    }
    const char* sep = NULL;
    for(size_t i = 0; i + 1 < n; i++) {
        if(s[i] == ':' && s[i + 1] == ' ') {
            sep = s + i;
            break;
        }
    }
    if(!sep) return dfc_text_fail(p, number, "expected 'Key: Value' with a non-empty value");
    size_t key_len = (size_t)(sep - s);
    if(key_len == 0) return dfc_text_fail(p, number, "empty key");
    if(s[0] == ' ' || s[0] == '\t' || s[key_len - 1] == ' ' || s[key_len - 1] == '\t') {
        return dfc_text_fail(p, number, "malformed key");
    }
    out->key = s;
    out->key_len = key_len;
    out->value = sep + 2;
    out->value_len = n - key_len - 2;
    out->number = number;
    if(out->value_len == 0) return dfc_text_fail(p, number, "empty value");
    return true;
}

// Validate every line once, count the significant ones, and check that the two
// header keys lead (section 2.1.3).
static bool prescan(DfcTextReader* p) {
    size_t pos = 0;
    size_t number = 0;
    DfcTextLine first = {0}, second = {0};
    while(true) {
        const char* s;
        size_t n;
        if(!dfc_text_raw_line(p, &pos, &s, &n)) break;
        number++;
        if(dfc_text_line_is_skipped(s, n)) continue;
        DfcTextLine l;
        if(!dfc_text_split_line(p, s, n, number, &l)) return false;
        p->total++;
        if(p->total == 1) first = l;
        if(p->total == 2) second = l;
    }
    if(p->total < 2) return dfc_text_fail(p, 0, "Filetype and Version shall come first");
    if(first.key_len != 8 || memcmp(first.key, "Filetype", 8) != 0 || second.key_len != 7 ||
       memcmp(second.key, "Version", 7) != 0) {
        return dfc_text_fail(p, first.number, "Filetype and Version shall come first");
    }
    return true;
}

bool dfc_text_header(DfcTextReader* p) {
    DfcTextLine l;
    if(!p->source && !prescan(p)) return false;
    if(!dfc_text_required(p, "Filetype", &l)) return false;
    if(l.value_len != 14 || memcmp(l.value, "DFC Credential", 14) != 0)
        return dfc_text_fail(p, l.number, "Filetype shall be 'DFC Credential'");
    if(!dfc_text_required(p, "Version", &l)) return false;
    if(l.value_len != 1 || l.value[0] < '0' + DFC_MIN_READ_FORMAT_VERSION ||
       l.value[0] > '0' + DFC_FORMAT_VERSION)
        return dfc_text_fail_class(p, DfcTextUnsupported, l.number, "Version shall be 4 to 8");
    p->format_version = (unsigned)(l.value[0] - '0');
    return true;
}

// Fetches until the window holds a whole line from `*pos` on, or the file ends.
// Lines before `*pos`, the last of them `number`, are dropped.
static bool fill_window(DfcTextReader* p, size_t* pos, size_t number) {
    while(!p->source_ended && !memchr(p->text + *pos, '\n', p->len - *pos)) {
        if(*pos) {
            p->len -= *pos;
            memmove(p->window, p->window + *pos, p->len);
            *pos = 0;
            p->cursor_pos = 0;
            p->cursor_line = number;
            p->last_key = NULL;
        }
        if(p->len == p->window_capacity) {
            // Only the first octet of a comment matters.
            if(p->window[0] != '#') return dfc_text_fail(p, number + 1, "the line is too long");
            p->len = 1;
        }
        size_t added = 0;
        if(!p->source(p->source_context, p->window + p->len, p->window_capacity - p->len, &added) ||
           added > p->window_capacity - p->len)
            return dfc_text_fail_class(
                p, DfcTextCapacity, number + 1, "the file could not be read");
        if(added == 0) p->source_ended = true;
        p->len += added;
    }
    return true;
}

// Peek at the next significant line. Grammar rules request keys in wire order,
// so valid documents are consumed in one forward pass rather than rescanned
// from byte zero for every field.
bool dfc_text_peek_line(DfcTextReader* p, DfcTextLine* out) {
    if(p->has_lookahead) {
        *out = p->lookahead;
        return true;
    }
    size_t pos = p->cursor_pos;
    size_t number = p->cursor_line;
    while(true) {
        const char* s;
        size_t n;
        if(p->source && !fill_window(p, &pos, number)) return false;
        if(!dfc_text_raw_line(p, &pos, &s, &n)) return false;
        number++;
        if(dfc_text_line_is_skipped(s, n)) continue;
        if(!dfc_text_split_line(p, s, n, number, &p->lookahead)) return false;
        p->lookahead_end = pos;
        p->has_lookahead = true;
        *out = p->lookahead;
        return true;
    }
}

// Claim the next line when it carries `key`. Optional keys can therefore be
// tested without consuming the following field.
bool dfc_text_lookup(DfcTextReader* p, const char* key, DfcTextLine* out, bool claim) {
    if(p->failed) return false;
    DfcTextLine line;
    if(!dfc_text_peek_line(p, &line)) return false;
    size_t key_len = strlen(key);
    if(line.key_len != key_len || memcmp(line.key, key, key_len) != 0) {
        if(p->last_key && line.key_len == p->last_key_len &&
           memcmp(line.key, p->last_key, line.key_len) == 0) {
            return dfc_text_fail(
                p, line.number, "duplicate key %.*s", (int)line.key_len, line.key);
        }
        return false;
    }
    *out = line;
    if(claim) {
        p->cursor_pos = p->lookahead_end;
        p->cursor_line = line.number;
        p->has_lookahead = false;
        p->last_key = line.key;
        p->last_key_len = line.key_len;
        p->consumed++;
    }
    return true;
}

bool dfc_text_required(DfcTextReader* p, const char* key, DfcTextLine* out) {
    if(dfc_text_lookup(p, key, out, true)) return true;
    if(p->failed) return false;
    DfcTextLine next;
    if(dfc_text_peek_line(p, &next)) {
        return dfc_text_fail(
            p,
            next.number,
            "missing required key %s; next key is unrecognised or out of order",
            key);
    }
    return dfc_text_fail(p, 0, "missing required key %s", key);
}

// Octet count a hex value encodes, validating rule 3: uppercase pairs joined by
// single spaces, at least one octet.
bool dfc_text_hex_count(DfcTextReader* p, const DfcTextLine* l, const char* key, size_t* count) {
    if(l->value_len < 2 || (l->value_len + 1) % 3 != 0) {
        return dfc_text_fail(p, l->number, "%s: not uppercase hex octet pairs", key);
    }
    size_t n = (l->value_len + 1) / 3;
    for(size_t i = 0; i < n; i++) {
        const char* pair = l->value + i * 3;
        for(size_t j = 0; j < 2; j++) {
            char ch = pair[j];
            bool ok = (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'F');
            if(!ok) return dfc_text_fail(p, l->number, "%s: not uppercase hex octet pairs", key);
        }
        if(i + 1 < n && pair[2] != ' ') {
            return dfc_text_fail(p, l->number, "%s: not uppercase hex octet pairs", key);
        }
    }
    *count = n;
    return true;
}

static uint8_t hex_nibble(char ch) {
    return (uint8_t)(ch <= '9' ? ch - '0' : ch - 'A' + 10);
}

void dfc_text_hex_decode(const DfcTextLine* l, uint8_t* out, size_t count) {
    for(size_t i = 0; i < count; i++) {
        const char* pair = l->value + i * 3;
        out[i] = (uint8_t)((hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]));
    }
}

// A required byte string of exactly `want` octets.
bool dfc_text_req_hex(DfcTextReader* p, const char* key, uint8_t* out, size_t want) {
    DfcTextLine l = {0};
    if(!dfc_text_required(p, key, &l)) return false;
    size_t n = 0;
    if(!dfc_text_hex_count(p, &l, key, &n)) return false;
    if(n != want) {
        return dfc_text_fail(
            p, l.number, "%s: expected %u octets, found %u", key, (unsigned)want, (unsigned)n);
    }
    dfc_text_hex_decode(&l, out, n);
    return true;
}

// An optional byte string of 1 to `max` octets. `cap` is what this build can
// hold, which is a capacity failure rather than a malformed one.
bool dfc_text_opt_hex(
    DfcTextReader* p,
    const char* key,
    uint8_t* out,
    size_t cap,
    size_t max,
    size_t* len,
    bool* present) {
    *present = false;
    *len = 0;
    DfcTextLine l = {0};
    if(!dfc_text_lookup(p, key, &l, true)) return !p->failed;
    size_t n = 0;
    if(!dfc_text_hex_count(p, &l, key, &n)) return false;
    if(n > max)
        return dfc_text_fail(
            p, l.number, "%s: length %u above %u", key, (unsigned)n, (unsigned)max);
    if(n > cap) {
        return dfc_text_fail_class(
            p, DfcTextCapacity, l.number, "%s: %u octets exceed this build", key, (unsigned)n);
    }
    dfc_text_hex_decode(&l, out, n);
    *len = n;
    *present = true;
    return true;
}

bool dfc_text_opt_hex_exact(
    DfcTextReader* p,
    const char* key,
    uint8_t* out,
    size_t want,
    bool* present) {
    *present = false;
    DfcTextLine l = {0};
    if(!dfc_text_lookup(p, key, &l, true)) return !p->failed;
    size_t n = 0;
    if(!dfc_text_hex_count(p, &l, key, &n)) return false;
    if(n != want) {
        return dfc_text_fail(
            p, l.number, "%s: expected %u octets, found %u", key, (unsigned)want, (unsigned)n);
    }
    dfc_text_hex_decode(&l, out, n);
    *present = true;
    return true;
}

// Decimal integer of rule 4. `allow_sign` selects the signed form used by the
// three value-file limits.
static bool parse_decimal(
    DfcTextReader* p,
    const DfcTextLine* l,
    const char* key,
    bool allow_sign,
    int64_t* out) {
    const char* v = l->value;
    size_t n = l->value_len;
    bool negative = false;
    if(allow_sign && n > 1 && v[0] == '-') {
        negative = true;
        v++;
        n--;
    }
    if(n == 0 || n > 10) return dfc_text_fail(p, l->number, "%s: not an integer", key);
    if(v[0] == '0' && n > 1) return dfc_text_fail(p, l->number, "%s: not an integer", key);
    uint64_t acc = 0;
    for(size_t i = 0; i < n; i++) {
        if(v[i] < '0' || v[i] > '9') return dfc_text_fail(p, l->number, "%s: not an integer", key);
        acc = acc * 10 + (uint64_t)(v[i] - '0');
    }
    if(acc > 4294967295u) return dfc_text_fail(p, l->number, "%s: out of range", key);
    *out = negative ? -(int64_t)acc : (int64_t)acc;
    return true;
}

bool dfc_text_req_uint(DfcTextReader* p, const char* key, uint32_t lo, uint32_t hi, uint32_t* out) {
    DfcTextLine l = {0};
    if(!dfc_text_required(p, key, &l)) return false;
    int64_t v = 0;
    if(!parse_decimal(p, &l, key, false, &v)) return false;
    if((uint64_t)v < lo || (uint64_t)v > hi) {
        return dfc_text_fail(
            p,
            l.number,
            "%s: %lu outside %lu..%lu",
            key,
            (unsigned long)v,
            (unsigned long)lo,
            (unsigned long)hi);
    }
    *out = (uint32_t)v;
    return true;
}

bool dfc_text_req_int32(DfcTextReader* p, const char* key, int32_t* out) {
    DfcTextLine l = {0};
    if(!dfc_text_required(p, key, &l)) return false;
    int64_t v = 0;
    if(!parse_decimal(p, &l, key, true, &v)) return false;
    if(v < INT32_MIN || v > INT32_MAX) return dfc_text_fail(p, l.number, "%s: outside Int32", key);
    *out = (int32_t)v;
    return true;
}

bool dfc_text_opt_nonnegative_int32(DfcTextReader* p, const char* key, int32_t* out) {
    *out = 0;
    DfcTextLine l = {0};
    if(!dfc_text_lookup(p, key, &l, true)) return !p->failed;
    int64_t value = 0;
    if(!parse_decimal(p, &l, key, false, &value)) return false;
    if(value < 0 || value > INT32_MAX) {
        return dfc_text_fail(p, l.number, "%s: outside 0..Int32Max", key);
    }
    *out = (int32_t)value;
    return true;
}

bool dfc_text_req_bool(DfcTextReader* p, const char* key, bool* out) {
    DfcTextLine l = {0};
    if(!dfc_text_required(p, key, &l)) return false;
    if(l.value_len != 1 || (l.value[0] != '0' && l.value[0] != '1')) {
        return dfc_text_fail(p, l.number, "%s: boolean shall be 0 or 1", key);
    }
    *out = l.value[0] == '1';
    return true;
}

// An optional boolean defaulting to 0. An explicit 0 is accepted as
// non-canonical input; the writer omits it (rule 5).
bool dfc_text_opt_bool(DfcTextReader* p, const char* key, bool* out) {
    *out = false;
    DfcTextLine l = {0};
    if(!dfc_text_lookup(p, key, &l, true)) return !p->failed;
    if(l.value_len != 1 || (l.value[0] != '0' && l.value[0] != '1')) {
        return dfc_text_fail(p, l.number, "%s: boolean shall be 0 or 1", key);
    }
    *out = l.value[0] == '1';
    return true;
}

// Reads an optional decimal value. Sets *present to false when the key is absent.
bool dfc_text_opt_uint(
    DfcTextReader* p,
    const char* key,
    uint32_t lo,
    uint32_t hi,
    uint32_t* out,
    bool* present) {
    *present = false;
    DfcTextLine l = {0};
    if(!dfc_text_lookup(p, key, &l, true)) return !p->failed;
    int64_t value = 0;
    if(!parse_decimal(p, &l, key, false, &value)) return false;
    if((uint64_t)value < lo || (uint64_t)value > hi) {
        return dfc_text_fail(
            p,
            l.number,
            "%s: %lu outside %lu..%lu",
            key,
            (unsigned long)value,
            (unsigned long)lo,
            (unsigned long)hi);
    }
    *out = (uint32_t)value;
    *present = true;
    return true;
}

// A bare enumeration token, matched case-sensitively (rule 6).
bool dfc_text_req_token(
    DfcTextReader* p,
    const char* key,
    const char* const* names,
    size_t count,
    size_t* index) {
    DfcTextLine l = {0};
    if(!dfc_text_required(p, key, &l)) return false;
    for(size_t i = 0; i < count; i++) {
        size_t n = strlen(names[i]);
        if(l.value_len == n && memcmp(l.value, names[i], n) == 0) {
            *index = i;
            return true;
        }
    }
    return dfc_text_fail(p, l.number, "%s: unknown token", key);
}

#define EXTENSION_ROW 32

static void extension_key(char key[28], size_t row) {
    snprintf(key, 28, "Extension Data %02u", (unsigned)row);
}

// Rows of 32 octets, only the last one shorter.
bool dfc_text_opt_extensions(DfcTextReader* p, uint8_t* out, size_t capacity, size_t* total) {
    size_t length = 0;
    size_t line = 0;
    for(size_t row = 0; length % EXTENSION_ROW == 0; row++) {
        char key[28];
        extension_key(key, row);
        DfcTextLine l;
        if(!dfc_text_lookup(p, key, &l, true)) {
            if(p->failed) return false;
            break;
        }
        line = l.number;
        size_t n = 0;
        if(!dfc_text_hex_count(p, &l, key, &n)) return false;
        if(n > EXTENSION_ROW || length + n > DFC_EXTENSION_MAX)
            return dfc_text_fail(p, line, "%s: too long", key);
        if(length + n > capacity)
            return dfc_text_fail_class(
                p, DfcTextCapacity, line, "%s: extensions exceed this build", key);
        dfc_text_hex_decode(&l, out + length, n);
        length += n;
    }
    *total = length;
    if(!dfc_extensions_are_well_formed(out, length))
        return dfc_text_fail(p, line, "Extension Data: not a list of extensions");
    return true;
}

static bool fail_unrecognised(DfcTextReader* p, const DfcTextLine* bad) {
    char name[DFC_TEXT_KEY_MAX];
    size_t copy = bad->key_len < sizeof(name) ? bad->key_len : sizeof(name) - 1;
    memcpy(name, bad->key, copy);
    name[copy] = '\0';
    return dfc_text_fail(p, bad->number, "unrecognised or out of order key %s", name);
}

// Every significant line shall have been claimed by the grammar (rule 4).
bool dfc_text_finish(DfcTextReader* p) {
    if(p->failed) return false;
    if(p->source) {
        DfcTextLine bad;
        if(dfc_text_peek_line(p, &bad)) return fail_unrecognised(p, &bad);
        return !p->failed;
    }
    if(p->consumed != p->total) {
        bool named = false;
        DfcTextLine bad;
        if(dfc_text_peek_line(p, &bad)) {
            // Claims only advance the forward cursor, so every significant
            // line before `bad` belongs to the claimed prefix.
            size_t prior_pos = 0;
            size_t prior_number = 0;
            const char* prior_s;
            size_t prior_n;
            while(dfc_text_raw_line(p, &prior_pos, &prior_s, &prior_n)) {
                prior_number++;
                if(prior_number >= bad.number) break;
                if(dfc_text_line_is_skipped(prior_s, prior_n)) continue;
                DfcTextLine prior;
                if(!dfc_text_split_line(p, prior_s, prior_n, prior_number, &prior)) break;
                if(prior.key_len == bad.key_len && memcmp(prior.key, bad.key, bad.key_len) == 0) {
                    dfc_text_fail(p, bad.number, "duplicate key %.*s", (int)bad.key_len, bad.key);
                    named = true;
                    break;
                }
            }
            if(!named) {
                fail_unrecognised(p, &bad);
                named = true;
            }
        }
        if(!named) dfc_text_fail(p, 0, "unrecognised or out of order keys are present");
        return false;
    }
    return true;
}

// ------------------------------------------------------------------ writer ---

void dfc_text_put_raw(DfcTextWriter* w, const char* s, size_t n) {
    if(n > SIZE_MAX - w->len) {
        w->overflow = true;
        w->len = SIZE_MAX;
        return;
    }
    if(w->sink) {
        if(!w->sink_failed && n > 0 && !w->sink(w->sink_ctx, s, n)) {
            w->sink_failed = true; // sticky, like overflow
        }
    } else if(w->buf) {
        if(n > w->cap - DFC_MIN(w->len, w->cap)) {
            w->overflow = true;
        } else if(!w->overflow) {
            memcpy(w->buf + w->len, s, n);
        }
    }
    w->len += n;
}

void dfc_text_put_str(DfcTextWriter* w, const char* s) {
    dfc_text_put_raw(w, s, strlen(s));
}

void dfc_text_put_line(DfcTextWriter* w, const char* key, const char* value) {
    dfc_text_put_str(w, key);
    dfc_text_put_raw(w, ": ", 2);
    dfc_text_put_str(w, value);
    dfc_text_put_raw(w, "\n", 1);
}

void dfc_text_put_uint(DfcTextWriter* w, const char* key, uint32_t value) {
    char tmp[24];
    snprintf(tmp, sizeof(tmp), "%lu", (unsigned long)value);
    dfc_text_put_line(w, key, tmp);
}

void dfc_text_put_int(DfcTextWriter* w, const char* key, int32_t value) {
    char tmp[24];
    snprintf(tmp, sizeof(tmp), "%ld", (long)value);
    dfc_text_put_line(w, key, tmp);
}

void dfc_text_put_hex(DfcTextWriter* w, const char* key, const uint8_t* bytes, size_t n) {
    dfc_text_put_str(w, key);
    dfc_text_put_raw(w, ": ", 2);
    static const char digits[] = "0123456789ABCDEF";
    for(size_t i = 0; i < n; i++) {
        char pair[3] = {digits[bytes[i] >> 4], digits[bytes[i] & 0x0F], ' '};
        dfc_text_put_raw(w, pair, i + 1 < n ? 3 : 2);
    }
    dfc_text_put_raw(w, "\n", 1);
}

void dfc_text_put_bool(DfcTextWriter* w, const char* key, bool value) {
    dfc_text_put_line(w, key, value ? "1" : "0");
}

void dfc_text_put_extensions(DfcTextWriter* w, const uint8_t* data, size_t length) {
    for(size_t offset = 0; offset < length; offset += EXTENSION_ROW) {
        char key[28];
        extension_key(key, offset / EXTENSION_ROW);
        size_t left = length - offset;
        dfc_text_put_hex(w, key, data + offset, DFC_MIN(left, (size_t)EXTENSION_ROW));
    }
}

#endif // DFC_ENABLE_TEXT_CODEC
