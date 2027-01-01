/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_mifare_text.h"

#if DFC_ENABLE_MIFARE_FILES && DFC_ENABLE_TEXT_CODEC

#include <stdio.h>
#include <string.h>

// In the order of their bits.
static const char* const behavior_names[DFC_MIFARE_BEHAVIOR_COUNT] = {
    "WeakNonce",
    "StaticNonce",
    "ReadableKeyBHasAccess",
    "ChallengePastEnd",
    "SetModType",
    "RefusesFailedLogin",
    "IgnoresUnknownCommands",
    "HasLevel2",
    "RefusesReadSignature",
    "FullCounterTakesZero",
    "RefusesWith5",
    "Gen1aBackdoor",
    "SilentOnDamage",
    "HasBackdoorKey",
    "HiddenSectors",
    "LooseOpcodes",
    "RefusesInClear",
    "Fm11rf32n",
    "SakInCascade",
};
static const char* const lock_names[] = {"Unlocked", "Locked", "Frozen"};

#define KEY_LENGTH_MAX 32
// Fits the longest line, 40 nested seeds with their key.
#define WINDOW_LENGTH  384

static const char* unit_name(const DfcMifareFile* file) {
    return dfc_mifare_unit_length(file->card_type) == DFC_MFU_PAGE_LENGTH ? "Page" : "Block";
}

static const char* numbered(char key[KEY_LENGTH_MAX], const char* format, size_t number) {
    snprintf(key, KEY_LENGTH_MAX, format, (unsigned)number);
    return key;
}

static const char* unit_key(char key[KEY_LENGTH_MAX], const DfcMifareFile* file, size_t unit) {
    snprintf(key, KEY_LENGTH_MAX, "%s %02X", unit_name(file), (unsigned)unit);
    return key;
}

static bool keeps_state(const DfcMifareFile* file) {
    return file->card_type == DfcCardUltralightEv1 || file->card_type == DfcCardUltralightAes;
}

// ------------------------------------------------------------------ reader ---

// A caller's buffer, handed out from the front.
typedef struct {
    uint8_t* next;
    size_t left;
} Storage;

static bool read_card_type(DfcTextReader* p, DfcMifareFile* file) {
    DfcTextLine line;
    if(!dfc_text_peek_line(p, &line)) return dfc_text_fail(p, 0, "missing required key Card Type");
    if(p->format_version < 8 || (line.key_len == 15 && !memcmp(line.key, "Card Generation", 15)))
        return dfc_text_fail_class(p, DfcTextUnsupported, line.number, "a DESFire card");
    if(!dfc_text_required(p, "Card Type", &line)) return false;
    for(uint8_t type = DfcCardMini; type <= DfcCardGen4; type++) {
        const char* name = dfc_mifare_unit_length(type) ? dfc_card_type_name(type) : NULL;
        if(name && line.value_len == strlen(name) && !memcmp(line.value, name, line.value_len)) {
            file->card_type = type;
            return true;
        }
    }
    return dfc_text_fail_class(p, DfcTextUnsupported, line.number, "Card Type: unknown card");
}

static bool read_identity(DfcTextReader* p, DfcMifareFile* file) {
    DfcTypeAIdentity* identity = &file->identity;
    size_t index = 0, length = 0;
    bool present;
    if(!dfc_text_opt_hex(
           p, "UID", identity->uid, sizeof(identity->uid), sizeof(identity->uid), &length, &present))
        return false;
    DfcTextLine line;
    if(!present) return dfc_text_required(p, "UID", &line); // Says what is there instead
    identity->uid_length = (uint8_t)length;
    if(!dfc_text_req_token(p, "UID Provenance", dfc_text_provenance_names, 3, &index))
        return false;
    file->uid_provenance = (DfcUidProvenance)index;
    if(keeps_state(file) && !dfc_text_opt_hex_exact(
                                p,
                                "Card Static Signature",
                                file->ultralight.signature,
                                dfc_mifare_signature_length(file->card_type),
                                &present))
        return false;
    if(file->card_type == DfcCardGen4) return true; // Its settings hold the rest
    return dfc_text_req_hex(p, "ATQA", identity->atqa, sizeof(identity->atqa)) &&
           (file->card_type == DfcCardPlus || dfc_text_req_hex(p, "SAK", &identity->sak, 1));
}

// Names in the order of their bits, joined by ", ".
static bool read_behavior_names(DfcTextReader* p, DfcMifareFile* file) {
    DfcTextLine line;
    if(!dfc_text_lookup(p, "Behavior", &line, true)) return !p->failed;
    const char* next = line.value;
    size_t left = line.value_len;
    while(true) {
        size_t length = 0;
        while(length < left && next[length] != ',')
            length++;
        size_t bit = 0;
        while(bit < DFC_MIFARE_BEHAVIOR_COUNT && (strlen(behavior_names[bit]) != length ||
                                                  memcmp(behavior_names[bit], next, length) != 0))
            bit++;
        if(bit == DFC_MIFARE_BEHAVIOR_COUNT)
            return dfc_text_fail_class(
                p, DfcTextUnsupported, line.number, "Behavior: unknown name");
        if(file->behavior >> bit)
            return dfc_text_fail(p, line.number, "Behavior: names are out of order");
        file->behavior |= UINT32_C(1) << bit;
        if(length == left) return true;
        if(left - length < 3 || next[length + 1] != ' ')
            return dfc_text_fail(p, line.number, "Behavior: names are joined by ', '");
        next += length + 2;
        left -= length + 2;
    }
}

static bool read_nonce(DfcTextReader* p, const char* key, bool required, uint32_t* nonce) {
    uint8_t octets[4];
    bool present = true;
    if(required ? !dfc_text_req_hex(p, key, octets, 4) :
                  !dfc_text_opt_hex_exact(p, key, octets, 4, &present))
        return false;
    if(present)
        *nonce = (uint32_t)octets[0] << 24 | (uint32_t)octets[1] << 16 | (uint32_t)octets[2] << 8 |
                 octets[3];
    return true;
}

static bool mifare_text_read_behavior(DfcTextReader* p, DfcMifareFile* file) {
    if(!read_behavior_names(p, file)) return false;
    if(file->behavior & DFC_MIFARE_STATIC_NONCE) {
        if(!read_nonce(p, "Static Nonce", true, &file->static_nonce)) return false;
        file->static_nonce_b = file->static_nonce;
        if(!read_nonce(p, "Static Nonce Key B", false, &file->static_nonce_b)) return false;
    }
    if((file->behavior & DFC_MIFARE_HAS_BACKDOOR_KEY) &&
       !dfc_text_req_hex(p, "Backdoor Key", file->backdoor_key, sizeof(file->backdoor_key)))
        return false;

    uint8_t seeds[2 * DFC_MIFARE_SECTORS_MAX];
    size_t length = 0;
    bool present;
    if(!dfc_text_opt_hex(p, "Nested Seeds", seeds, sizeof(seeds), sizeof(seeds), &length, &present))
        return false;
    if(length % 2) return dfc_text_fail(p, p->cursor_line, "Nested Seeds: two octets each");
    file->nested_seed_count = (uint8_t)(length / 2);
    for(size_t i = 0; i < length / 2; i++)
        file->nested_seeds[i] = (uint16_t)(seeds[2 * i] << 8 | seeds[2 * i + 1]);
    if(file->card_type != DfcCardPlus) return true;
    if(!dfc_text_opt_hex(
           p, "ATS", file->ats, sizeof(file->ats), sizeof(file->ats), &length, &present))
        return false;
    if(present && (length < 2 || file->ats[0] != length))
        return dfc_text_fail(p, p->cursor_line, "ATS: the first octet shall be its length");
    return true;
}

static bool read_ultralight_state(DfcTextReader* p, DfcMifareFile* file) {
    DfcMfuRecord* record = &file->ultralight;
    bool ev1 = file->card_type == DfcCardUltralightEv1;
    char key[KEY_LENGTH_MAX];
    size_t index = 0;
    if(!dfc_text_req_hex(p, "Card Version", record->version, sizeof(record->version)))
        return false;
    if(!ev1) {
        if(!dfc_text_req_token(p, "Signature Lock", lock_names, 3, &index)) return false;
        record->signature_lock = (uint8_t)index;
    }
    for(size_t i = 0; i < DFC_MFU_COUNTERS; i++) {
        if(!dfc_text_req_uint(
               p, numbered(key, "Counter %u", i), 0, DFC_MFU_COUNTER_MAX, &record->counters[i]) ||
           (ev1 &&
            !dfc_text_opt_bool(p, numbered(key, "Counter %u Torn", i), &record->counter_torn[i])))
            return false;
    }
    for(size_t i = 0; i < (ev1 ? 1u : 2u); i++) {
        uint32_t count = 0;
        if(!dfc_text_req_uint(p, numbered(key, "Failed Logins %u", i), 0, UINT16_MAX, &count))
            return false;
        record->failed_logins[i] = (uint16_t)count;
    }
    return true;
}

// The text key of an AES key, by its number on the card.
static const char* plus_key(char key[KEY_LENGTH_MAX], size_t number) {
    return numbered(key, "Key %04X", number);
}

// A 2K card has fewer sector keys than a 4K card. How many are right shows only
// when the memory is known, so this reports the number it found.
static bool read_plus_state(DfcTextReader* p, DfcMfpRecord* record, size_t* sector_keys) {
    char key[KEY_LENGTH_MAX];
    uint32_t level = 0;
    if(!dfc_text_req_uint(p, "Security Level", 0, 3, &level) ||
       !dfc_text_req_hex(p, "Card Keys Written", &record->personalized, 1))
        return false;
    record->level = (uint8_t)level;
    for(size_t i = 0; i < DFC_MFP_CARD_KEYS; i++)
        if(!dfc_text_req_hex(
               p,
               plus_key(key, DFC_MFP_CARD_KEY_BASE + i),
               record->card_keys[i],
               DFC_MFP_KEY_LENGTH))
            return false;
    *sector_keys = 0;
    for(size_t i = 0; i < DFC_MFP_SECTOR_KEYS; i++) {
        bool present;
        if(!dfc_text_opt_hex_exact(
               p,
               plus_key(key, DFC_MFP_SECTOR_KEY_BASE + i),
               record->sector_keys[i],
               DFC_MFP_KEY_LENGTH,
               &present))
            return false;
        if(!present) break;
        ++*sector_keys;
    }
    for(size_t i = 0; i < DFC_MFP_SETTING_BLOCKS; i++)
        if(!dfc_text_req_hex(
               p,
               numbered(key, "Setting %04X", DFC_MFP_SETTING_BASE + i),
               record->settings[i],
               DFC_MFC_BLOCK_LENGTH))
            return false;
    return true;
}

static bool out_of_storage(DfcTextReader* p) {
    return dfc_text_fail_class(p, DfcTextCapacity, p->cursor_line, "the card exceeds the buffer");
}

// One line for each block or page. `??` stands for one that was never read.
static bool read_memory(DfcTextReader* p, DfcMifareFile* file, Storage* storage) {
    size_t length = dfc_mifare_unit_length(file->card_type);
    char key[KEY_LENGTH_MAX];
    size_t unit = 0;
    file->memory = storage->next;
    for(; unit < DFC_MIFARE_UNITS_MAX; unit++) {
        DfcTextLine line;
        if(!dfc_text_lookup(p, unit_key(key, file, unit), &line, true)) {
            if(p->failed) return false;
            break;
        }
        if(storage->left < length) return out_of_storage(p);
        if(line.value_len == 2 && memcmp(line.value, "??", 2) == 0) {
            memset(storage->next, 0, length);
            file->partial = true;
        } else {
            size_t found = 0;
            if(!dfc_text_hex_count(p, &line, key, &found)) return false;
            if(found != length)
                return dfc_text_fail(p, line.number, "%s: wrong number of octets", key);
            dfc_text_hex_decode(&line, storage->next, length);
            dfc_mifare_unit_set_known(file, unit);
        }
        storage->next += length;
        storage->left -= length;
    }
    file->memory_length = unit * length;
    if(!file->partial) memset(file->known, 0, sizeof(file->known));
    return true;
}

// One line for each block whose store differs from what the memory shows.
static bool read_store(DfcTextReader* p, DfcMifareFile* file, Storage* storage) {
    char key[KEY_LENGTH_MAX];
    for(size_t block = 0; block < file->memory_length / DFC_MFC_BLOCK_LENGTH; block++) {
        size_t offset = block * DFC_MFC_BLOCK_LENGTH;
        uint8_t data[DFC_MFC_BLOCK_LENGTH];
        bool present;
        if(!dfc_text_opt_hex_exact(
               p, numbered(key, "Store %02X", block), data, sizeof(data), &present))
            return false;
        if(!present) continue;
        if(memcmp(data, file->memory + offset, sizeof(data)) == 0)
            return dfc_text_fail(p, p->cursor_line, "%s: same as the block", key);
        if(!file->store) {
            if(storage->left < file->memory_length) return out_of_storage(p);
            file->store = storage->next;
            memcpy(file->store, file->memory, file->memory_length);
            storage->next += file->memory_length;
            storage->left -= file->memory_length;
        }
        memcpy(file->store + offset, data, sizeof(data));
    }
    return true;
}

static bool read_file(DfcTextReader* p, DfcMifareFile* file, Storage* storage) {
    if(!dfc_text_header(p) || !read_card_type(p, file) || !read_identity(p, file) ||
       !mifare_text_read_behavior(p, file))
        return false;
    size_t sector_keys = 0;
    if(keeps_state(file) && !read_ultralight_state(p, file)) return false;
    if(file->card_type == DfcCardPlus) {
        if(storage->left < sizeof(DfcMfpRecord)) return out_of_storage(p);
        file->plus = (DfcMfpRecord*)storage->next;
        memset(file->plus, 0, sizeof(*file->plus));
        storage->next += sizeof(DfcMfpRecord);
        storage->left -= sizeof(DfcMfpRecord);
        if(!read_plus_state(p, file->plus, &sector_keys)) return false;
    }
    if(file->card_type == DfcCardGen4) {
        if(!dfc_text_req_hex(p, "Settings", file->settings, sizeof(file->settings))) return false;
        memcpy(file->identity.atqa, file->settings + DfcGen4Atqa, sizeof(file->identity.atqa));
        file->identity.sak = file->settings[DfcGen4Sak];
    }
    if(!read_memory(p, file, storage)) return false;
    if(file->card_type == DfcCardGen4 && !read_store(p, file, storage)) return false;
    if(file->plus &&
       sector_keys != 2 * dfc_mifare_classic_sectors(file->memory_length / DFC_MFC_BLOCK_LENGTH))
        return dfc_text_fail(p, p->cursor_line, "two sector keys belong to each sector");
    size_t extensions = 0;
    if(!dfc_text_opt_extensions(p, storage->next, storage->left, &extensions)) return false;
    if(extensions) {
        file->extensions = storage->next;
        file->extensions_length = extensions;
    }
    if(!dfc_text_finish(p)) return false;
    DfcModelStatus status = dfc_mifare_file_validate(file);
    return status == DfcModelOk ||
           dfc_text_fail_class(p, status, 0, "the card breaks a DFC format rule");
}

static DfcTextStatus parse(
    DfcTextReader* p,
    DfcMifareFile* file,
    uint8_t* storage,
    size_t capacity,
    DfcTextError* detail) {
    if(detail) memset(detail, 0, sizeof(*detail));
    if(!file) return DfcTextMalformed;
    memset(file, 0, sizeof(*file));
    if(!storage || (!p->text && !p->source)) return DfcTextMalformed;
    Storage left = {storage, capacity};
    if(read_file(p, file, &left)) return DfcTextOk;
    if(detail) *detail = p->err;
    memset(file, 0, sizeof(*file));
    return p->status;
}

DfcTextStatus dfc_mifare_text_parse(
    DfcMifareFile* file,
    const char* text,
    size_t length,
    uint8_t* storage,
    size_t capacity,
    DfcTextError* detail) {
    DfcTextReader reader = {.text = text, .len = length};
    return parse(&reader, file, storage, capacity, detail);
}

DfcTextStatus dfc_mifare_text_parse_stream(
    DfcMifareFile* file,
    DfcTextSource source,
    void* context,
    uint8_t* storage,
    size_t capacity,
    DfcTextError* detail) {
    char window[WINDOW_LENGTH];
    DfcTextReader reader = {
        .source = source,
        .source_context = context,
        .text = source ? window : NULL,
        .window = window,
        .window_capacity = sizeof(window),
    };
    return parse(&reader, file, storage, capacity, detail);
}

// ------------------------------------------------------------------ writer ---

static void write_nonce(DfcTextWriter* w, const char* key, uint32_t nonce) {
    const uint8_t octets[4] = {
        (uint8_t)(nonce >> 24), (uint8_t)(nonce >> 16), (uint8_t)(nonce >> 8), (uint8_t)nonce};
    dfc_text_put_hex(w, key, octets, sizeof(octets));
}

static void write_behavior(DfcTextWriter* w, const DfcMifareFile* file) {
    if(file->behavior) {
        const char* before = "Behavior: ";
        for(size_t bit = 0; bit < DFC_MIFARE_BEHAVIOR_COUNT; bit++) {
            if(!(file->behavior >> bit & 1)) continue;
            dfc_text_put_str(w, before);
            dfc_text_put_str(w, behavior_names[bit]);
            before = ", ";
        }
        dfc_text_put_raw(w, "\n", 1);
    }
    if(file->behavior & DFC_MIFARE_STATIC_NONCE) {
        write_nonce(w, "Static Nonce", file->static_nonce);
        if(file->static_nonce_b != file->static_nonce)
            write_nonce(w, "Static Nonce Key B", file->static_nonce_b);
    }
    if(file->behavior & DFC_MIFARE_HAS_BACKDOOR_KEY)
        dfc_text_put_hex(w, "Backdoor Key", file->backdoor_key, sizeof(file->backdoor_key));
    if(file->nested_seed_count) {
        uint8_t seeds[2 * DFC_MIFARE_SECTORS_MAX];
        for(size_t i = 0; i < file->nested_seed_count; i++) {
            seeds[2 * i] = (uint8_t)(file->nested_seeds[i] >> 8);
            seeds[2 * i + 1] = (uint8_t)file->nested_seeds[i];
        }
        dfc_text_put_hex(w, "Nested Seeds", seeds, 2u * file->nested_seed_count);
    }
    if(file->ats[0]) dfc_text_put_hex(w, "ATS", file->ats, file->ats[0]);
}

static void write_ultralight_state(DfcTextWriter* w, const DfcMifareFile* file) {
    const DfcMfuRecord* record = &file->ultralight;
    bool ev1 = file->card_type == DfcCardUltralightEv1;
    char key[KEY_LENGTH_MAX];
    dfc_text_put_hex(w, "Card Version", record->version, sizeof(record->version));
    if(!ev1) dfc_text_put_line(w, "Signature Lock", lock_names[record->signature_lock]);
    for(size_t i = 0; i < DFC_MFU_COUNTERS; i++) {
        dfc_text_put_uint(w, numbered(key, "Counter %u", i), record->counters[i]);
        if(record->counter_torn[i])
            dfc_text_put_bool(w, numbered(key, "Counter %u Torn", i), true);
    }
    for(size_t i = 0; i < (ev1 ? 1u : 2u); i++)
        dfc_text_put_uint(w, numbered(key, "Failed Logins %u", i), record->failed_logins[i]);
}

static void write_plus_state(DfcTextWriter* w, const DfcMifareFile* file) {
    const DfcMfpRecord* record = file->plus;
    char key[KEY_LENGTH_MAX];
    size_t sectors = dfc_mifare_classic_sectors(file->memory_length / DFC_MFC_BLOCK_LENGTH);
    dfc_text_put_uint(w, "Security Level", record->level);
    dfc_text_put_hex(w, "Card Keys Written", &record->personalized, 1);
    for(size_t i = 0; i < DFC_MFP_CARD_KEYS; i++)
        dfc_text_put_hex(
            w, plus_key(key, DFC_MFP_CARD_KEY_BASE + i), record->card_keys[i], DFC_MFP_KEY_LENGTH);
    for(size_t i = 0; i < 2 * sectors; i++)
        dfc_text_put_hex(
            w,
            plus_key(key, DFC_MFP_SECTOR_KEY_BASE + i),
            record->sector_keys[i],
            DFC_MFP_KEY_LENGTH);
    for(size_t i = 0; i < DFC_MFP_SETTING_BLOCKS; i++)
        dfc_text_put_hex(
            w,
            numbered(key, "Setting %04X", DFC_MFP_SETTING_BASE + i),
            record->settings[i],
            DFC_MFC_BLOCK_LENGTH);
}

static DfcTextStatus write_file(DfcTextWriter* w, const DfcMifareFile* file) {
    DfcModelStatus status = dfc_mifare_file_validate(file);
    if(status != DfcModelOk) return status;
    const DfcTypeAIdentity* identity = &file->identity;
    dfc_text_put_line(w, "Filetype", "DFC Credential");
    dfc_text_put_uint(w, "Version", DFC_FORMAT_VERSION);
    dfc_text_put_line(w, "Card Type", dfc_card_type_name(file->card_type));
    dfc_text_put_hex(w, "UID", identity->uid, identity->uid_length);
    dfc_text_put_line(w, "UID Provenance", dfc_text_provenance_names[file->uid_provenance]);
    static const uint8_t none[DFC_MFU_SIGNATURE_AES];
    if(memcmp(file->ultralight.signature, none, sizeof(none)) != 0)
        dfc_text_put_hex(
            w,
            "Card Static Signature",
            file->ultralight.signature,
            dfc_mifare_signature_length(file->card_type));
    if(file->card_type != DfcCardGen4)
        dfc_text_put_hex(w, "ATQA", identity->atqa, sizeof(identity->atqa));
    if(file->card_type != DfcCardGen4 && file->card_type != DfcCardPlus)
        dfc_text_put_hex(w, "SAK", &identity->sak, 1);
    write_behavior(w, file);
    if(keeps_state(file)) write_ultralight_state(w, file);
    if(file->plus) write_plus_state(w, file);
    if(file->card_type == DfcCardGen4)
        dfc_text_put_hex(w, "Settings", file->settings, sizeof(file->settings));

    size_t length = dfc_mifare_unit_length(file->card_type);
    for(size_t unit = 0; unit < file->memory_length / length; unit++) {
        char key[KEY_LENGTH_MAX];
        unit_key(key, file, unit);
        if(file->partial && !dfc_mifare_unit_is_known(file, unit))
            dfc_text_put_line(w, key, "??");
        else
            dfc_text_put_hex(w, key, file->memory + unit * length, length);
    }
    for(size_t i = 0; file->store && i < file->memory_length; i += DFC_MFC_BLOCK_LENGTH) {
        char key[KEY_LENGTH_MAX];
        if(memcmp(file->store + i, file->memory + i, DFC_MFC_BLOCK_LENGTH) != 0)
            dfc_text_put_hex(
                w,
                numbered(key, "Store %02X", i / DFC_MFC_BLOCK_LENGTH),
                file->store + i,
                DFC_MFC_BLOCK_LENGTH);
    }
    dfc_text_put_extensions(w, file->extensions, file->extensions_length);
    return DfcTextOk;
}

DfcTextStatus
    dfc_mifare_text_write(const DfcMifareFile* file, char* out, size_t capacity, size_t* length) {
    if(!length || (!out && capacity)) return DfcTextMalformed;
    *length = 0;
    DfcTextWriter w = {.buf = out, .cap = capacity};
    DfcTextStatus status = write_file(&w, file);
    if(status != DfcTextOk) return status;
    *length = w.len;
    if(w.overflow) {
        if(capacity) out[0] = '\0';
        return DfcTextCapacity;
    }
    if(w.len < capacity) out[w.len] = '\0';
    return DfcTextOk;
}

DfcTextStatus
    dfc_mifare_text_write_stream(const DfcMifareFile* file, DfcTextSink sink, void* context) {
    if(!sink) return DfcTextMalformed;
    DfcTextWriter w = {.sink = sink, .sink_ctx = context};
    DfcTextStatus status = write_file(&w, file);
    if(status != DfcTextOk) return status;
    return w.sink_failed || w.overflow ? DfcTextCapacity : DfcTextOk;
}

#endif
