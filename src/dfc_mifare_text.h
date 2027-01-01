/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The .dfc text of a MIFARE card. It is read and written a line at a time, so a
 * small device never holds the whole text.
 */
#pragma once

#include "dfc_mifare_file.h"
#include "dfc_text_lines.h"

#if DFC_ENABLE_MIFARE_FILES && DFC_ENABLE_TEXT_CODEC

// Holds the memory, record and extensions of any card.
#define DFC_MIFARE_TEXT_STORAGE_MAX \
    (sizeof(DfcMfpRecord) + DFC_MIFARE_MEMORY_MAX + DFC_EXTENSION_MAX)

// Reads a card. `file` points into `storage`, which must outlive it, and is zeroed
// on failure. `detail` may be NULL. Unsupported for a DESFire card, Capacity when
// `storage` is too small or the source fails.
DfcTextStatus dfc_mifare_text_parse(
    DfcMifareFile* file,
    const char* text,
    size_t length,
    uint8_t* storage,
    size_t capacity,
    DfcTextError* detail);
DfcTextStatus dfc_mifare_text_parse_stream(
    DfcMifareFile* file,
    DfcTextSource source,
    void* context,
    uint8_t* storage,
    size_t capacity,
    DfcTextError* detail);

// As dfc_text_write and dfc_text_write_stream.
DfcTextStatus
    dfc_mifare_text_write(const DfcMifareFile* file, char* out, size_t capacity, size_t* length);
DfcTextStatus
    dfc_mifare_text_write_stream(const DfcMifareFile* file, DfcTextSink sink, void* context);

#endif
