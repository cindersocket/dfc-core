/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The Ultimate Magic Card's settings commands, reader side. Its other commands are those
 * of the card it poses as: dfc_mfc_reader.h or dfc_mfu_reader.h.
 *
 * Each is one frame and one answer, sent to a selected card. A wrong password or an
 * unknown code makes the card ignore everything until it loses the field. One after a
 * login goes unheard, so halt and select the card first.
 */
#pragma once

#include "dfc_gen4.h"
#include "dfc_type_a_reader.h"

#if DFC_ENABLE_MIFARE_GEN4 && DFC_ENABLE_READER

// Writes the command. False, with a silent request, when `length` is not what the
// function takes, or for the one that fixes the settings for good: no card was ever tried
// with that, and none comes back from it.
//
//     function                        arguments
//     DfcGen4GetVersion, GetSettings  none
//     DfcGen4ReadBlock                block
//     DfcGen4WriteBlock               block, 16 octets
//     DfcGen4SetAts                   length, 16 octets
//     DfcGen4SetAtqaSak               ATQA with its last octet first, SAK
//     DfcGen4SetPassword              four octets. Without it the card is lost
//     DfcGen4SetSettings              DFC_GEN4_SETTINGS_LENGTH octets
//     all others                      one octet, see the settings
bool dfc_gen4_build_command(
    DfcTypeAFrame* request,
    const uint8_t password[DFC_GEN4_PASSWORD_LENGTH],
    DfcGen4Function function,
    const uint8_t* arguments,
    size_t length);
// Checks the answer to `function` and finds the octets it brought, inside `answer`.
// DfcGen4GetSettings costs the card its selection, and resets DfcGen4LastBlock to FF: set
// that again afterwards.
DfcReaderStatus dfc_gen4_read_answer(
    const DfcTypeAFrame* answer,
    DfcGen4Function function,
    const uint8_t** data,
    size_t* length);

#endif // DFC_ENABLE_MIFARE_GEN4 && DFC_ENABLE_READER
