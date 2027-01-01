/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * One interface over every MIFARE card that is not a DESFire.
 *
 * Each family can also be used on its own through dfc_mfc.h, dfc_mfu.h, dfc_mfp.h
 * and dfc_gen4.h. This adds a single type to hold any of them, and refuses the types a
 * build leaves out. As there, the caller owns the card's memory and record.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "dfc_build_config.h"
#include "dfc_type_a.h"
#if DFC_ENABLE_CRYPTO1
#include "dfc_mfc.h"
#endif
#if DFC_ENABLE_MIFARE_GEN4
#include "dfc_gen4.h"
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
#include "dfc_mfu.h"
#endif
#if DFC_ENABLE_MIFARE_PLUS
#include "dfc_mfp.h"
#endif

// Stable values. The flat interface publishes them.
typedef enum {
    DfcMifareMini = 0,
    DfcMifareClassic1K = 1,
    DfcMifareClassic4K = 2,
    DfcMifareUltralight = 3,
    DfcMifareUltralightC = 4,
    DfcMifareUltralightEv1 = 5,
    DfcMifareUltralightAes = 6,
    DfcMifarePlus = 7,
    DfcMifareGen4 = 8,
    DfcMifareTypeCount
} DfcMifareType;

typedef struct {
    DfcMifareType type;
    union {
        uint8_t unused;
#if DFC_ENABLE_CRYPTO1
        DfcMfc classic;
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
        DfcMfu ultralight;
#endif
#if DFC_ENABLE_MIFARE_PLUS
        DfcMfp plus;
#endif
#if DFC_ENABLE_MIFARE_GEN4
        DfcGen4 gen4;
#endif
    } card;
} DfcMifare;

// One bit for each type in this build, at the position of its value.
static inline uint32_t dfc_mifare_types(void) {
    return (uint32_t)DFC_ENABLE_MIFARE_MINI << DfcMifareMini |
           (uint32_t)DFC_ENABLE_MIFARE_CLASSIC << DfcMifareClassic1K |
           (uint32_t)DFC_ENABLE_MIFARE_CLASSIC << DfcMifareClassic4K |
           (uint32_t)DFC_ENABLE_MIFARE_ULTRALIGHT << DfcMifareUltralight |
           (uint32_t)DFC_ENABLE_MIFARE_ULTRALIGHT_C << DfcMifareUltralightC |
           (uint32_t)DFC_ENABLE_MIFARE_ULTRALIGHT_EV1 << DfcMifareUltralightEv1 |
           (uint32_t)DFC_ENABLE_MIFARE_ULTRALIGHT_AES << DfcMifareUltralightAes |
           (uint32_t)DFC_ENABLE_MIFARE_PLUS << DfcMifarePlus |
           (uint32_t)DFC_ENABLE_MIFARE_GEN4 << DfcMifareGen4;
}

#if DFC_ENABLE_MIFARE_EMULATOR

// Each fails for a card type this build does not offer or a configuration its
// family refuses. The card must not be used after a failure.
#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI
bool dfc_mifare_init_classic(DfcMifare* card, const DfcMfcConfig* config);
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
bool dfc_mifare_init_ultralight(DfcMifare* card, const DfcMfuConfig* config);
#endif
#if DFC_ENABLE_MIFARE_PLUS
bool dfc_mifare_init_plus(DfcMifare* card, const DfcMfpConfig* config);
#endif
#if DFC_ENABLE_MIFARE_GEN4
bool dfc_mifare_init_gen4(DfcMifare* card, const DfcGen4Config* config);
#endif

// One reader frame, and the card's answer. Silence is a reply of zero bits.
void dfc_mifare_exchange(DfcMifare* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply);

// Loss of field. What the card had stored stays.
void dfc_mifare_field_off(DfcMifare* card);

// For a radio that answers wake-up and anticollision itself. Selects the card from
// any state and reports the identity to answer with, a random UID included. It may
// run before the reader arrives. The next exchange is then the first command.
bool dfc_mifare_select(DfcMifare* card, DfcTypeAIdentity* identity);
// False once the card halted or dropped out, and waits for the next wake-up.
bool dfc_mifare_is_selected(const DfcMifare* card);

#endif // DFC_ENABLE_MIFARE_EMULATOR
