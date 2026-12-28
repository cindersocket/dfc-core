/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_mifare.h"

#if DFC_ENABLE_MIFARE

#include <string.h>

static bool offered(DfcMifareType type) {
    return type < DfcMifareTypeCount && (dfc_mifare_types() >> type & 1) != 0;
}

#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI
bool dfc_mifare_init_classic(DfcMifare* card, const DfcMfcConfig* config) {
    if(!card || !config) return false;
    switch(config->type) {
    case DfcMfcMini:
        card->type = DfcMifareMini;
        break;
    case DfcMfc1K:
        card->type = DfcMifareClassic1K;
        break;
    case DfcMfc4K:
        card->type = DfcMifareClassic4K;
        break;
    default:
        return false;
    }
    // The engine can also hold the shapes that a MIFARE Plus brings with it.
    return offered(card->type) && dfc_mfc_init(&card->card.classic, config);
}
#endif

#if DFC_ENABLE_ULTRALIGHT_FAMILY
bool dfc_mifare_init_ultralight(DfcMifare* card, const DfcMfuConfig* config) {
    if(!card || !config) return false;
    switch(config->type) {
    case DfcMfuOriginal:
        card->type = DfcMifareUltralight;
        break;
    case DfcMfuC:
        card->type = DfcMifareUltralightC;
        break;
    case DfcMfuEv1:
        card->type = DfcMifareUltralightEv1;
        break;
    case DfcMfuAes:
        card->type = DfcMifareUltralightAes;
        break;
    default:
        return false;
    }
    return offered(card->type) && dfc_mfu_init(&card->card.ultralight, config);
}
#endif

#if DFC_ENABLE_MIFARE_PLUS
bool dfc_mifare_init_plus(DfcMifare* card, const DfcMfpConfig* config) {
    if(!card || !config) return false;
    card->type = DfcMifarePlus;
    return offered(card->type) && dfc_mfp_init(&card->card.plus, config);
}
#endif

void dfc_mifare_exchange(DfcMifare* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    switch(card->type) {
#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI
    case DfcMifareMini:
    case DfcMifareClassic1K:
    case DfcMifareClassic4K:
        dfc_mfc_exchange(&card->card.classic, request, reply);
        return;
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
    case DfcMifareUltralight:
    case DfcMifareUltralightC:
    case DfcMifareUltralightEv1:
    case DfcMifareUltralightAes:
        dfc_mfu_exchange(&card->card.ultralight, request, reply);
        return;
#endif
#if DFC_ENABLE_MIFARE_PLUS
    case DfcMifarePlus:
        dfc_mfp_exchange(&card->card.plus, request, reply);
        return;
#endif
    default:
        dfc_type_a_silent(reply);
        return;
    }
}

void dfc_mifare_field_off(DfcMifare* card) {
    switch(card->type) {
#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI
    case DfcMifareMini:
    case DfcMifareClassic1K:
    case DfcMifareClassic4K:
        dfc_mfc_field_off(&card->card.classic);
        return;
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
    case DfcMifareUltralight:
    case DfcMifareUltralightC:
    case DfcMifareUltralightEv1:
    case DfcMifareUltralightAes:
        dfc_mfu_field_off(&card->card.ultralight);
        return;
#endif
#if DFC_ENABLE_MIFARE_PLUS
    case DfcMifarePlus:
        dfc_mfp_field_off(&card->card.plus);
        return;
#endif
    default:
        return;
    }
}

#endif // DFC_ENABLE_MIFARE
