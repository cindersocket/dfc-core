/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_mifare.h"

#if DFC_ENABLE_MIFARE && DFC_ENABLE_EMULATOR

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

#if DFC_ENABLE_MIFARE_GEN4
bool dfc_mifare_init_gen4(DfcMifare* card, const DfcGen4Config* config) {
    if(!card || !config) return false;
    card->type = DfcMifareGen4;
    return offered(card->type) && dfc_gen4_init(&card->card.gen4, config);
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
#if DFC_ENABLE_MIFARE_GEN4
    case DfcMifareGen4:
        dfc_gen4_exchange(&card->card.gen4, request, reply);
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
#if DFC_ENABLE_MIFARE_GEN4
    case DfcMifareGen4:
        dfc_gen4_field_off(&card->card.gen4);
        return;
#endif
    default:
        return;
    }
}

bool dfc_mifare_is_selected(const DfcMifare* card) {
    switch(card->type) {
#if DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI
    case DfcMifareMini:
    case DfcMifareClassic1K:
    case DfcMifareClassic4K:
        return card->card.classic.selection.state == DfcTypeASelected;
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
    case DfcMifareUltralight:
    case DfcMifareUltralightC:
    case DfcMifareUltralightEv1:
    case DfcMifareUltralightAes:
        return card->card.ultralight.selection.state == DfcTypeASelected;
#endif
#if DFC_ENABLE_MIFARE_PLUS
    case DfcMifarePlus:
        return card->card.plus.classic.selection.state == DfcTypeASelected;
#endif
#if DFC_ENABLE_MIFARE_GEN4
    case DfcMifareGen4:
        return card->card.gen4.classic.selection.state == DfcTypeASelected;
#endif
    default:
        return false;
    }
}

// Runs the frames a reader would send, so what waking does to a card happens here
// as well.
bool dfc_mifare_select(DfcMifare* card, DfcTypeAIdentity* identity) {
    DfcTypeAFrame request = {.data = {DFC_TYPE_A_WUPA}, .bits = 7};
    DfcTypeAFrame reply;
    dfc_mifare_exchange(card, &request, &reply);
    // A selected card drops out at the first one.
    if(reply.bits != 16) dfc_mifare_exchange(card, &request, &reply);
    if(reply.bits != 16) return false;
    memset(identity, 0, sizeof(*identity));
    memcpy(identity->atqa, reply.data, sizeof(identity->atqa));

    for(uint8_t level = 0; level < (DFC_TYPE_A_UID_MAX - 1) / 3; level++) {
        uint8_t select[7] = {(uint8_t)(0x93 + 2 * level), 0x20};
        dfc_type_a_reply(&request, select, 2, false);
        dfc_mifare_exchange(card, &request, &reply);
        if(reply.bits != 40) return false;
        select[1] = 0x70;
        memcpy(select + 2, reply.data, 5);
        dfc_type_a_reply(&request, select, sizeof(select), true);
        dfc_mifare_exchange(card, &request, &reply);
        if(reply.bits != 24) return false;
        bool selected = dfc_mifare_is_selected(card);
        // Every level but the last starts with the cascade tag.
        size_t skip = selected ? 0 : 1;
        memcpy(identity->uid + identity->uid_length, select + 2 + skip, 4 - skip);
        identity->uid_length = (uint8_t)(identity->uid_length + 4 - skip);
        identity->sak = reply.data[0];
        if(selected) return true;
    }
    return false;
}

#endif // DFC_ENABLE_MIFARE
