// libFuzzer target for the MIFARE cards. The input picks a card, fills its memory
// and then supplies frames. Sanitizers do the checking. The UID must survive.

#include "dfc_mifare.h"
#include "dfc_port_host.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    const uint8_t* data;
    size_t left;
} Input;

static uint8_t next(Input* input) {
    if(input->left == 0) return 0;
    input->left--;
    return *input->data++;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static DfcMifare card;
    static uint8_t memory[256 * DFC_MFC_BLOCK_LENGTH];
    static DfcMfuRecord ultralight;
    static DfcMfpRecord plus;
    Input input = {data, size};
    memset(memory, 0, sizeof(memory));
    memset(&ultralight, 0, sizeof(ultralight));
    memset(&plus, 0, sizeof(plus));
    dfc_host_clear_random_buffer();

    uint8_t choice = next(&input), seed = next(&input);
    for(size_t i = 0; i < sizeof(memory); i++)
        memory[i] =
            seed & 1 ? 0 :
                       (uint8_t)(i % 16 < 6 || i % 16 > 9 ? 0xFF : "\xFF\x07\x80\x69"[i % 16 - 6]);
    DfcTypeAIdentity identity = {.uid = {4, 1, 2, 3, 4, 5, 6}, .uid_length = 7};
    bool ready = false;
    static const size_t pages[] = {16, 48, 20, 60};
    switch(choice % 10) {
    case 0:
    case 1:
    case 2: {
        DfcMfcConfig config = {
            .identity = identity,
            .type = (DfcMfcType)(choice % 10),
            .behavior.refuses_failed_login = seed & 2,
            .memory = memory,
            .block_count = dfc_mfc_block_count((DfcMfcType)(choice % 10)),
        };
        ready = dfc_mifare_init_classic(&card, &config);
        break;
    }
    case 3:
    case 4:
    case 5:
    case 6: {
        DfcMfuConfig config = {
            .identity = identity,
            .type = (DfcMfuType)(choice % 10 - 3),
            .behavior.ignores_unknown_commands = seed & 2,
            .memory = memory,
            .page_count = pages[choice % 10 - 3],
            .record = &ultralight,
        };
        ready = dfc_mifare_init_ultralight(&card, &config);
        break;
    }
    default: {
        plus.level = choice % 10 == 9 ? 3 : (uint8_t)(choice % 10 - 7);
        DfcMfpConfig config = {
            .identity = identity,
            .memory = memory,
            .block_count = seed & 2 ? 128 : 256,
            .record = &plus};
        ready = dfc_mifare_init_plus(&card, &config);
        break;
    }
    }
    if(!ready) abort();

    static const uint8_t first[] = {0x93, 0x70, 0x88, 4, 1, 2, 0x8F},
                         second[] = {0x95, 0x70, 3, 4, 5, 6, 4};
    DfcTypeAFrame request, reply;
    while(input.left) {
        uint8_t control = next(&input);
        if(control == 0xFF) {
            dfc_mifare_field_off(&card);
            continue;
        }
        if(control == 0xFE) {
            // Straight to the selected state, which an input would rarely find.
            request = (DfcTypeAFrame){.data = {0x52}, .bits = 7};
            dfc_mifare_exchange(&card, &request, &reply);
            dfc_type_a_reply(&request, first, sizeof(first), true);
            dfc_mifare_exchange(&card, &request, &reply);
            dfc_type_a_reply(&request, second, sizeof(second), true);
            dfc_mifare_exchange(&card, &request, &reply);
            continue;
        }
        uint8_t body[DFC_TYPE_A_FRAME_MAX];
        size_t length = control & 0x3F;
        for(size_t i = 0; i < length; i++)
            body[i] = next(&input);
        dfc_type_a_reply(&request, body, length, control & 0x40);
        if(control & 0x80) request.bits ^= 7;
        dfc_mifare_exchange(&card, &request, &reply);
        if(reply.bits > DFC_TYPE_A_FRAME_MAX * 8) abort();
    }
    return 0;
}
