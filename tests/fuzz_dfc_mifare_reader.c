// libFuzzer target for the MIFARE readers. The input picks a reader and its operations, and
// answers them as a broken or hostile card might. Sanitizers do the checking. A step that
// is pending must have something to send, and the frame that would fix a magic card's
// settings for good must never go out.

#include "dfc_ffi_mifare.h"
#include "dfc_type_a.h"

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

// Most answers have the CRC and parity a reader wants, or none would get far.
static void draw_answer(Input* input, DfcTypeAFrame* answer) {
    uint8_t body[DFC_TYPE_A_FRAME_MAX];
    const uint8_t control = next(input);
    size_t length = control & 0x1F;
    if((control & 0x60) == 0x60) length = next(input);
    if(length > sizeof(body) - 2) length = sizeof(body) - 2;
    for(size_t i = 0; i < length; i++)
        body[i] = next(input);
    if((control & 0x60) == 0x20)
        dfc_type_a_reply_short(answer, control);
    else
        dfc_type_a_reply(answer, body, length, length && (control & 0x60) != 0x40);
    if(control & 0x80) answer->data[0] ^= 1;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static const uint8_t lengths[] = {0, 1, 3, 4, 6, 8, 16, 17, 20, 30, 32, 48};
    Input input = {data, size};
    const uint32_t types = dfc_ffi_mifare_reader_types();
    uint32_t type = next(&input) % (DFC_FFI_MIFARE_GEN4 + 1u);
    while(!(types >> type & 1))
        type = (type + 1) % (DFC_FFI_MIFARE_GEN4 + 1u);
    DfcFfiMifareReader* reader;
    if(dfc_ffi_mifare_reader_new(type, &reader) != DFC_FFI_OK) return 0;
    const DfcFfiMifareIdentity identity = {.uid = {4, 1, 2, 3, 4, 5, 6}, .uid_length = 7};

    while(input.left) {
        uint8_t octets[256];
        const uint8_t control = next(&input);
        for(size_t i = 0; i < sizeof(octets); i++)
            octets[i] = (uint8_t)(i * control);
        const DfcFfiMifareOperation operation = {
            .operation = control % (DFC_FFI_MIFARE_OP_SETTINGS + 2u),
            .address = next(&input),
            .count = next(&input) & 0x3F,
            .amount = control,
            .option = next(&input) & 0x0F,
            .key = octets,
            .key_length = lengths[next(&input) % sizeof(lengths)],
            .random = octets + 32,
            .random_length = lengths[next(&input) % sizeof(lengths)],
            .data = octets + 64,
            .data_length = lengths[next(&input) % sizeof(lengths)],
        };
        dfc_ffi_mifare_reader_assume_selected(reader, &identity);
        // The rest of an operation goes with the selection and the session of the first.
        for(unsigned follow = 0; follow < 4 && input.left; follow++) {
            DfcFfiMifareOperation step = operation;
            if(follow) {
                step.operation = next(&input) % (DFC_FFI_MIFARE_OP_SETTINGS + 2u);
                step.data_length = next(&input);
                if(step.data_length > sizeof(octets) - 64) step.data_length = 192;
            }
            if(dfc_ffi_mifare_reader_begin(reader, &step) != DFC_FFI_READER_OK) continue;
            DfcTypeAFrame answer, request;
            dfc_type_a_silent(&answer);
            size_t bits = 0;
            int32_t status = DFC_FFI_READER_PENDING;
            while(input.left) {
                status = dfc_ffi_mifare_reader_step(
                    reader,
                    answer.data,
                    answer.parity,
                    answer.bits,
                    request.data,
                    request.parity,
                    sizeof(request.data),
                    &bits);
                if(status != DFC_FFI_READER_PENDING) break;
                if(bits == 0 || bits > sizeof(request.data) * 8) abort();
                if(step.operation == DFC_FFI_MIFARE_OP_SETTINGS && bits >= 48 &&
                   request.data[5] == 0xF1)
                    abort();
                draw_answer(&input, &answer);
            }
            uint8_t result[DFC_FFI_MIFARE_READER_DATA_MAX];
            size_t length;
            if(status == DFC_FFI_READER_PENDING)
                dfc_ffi_mifare_reader_abort(reader);
            else if(dfc_ffi_mifare_reader_result(reader, result, sizeof(result), &length) != DFC_FFI_OK)
                abort();
        }
    }
    dfc_ffi_mifare_reader_free(reader);
    return 0;
}
