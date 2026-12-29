// libFuzzer property target for credential inputs: an accepted input round-trips
// through both encodings, and a rejected one leaves the empty credential.

#include "dfc_credential.h"
#include "dfc_der.h"
#include "dfc_file.h"
#include "dfc_mifare_text.h"
#include "dfc_text.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void require(bool condition) {
    if(!condition) abort();
}

// The same for a MIFARE card. Its decoder keeps to one binary form, so what it
// accepts it also writes back unchanged.
static void fuzz_mifare(const uint8_t* data, size_t size) {
    static DfcMifareFile file, again;
    static uint8_t input[DFC_TEXT_MAX_SIZE], storage[2][DFC_MIFARE_TEXT_STORAGE_MAX];
    static uint8_t binary[2][DFC_DER_MAX_SIZE];
    static char text[DFC_TEXT_MAX_SIZE];
    static const DfcMifareFile empty;
    size_t length = 0, text_length = 0, again_length = 0;
    bool is_text = data[0] != DFC_DER_CREDENTIAL_TAG;
    memcpy(input, data, size);
    memset(&file, 0xA5, sizeof(file));
    DfcModelStatus status =
        is_text ? dfc_mifare_text_parse(
                      &file, (const char*)data, size, storage[0], sizeof(storage[0]), NULL) :
                  dfc_mifare_der_decode(&file, input, size);
    if(status != DfcModelOk) {
        require(memcmp(&file, &empty, sizeof(file)) == 0);
        return;
    }
    require(dfc_mifare_der_encode(&file, binary[0], sizeof(binary[0]), &length) == DfcModelOk);
    if(!is_text) require(length == size && memcmp(binary[0], data, size) == 0);
    require(dfc_mifare_text_write(&file, text, sizeof(text), &text_length) == DfcTextOk);
    require(
        dfc_mifare_text_parse(&again, text, text_length, storage[1], sizeof(storage[1]), NULL) ==
        DfcTextOk);
    require(
        dfc_mifare_der_encode(&again, binary[1], sizeof(binary[1]), &again_length) == DfcModelOk);
    require(again_length == length && memcmp(binary[0], binary[1], length) == 0);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if(size == 0 || size > DFC_TEXT_MAX_SIZE) return 0;

    static DfcCredential source;
    static DfcCredential copy;
    static DfcCredential decoded;
    static DfcCredential parsed;
    static uint8_t binary[DFC_DER_MAX_SIZE];
    static uint8_t binary_again[DFC_DER_MAX_SIZE];
    static char text[DFC_TEXT_MAX_SIZE];
    static char text_again[DFC_TEXT_MAX_SIZE];
    DfcTextError detail = {0};
    fuzz_mifare(data, size);
    // Inputs that do not load are the larger share of what a fuzzer produces, and
    // each is a chance to find a decoder that fails with a partly filled
    // credential. The destination starts poisoned, so one that gives up without
    // touching it is caught too.
    memset(&source, 0xA5, sizeof(source));
    if(dfc_credential_load(&source, data, size, &detail) != DfcTextOk) {
        static DfcCredential empty;
        dfc_credential_clear(&empty);
        require(memcmp(&source, &empty, sizeof(source)) == 0);
        return 0;
    }

    // What loads as a DESFire credential, the probe calls one.
    DfcFileInfo info;
    require(dfc_file_probe(data, size, &info) == DfcModelOk);
    require(dfc_card_type_is_desfire(info.card_type));

    require(dfc_credential_validate_model(&source) == DfcModelOk);
    dfc_credential_copy_model(&copy, &source);
    require(dfc_credential_validate_model(&copy) == DfcModelOk);

    size_t binary_length = 0;
    size_t binary_again_length = 0;
    require(dfc_der_encode(&source, binary, sizeof(binary), &binary_length) == DfcDerOk);
    require(dfc_der_decode(&decoded, binary, binary_length) == DfcDerOk);
    require(
        dfc_der_encode(&decoded, binary_again, sizeof(binary_again), &binary_again_length) ==
        DfcDerOk);
    require(binary_again_length == binary_length);
    require(memcmp(binary_again, binary, binary_length) == 0);

    size_t text_length = 0;
    size_t text_again_length = 0;
    require(dfc_text_write(&source, text, sizeof(text), &text_length) == DfcTextOk);
    require(dfc_text_parse(&parsed, text, text_length, &detail) == DfcTextOk);
    require(
        dfc_text_write(&parsed, text_again, sizeof(text_again), &text_again_length) == DfcTextOk);
    require(text_again_length == text_length);
    require(memcmp(text_again, text, text_length) == 0);

    require(
        dfc_der_encode(&copy, binary_again, sizeof(binary_again), &binary_again_length) ==
        DfcDerOk);
    require(binary_again_length == binary_length);
    require(memcmp(binary_again, binary, binary_length) == 0);

    require(
        dfc_der_encode(&parsed, binary_again, sizeof(binary_again), &binary_again_length) ==
        DfcDerOk);
    require(binary_again_length == binary_length);
    require(memcmp(binary_again, binary, binary_length) == 0);

    require(
        dfc_text_write(&decoded, text_again, sizeof(text_again), &text_again_length) == DfcTextOk);
    require(text_again_length == text_length);
    require(memcmp(text_again, text, text_length) == 0);
    return 0;
}
