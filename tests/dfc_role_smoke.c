// Links one build role. Every object of the core goes into the link, so an
// object that calls into a part the role omits fails here rather than on a
// device. The references below keep the role's own entry points in the image.
#include "dfc_base.h"
#include "dfc_build_config.h"
#if DFC_ENABLE_DESFIRE
#include "dfc_credential.h"
#include "dfc_der.h"
#include "dfc_text.h"
#endif
#if DFC_ENABLE_DESFIRE_EMULATOR
#include "dfc_virtual_picc.h"
#endif
#if DFC_ENABLE_CRYPTO1
#include "dfc_mfc.h"
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
#include "dfc_mfu.h"
#endif
#if DFC_ENABLE_MIFARE
#include "dfc_mifare.h"
#include "dfc_mifare_file.h"
#include "dfc_mifare_text.h"
#endif
#if DFC_ENABLE_DESFIRE_READER
#include "dfc_reader.h"
#endif
#if DFC_ENABLE_READER
#include "dfc_iso_dep_reader.h"
#endif
#if DFC_ENABLE_MIFARE_READER
#include "dfc_type_a_reader.h"
#if DFC_ENABLE_CRYPTO1
#include "dfc_mfc_reader.h"
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
#include "dfc_mfu_reader.h"
#endif
#if DFC_ENABLE_MIFARE_GEN4
#include "dfc_gen4_reader.h"
#endif
#if DFC_ENABLE_MIFARE_PLUS
#include "dfc_mfp_reader.h"
#endif
#endif

typedef void (*DfcRoleEntry)(void);

static const DfcRoleEntry entries[] = {
    (DfcRoleEntry)dfc_secure_wipe,
#if DFC_ENABLE_MIFARE_EMULATOR
#if DFC_ENABLE_CRYPTO1
    (DfcRoleEntry)dfc_mfc_init,
    (DfcRoleEntry)dfc_mfc_exchange,
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
    (DfcRoleEntry)dfc_mfu_init,
    (DfcRoleEntry)dfc_mfu_exchange,
#endif
#if DFC_ENABLE_MIFARE_GEN4
    (DfcRoleEntry)dfc_gen4_init,
    (DfcRoleEntry)dfc_gen4_exchange,
#endif
#if DFC_ENABLE_MIFARE_PLUS
    (DfcRoleEntry)dfc_mfp_init,
    (DfcRoleEntry)dfc_mfp_exchange,
#endif
    (DfcRoleEntry)dfc_mifare_exchange,
    (DfcRoleEntry)dfc_mifare_field_off,
    (DfcRoleEntry)dfc_mifare_file_open,
#endif
#if DFC_ENABLE_MIFARE_READER
    (DfcRoleEntry)dfc_type_a_reader_step,
#if DFC_ENABLE_CRYPTO1
    (DfcRoleEntry)dfc_mfc_reader_begin_login,
    (DfcRoleEntry)dfc_mfc_reader_step,
#endif
#if DFC_ENABLE_ULTRALIGHT_FAMILY
    (DfcRoleEntry)dfc_mfu_reader_begin_read,
    (DfcRoleEntry)dfc_mfu_reader_step,
#endif
#if DFC_ENABLE_MIFARE_GEN4
    (DfcRoleEntry)dfc_gen4_build_command,
    (DfcRoleEntry)dfc_gen4_read_answer,
#endif
#if DFC_ENABLE_MIFARE_PLUS
    (DfcRoleEntry)dfc_mfp_reader_begin_login,
    (DfcRoleEntry)dfc_mfp_reader_step,
#endif
#endif
#if DFC_ENABLE_MIFARE_FILES
#if DFC_ENABLE_DER_ENCODER
    (DfcRoleEntry)dfc_mifare_der_encode,
#endif
#if DFC_ENABLE_TEXT_CODEC
    (DfcRoleEntry)dfc_mifare_text_write,
#endif
#endif
#if DFC_ENABLE_DESFIRE
    (DfcRoleEntry)dfc_credential_alloc,
    (DfcRoleEntry)dfc_credential_validate_model,
#endif
#if DFC_ENABLE_DESFIRE && DFC_ENABLE_DER_DECODER
    (DfcRoleEntry)dfc_der_decode,
#endif
#if DFC_ENABLE_DESFIRE && DFC_ENABLE_DER_ENCODER
    (DfcRoleEntry)dfc_der_encode,
#endif
#if DFC_ENABLE_DESFIRE && DFC_ENABLE_TEXT_CODEC
    (DfcRoleEntry)dfc_text_parse,
    (DfcRoleEntry)dfc_text_write,
#endif
#if DFC_ENABLE_DESFIRE_EMULATOR
    (DfcRoleEntry)dfc_virtual_picc_session_alloc,
    (DfcRoleEntry)dfc_virtual_picc_iso_dep_exchange,
#endif
#if DFC_ENABLE_DESFIRE_READER
    (DfcRoleEntry)dfc_command_encode_raw,
    (DfcRoleEntry)dfc_reader_step,
#endif
#if DFC_ENABLE_READER
    (DfcRoleEntry)dfc_iso_dep_reader_step,
#endif
};

int main(void) {
    int present = 0;
    for(size_t i = 0; i < sizeof(entries) / sizeof(entries[0]); i++) {
        present += entries[i] != 0;
    }
    return present == (int)(sizeof(entries) / sizeof(entries[0])) ? 0 : 1;
}
