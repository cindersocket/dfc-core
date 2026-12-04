// The PICC-level directory gate accepts PICCDAMAuthKey or PICCMasterKey
// authentication. Application-level access remains AppMaster-only.
#include "dfc_emulator_commands_i.h"
#include "dfc_common.h"
#include "munit/munit.h"

#include <string.h>

static MunitResult
    test_directory_access_picc_dam_key(const MunitParameter params[], void* user_data) {
    (void)params;
    (void)user_data;

    DfcCredential credential;
    memset(&credential, 0, sizeof(credential));
    // PICCKeySettings bit1 (free directory access, 0x02) CLEARED -> auth required.
    credential.picc_key_settings_1 = 0x0F & (uint8_t)~0x02; // 0x0D
    credential.picc_key_settings_2 = DFC_KEY_TYPE_DES_2K3DES | 1;

    DfcEmulator emulator;
    memset(&emulator, 0, sizeof(emulator));
    emulator.credential = &credential;
    emulator.selected_application = DfcEmulatorSelectedApplicationPicc;

    DfcByteBuf buf;
    dfc_bytebuf_reset(&buf);

    // No session: refused with AUTHENTICATION_ERROR.
    munit_assert_false(dfc_emulator_command_require_directory_access(&emulator, &buf));
    munit_assert_size(dfc_bytebuf_get_size_bytes(&buf), ==, 1);
    munit_assert_uint8(dfc_bytebuf_get_byte(&buf, 0), ==, DFC_STATUS_AUTHENTICATION_ERR);

    // PICC-level EV2 session authenticated with the PICCDAMAuthKey (0x10): accepted.
    dfc_bytebuf_reset(&buf);
    emulator.ev2_session_active = true;
    emulator.ev2_authenticated_key_no = DFC_DAM_AUTH_KEY_NUMBER;
    munit_assert_true(dfc_emulator_command_require_directory_access(&emulator, &buf));
    munit_assert_size(dfc_bytebuf_get_size_bytes(&buf), ==, 0);

    // The DAM-key grant is PICC-level only: an app-level DAM session is still refused.
    dfc_bytebuf_reset(&buf);
    credential.num_apps = 1;
    credential.apps[0].key_settings_1 = 0x00; // no free directory access at app level
    credential.apps[0].key_settings_2 = DFC_KEY_TYPE_AES | 1;
    emulator.selected_application = DfcEmulatorSelectedApplicationApp;
    emulator.selected_app_index = 0;
    munit_assert_false(dfc_emulator_command_require_directory_access(&emulator, &buf));
    munit_assert_uint8(dfc_bytebuf_get_byte(&buf, 0), ==, DFC_STATUS_AUTHENTICATION_ERR);

    // PICCMasterKey (key 0) at PICC level is of course still accepted.
    dfc_bytebuf_reset(&buf);
    emulator.selected_application = DfcEmulatorSelectedApplicationPicc;
    emulator.ev2_authenticated_key_no = 0;
    munit_assert_true(dfc_emulator_command_require_directory_access(&emulator, &buf));
    munit_assert_size(dfc_bytebuf_get_size_bytes(&buf), ==, 0);

    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/directory-access-picc-dam-key",
     test_directory_access_picc_dam_key,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite =
    {"/dfc_directory_access_gate", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
