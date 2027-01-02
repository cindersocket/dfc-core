// SetConfiguration option tests under a legacy PICC-master full-mode session.
#include "dfc_virtual_picc_test_helpers.h"
#include "dfc_emulator_i.h"

// Build a wrapped SetConfiguration APDU: 90 5C 00 00 Lc <option> <E(data)> 00.
// The option byte is plaintext; the data is enciphered under the session key.
static size_t build_set_config(
    const uint8_t* session_key,
    size_t session_key_len,
    uint8_t option,
    const uint8_t* data,
    size_t data_len,
    uint8_t* out) {
    uint8_t enc[32];
    // The length of a user ATS is found by the 80 after its checksum.
    const size_t enc_len = build_legacy_marked_payload(
        session_key, session_key_len, data, data_len, option == 0x02, enc);
    size_t n = 0;
    out[n++] = 0x90;
    out[n++] = 0x5C;
    out[n++] = 0x00;
    out[n++] = 0x00;
    out[n++] = (uint8_t)(1 + enc_len);
    out[n++] = option;
    memcpy(out + n, enc, enc_len);
    n += enc_len;
    out[n++] = 0x00;
    return n;
}

static void setup_picc_session(
    DfcCredential* credential,
    DfcVirtualPiccSession** session,
    uint8_t picc_key_settings_2,
    uint8_t* session_key,
    size_t* session_key_len) {
    memset(credential, 0, sizeof(*credential));
    credential->card.generation = DfcGenerationEv3;
    credential->uid_len = DFC_DESFIRE_UID_LEN; // 7-byte UID
    memcpy(
        credential->uid,
        ((uint8_t[]){0x04, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}),
        DFC_DESFIRE_UID_LEN);
    credential->picc_key_settings_1 = 0x0F;
    credential->picc_key_settings_2 = picc_key_settings_2;
    credential->picc_auth_command = DFC_CMD_AUTHENTICATE_LEGACY;
    munit_assert_true(dfc_credential_keys_resize(credential, NULL, 1, 16));

    *session = dfc_virtual_picc_session_alloc(credential);
    DfcVirtualPiccActivation activation;
    munit_assert_int(
        dfc_virtual_picc_scan_iso14443a(*session, &activation), ==, DfcVirtualPiccStatusOk);

    uint8_t response[64];
    size_t response_len = 0;
    const uint8_t select_picc[] = {0x90, 0x5A, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00};
    (void)dfc_virtual_picc_iso_dep_exchange(
        *session, select_picc, sizeof(select_picc), response, sizeof(response), &response_len);
    uint8_t zero_key[16] = {0};
    authenticate_legacy_key0(
        *session,
        zero_key,
        sizeof(zero_key),
        response,
        sizeof(response),
        &response_len,
        session_key,
        session_key_len,
        DFC_STATUS_OK);
}

static MunitResult test_set_config_sak(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential credential;
    DfcVirtualPiccSession* session;
    uint8_t sk[DFC_MAX_KEY_LEN];
    size_t sk_len = 0;
    setup_picc_session(&credential, &session, DFC_KEY_TYPE_DES_2K3DES | 1, sk, &sk_len);

    uint8_t response[64];
    size_t response_len = 0;
    uint8_t cmd[64];
    // The physical EV3 accepts the one-byte form and uses it as the effective SAK.
    size_t cmd_len = build_set_config(sk, sk_len, 0x03, (uint8_t[]){0x24}, 1, cmd);
    (void)dfc_virtual_picc_iso_dep_exchange(
        session, cmd, cmd_len, response, sizeof(response), &response_len);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x91, DFC_STATUS_OK}));
    munit_assert_true(credential.picc_has_sak);
    munit_assert_uint8(credential.picc_sak, ==, 0x20);

    // SAK1 || SAK2 = 24 20; SAK2 stored with b3 (0x04) forced to 0 -> 0x20.
    cmd_len = build_set_config(sk, sk_len, 0x03, (uint8_t[]){0x24, 0x20}, 2, cmd);
    (void)dfc_virtual_picc_iso_dep_exchange(
        session, cmd, cmd_len, response, sizeof(response), &response_len);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x91, DFC_STATUS_OK}));
    munit_assert_true(credential.picc_has_sak);
    munit_assert_uint8(credential.picc_sak, ==, 0x20);

    // A SAK2 with the cascade bit set is stored with it cleared.
    cmd_len = build_set_config(sk, sk_len, 0x03, (uint8_t[]){0x24, 0x24}, 2, cmd);
    (void)dfc_virtual_picc_iso_dep_exchange(
        session, cmd, cmd_len, response, sizeof(response), &response_len);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x91, DFC_STATUS_OK}));
    munit_assert_uint8(credential.picc_sak, ==, 0x20); // 0x24 & ~0x04

    dfc_virtual_picc_session_free(session);
    return MUNIT_OK;
}

static MunitResult test_set_config_atqa(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential credential;
    DfcVirtualPiccSession* session;
    uint8_t sk[DFC_MAX_KEY_LEN];
    size_t sk_len = 0;
    setup_picc_session(&credential, &session, DFC_KEY_TYPE_DES_2K3DES | 1, sk, &sk_len);

    uint8_t response[64];
    size_t response_len = 0;
    uint8_t cmd[64];
    // The physical EV3 accepts a one-byte ATQA and retains the default high byte.
    size_t cmd_len = build_set_config(sk, sk_len, 0x0C, (uint8_t[]){0x04}, 1, cmd);
    (void)dfc_virtual_picc_iso_dep_exchange(
        session, cmd, cmd_len, response, sizeof(response), &response_len);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x91, DFC_STATUS_OK}));
    munit_assert_true(credential.picc_has_atqa);
    munit_assert_uint8(credential.picc_atqa[0], ==, 0x44);
    munit_assert_uint8(credential.picc_atqa[1], ==, 0x03);

    // ATQA LSB||MSB = 04 03; for a 7-byte UID the top two bits of the LSB are
    // forced to 01 -> 0x44.
    cmd_len = build_set_config(sk, sk_len, 0x0C, (uint8_t[]){0x04, 0x03}, 2, cmd);
    (void)dfc_virtual_picc_iso_dep_exchange(
        session, cmd, cmd_len, response, sizeof(response), &response_len);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x91, DFC_STATUS_OK}));
    munit_assert_true(credential.picc_has_atqa);
    munit_assert_uint8(credential.picc_atqa[0], ==, 0x44);
    munit_assert_uint8(credential.picc_atqa[1], ==, 0x03);

    dfc_virtual_picc_session_free(session);
    return MUNIT_OK;
}

static MunitResult test_set_config_ats_validation(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential credential;
    DfcVirtualPiccSession* session;
    uint8_t sk[DFC_MAX_KEY_LEN];
    size_t sk_len = 0;
    setup_picc_session(&credential, &session, DFC_KEY_TYPE_DES_2K3DES | 1, sk, &sk_len);

    uint8_t response[64];
    size_t response_len = 0;
    uint8_t cmd[64];

    // Valid ATS (TL=6, T0=0x75 FSCI=5): accepted and stored.
    size_t cmd_len = build_set_config(
        sk, sk_len, 0x02, (uint8_t[]){0x06, 0x75, 0x77, 0x81, 0x02, 0x80}, 6, cmd);
    (void)dfc_virtual_picc_iso_dep_exchange(
        session, cmd, cmd_len, response, sizeof(response), &response_len);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x91, DFC_STATUS_OK}));
    munit_assert_uint8(credential.picc_ats_len, ==, 6);
    munit_assert_uint8(credential.picc_ats[0], ==, 0x06);

    // FSCI > 0x8 in T0: PARAMETER_ERROR.
    cmd_len = build_set_config(sk, sk_len, 0x02, (uint8_t[]){0x02, 0x09}, 2, cmd);
    (void)dfc_virtual_picc_iso_dep_exchange(
        session, cmd, cmd_len, response, sizeof(response), &response_len);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x91, DFC_STATUS_PARAMETER_ERROR}));

    // TL == 0: PARAMETER_ERROR.
    cmd_len = build_set_config(sk, sk_len, 0x02, (uint8_t[]){0x00}, 1, cmd);
    (void)dfc_virtual_picc_iso_dep_exchange(
        session, cmd, cmd_len, response, sizeof(response), &response_len);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x91, DFC_STATUS_PARAMETER_ERROR}));

    dfc_virtual_picc_session_free(session);
    return MUNIT_OK;
}

static MunitResult test_set_config_sm_disable_key_type(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential credential;
    DfcVirtualPiccSession* session;
    uint8_t sk[DFC_MAX_KEY_LEN];
    size_t sk_len = 0;
    // PICC master is 2TDEA (DES). Disabling D40+EV1 requires AES -> PERMISSION_DENIED.
    setup_picc_session(&credential, &session, DFC_KEY_TYPE_DES_2K3DES | 1, sk, &sk_len);

    uint8_t response[64];
    size_t response_len = 0;
    uint8_t cmd[64];
    // reserved 0x00, mask 0x03 = disable D40 + EV1.
    size_t cmd_len = build_set_config(sk, sk_len, 0x04, (uint8_t[]){0x00, 0x03}, 2, cmd);
    (void)dfc_virtual_picc_iso_dep_exchange(
        session, cmd, cmd_len, response, sizeof(response), &response_len);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x91, DFC_STATUS_PERMISSION_DENIED}));
    munit_assert_false(credential.picc_has_sm_disable);

    // Disabling only EV1 is allowed for a 2TDEA master.
    cmd_len = build_set_config(sk, sk_len, 0x04, (uint8_t[]){0x00, 0x02}, 2, cmd);
    (void)dfc_virtual_picc_iso_dep_exchange(
        session, cmd, cmd_len, response, sizeof(response), &response_len);
    munit_assert_memory_equal(2, response, ((uint8_t[]){0x91, DFC_STATUS_OK}));
    munit_assert_true(credential.picc_has_sm_disable);
    munit_assert_uint8(credential.picc_sm_disable, ==, 0x02);

    dfc_virtual_picc_session_free(session);
    return MUNIT_OK;
}

// A default key that does not decrypt ends the login and changes nothing.
static MunitResult test_set_config_default_key(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const uint8_t key[DFC_DEFAULT_KEY_LENGTH] = {1, 2, 3, 4, 5};
    static const uint8_t none[DFC_DEFAULT_KEY_LENGTH] = {0};
    for(unsigned damaged = 0; damaged < 2; damaged++) {
        DfcCredential credential;
        DfcVirtualPiccSession* session;
        uint8_t sk[DFC_MAX_KEY_LEN];
        size_t sk_len = 0;
        setup_picc_session(&credential, &session, DFC_KEY_TYPE_DES_2K3DES | 1, sk, &sk_len);
        uint8_t response[64];
        size_t response_len = 0;
        uint8_t cmd[64];
        size_t cmd_len = build_set_config(sk, sk_len, 0x01, key, sizeof(key), cmd);
        if(damaged) cmd[cmd_len - 2] ^= 1;
        (void)dfc_virtual_picc_iso_dep_exchange(
            session, cmd, cmd_len, response, sizeof(response), &response_len);
        munit_assert_size(response_len, ==, 2);
        munit_assert_uint8(response[1], ==, damaged ? DFC_STATUS_INTEGRITY_ERROR : DFC_STATUS_OK);
        munit_assert_memory_equal(sizeof(key), credential.picc_default_key, damaged ? none : key);
        munit_assert_int(
            dfc_emulator_native_authentication_active(session->emulator), ==, !damaged);
        dfc_virtual_picc_session_free(session);
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/default-key", test_set_config_default_key, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/sak", test_set_config_sak, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/atqa", test_set_config_atqa, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/ats-validation", test_set_config_ats_validation, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/sm-disable-key-type",
     test_set_config_sm_disable_key_type,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite =
    {"/dfc_set_configuration_options", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
