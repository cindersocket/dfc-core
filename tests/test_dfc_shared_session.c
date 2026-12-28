// The login and session arithmetic that several card families share.
//
// Expected bytes come from published examples: the MF0ICU2 data sheet for the
// DES handshake and NXP AN12706 for the AES handshake and message MAC. The
// AN12706 values are printed ciphertexts; the clear challenges below follow
// from them and the key the example uses.
#include <string.h>

#include "dfc_aes_session.h"
#include "dfc_base.h"
#include "dfc_challenge.h"
#include "munit.h"

static const uint8_t ultralight_c_key[16] = {
    0x49,
    0x45,
    0x4D,
    0x4B,
    0x41,
    0x45,
    0x52,
    0x42,
    0x21,
    0x4E,
    0x41,
    0x43,
    0x55,
    0x4F,
    0x59,
    0x46,
};
static const uint8_t ultralight_c_random_b[8] = {0x51, 0xE7, 0x64, 0x60, 0x26, 0x78, 0xDF, 0x2B};
static const uint8_t ultralight_c_challenge[8] = {0x57, 0x72, 0x93, 0xFD, 0x2F, 0x34, 0xCA, 0x51};
static const uint8_t ultralight_c_random_a[8] = {0xA8, 0xAF, 0x3B, 0x25, 0x6C, 0x75, 0xED, 0x40};
static const uint8_t ultralight_c_token[16] = {
    0x0A,
    0x63,
    0x85,
    0x59,
    0xFC,
    0x77,
    0x37,
    0xF9,
    0xF1,
    0x5D,
    0x78,
    0x62,
    0xEB,
    0xBE,
    0x96,
    0x7A,
};
static const uint8_t ultralight_c_answer[8] = {0x3B, 0x88, 0x4F, 0xA0, 0x7C, 0x13, 0x7C, 0xE1};

static MunitResult test_des_handshake(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    uint8_t iv[16] = {0};
    uint8_t challenge[8];
    munit_assert_true(dfc_cipher_cbc(
        DfcCipherDes, true, ultralight_c_key, 16, iv, ultralight_c_random_b, challenge, 8));
    munit_assert_memory_equal(8, challenge, ultralight_c_challenge);

    // The chaining value left by the challenge starts the token.
    uint8_t clear[16];
    munit_assert_int(
        dfc_challenge_open_token(
            DfcCipherDes,
            ultralight_c_key,
            16,
            iv,
            ultralight_c_random_b,
            8,
            ultralight_c_token,
            clear),
        ==,
        DfcChallengeAccepted);
    munit_assert_memory_equal(8, clear, ultralight_c_random_a);

    uint8_t answer[8];
    munit_assert_true(
        dfc_challenge_seal_answer(DfcCipherDes, ultralight_c_key, 16, iv, clear, 8, answer));
    munit_assert_memory_equal(8, answer, ultralight_c_answer);
    return MUNIT_OK;
}

static MunitResult test_token_mismatch(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    uint8_t iv[16] = {0};
    memcpy(iv, ultralight_c_challenge, 8);
    uint8_t token[16];
    memcpy(token, ultralight_c_token, sizeof(token));
    token[15] ^= 1;
    uint8_t clear[16];
    munit_assert_int(
        dfc_challenge_open_token(
            DfcCipherDes, ultralight_c_key, 16, iv, ultralight_c_random_b, 8, token, clear),
        ==,
        DfcChallengeRejected);
    return MUNIT_OK;
}

static MunitResult test_rotation(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    const uint8_t challenge[4] = {1, 2, 3, 4};
    uint8_t rotated[4] = {2, 3, 4, 1};
    munit_assert_true(dfc_challenge_rotation_matches(challenge, rotated, 4));
    for(size_t i = 0; i < 4; i++) {
        rotated[i] ^= 0x80;
        munit_assert_false(dfc_challenge_rotation_matches(challenge, rotated, 4));
        rotated[i] ^= 0x80;
    }
    munit_assert_false(dfc_challenge_rotation_matches(challenge, challenge, 4));
    munit_assert_false(dfc_challenge_rotation_matches(challenge, challenge, 0));
    return MUNIT_OK;
}

static MunitResult test_aes_handshake(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    // AN12706 table 2, with an all-FF key. Each message starts from a zero IV.
    static const uint8_t challenge[16] = {
        0x09,
        0xFE,
        0xAA,
        0xF9,
        0xA7,
        0x0A,
        0xFF,
        0xAA,
        0x2C,
        0x2E,
        0x10,
        0x04,
        0xE8,
        0x4C,
        0xCD,
        0x21,
    };
    static const uint8_t token[32] = {
        0x10, 0x87, 0x6F, 0xFD, 0x4F, 0x87, 0x03, 0x0A, 0x29, 0x66, 0xF8,
        0xEC, 0x23, 0x5A, 0xAA, 0x30, 0x74, 0x7D, 0xE0, 0xB8, 0x70, 0xC5,
        0x23, 0xC2, 0x5D, 0x4A, 0x53, 0xA5, 0xA3, 0xB7, 0x1C, 0xCA,
    };
    static const uint8_t expected[16] = {
        0x4D,
        0x4C,
        0x03,
        0xDF,
        0xB3,
        0xC5,
        0xB4,
        0x12,
        0x9B,
        0x84,
        0x6D,
        0x63,
        0x5C,
        0xDF,
        0x92,
        0x2C,
    };
    uint8_t key[16];
    memset(key, 0xFF, sizeof(key));
    uint8_t iv[16] = {0};
    uint8_t random_b[16];
    munit_assert_true(dfc_cipher_cbc(DfcCipherAes, false, key, 16, iv, challenge, random_b, 16));
    memset(iv, 0, sizeof(iv));
    uint8_t clear[32];
    munit_assert_int(
        dfc_challenge_open_token(DfcCipherAes, key, 16, iv, random_b, 16, token, clear),
        ==,
        DfcChallengeAccepted);
    memset(iv, 0, sizeof(iv));
    uint8_t answer[16];
    munit_assert_true(dfc_challenge_seal_answer(DfcCipherAes, key, 16, iv, clear, 16, answer));
    munit_assert_memory_equal(16, answer, expected);
    return MUNIT_OK;
}

static MunitResult test_message_mac_arguments(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    const uint8_t key[16] = {0};
    const uint8_t identifier[4] = {1, 2, 3, 4};
    const uint8_t body[3] = {5, 6, 7};
    uint8_t joined[8];
    uint8_t split[8];
    munit_assert_true(
        dfc_aes_session_mac(key, 0x31, 0x0201, identifier, body, 3, NULL, 0, joined));
    munit_assert_true(
        dfc_aes_session_mac(key, 0x31, 0x0201, identifier, body, 1, body + 1, 2, split));
    munit_assert_memory_equal(8, joined, split);

    // The header is lead || counter, low octet first || identifier.
    const uint8_t message[10] = {0x31, 0x01, 0x02, 1, 2, 3, 4, 5, 6, 7};
    uint8_t direct[8];
    munit_assert_true(dfc_aes_wire_mac(key, message, sizeof(message), direct));
    munit_assert_memory_equal(8, joined, direct);

    munit_assert_false(dfc_aes_session_mac(NULL, 0, 0, identifier, NULL, 0, NULL, 0, split));
    munit_assert_false(dfc_aes_session_mac(key, 0, 0, identifier, NULL, 1, NULL, 0, split));
    munit_assert_false(dfc_aes_session_mac(key, 0, 0, NULL, NULL, 0, NULL, 0, split));
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/des-handshake", test_des_handshake, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/token-mismatch", test_token_mismatch, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/rotation", test_rotation, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/aes-handshake", test_aes_handshake, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/message-mac", test_message_mac_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/dfc_shared_session", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
