#include "munit/munit.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define dfc_secure_wipe dfc_test_observed_secure_wipe
#include "../src/dfc_credential.c"
#undef dfc_secure_wipe

static size_t observed_wipe_count;
static bool observed_zeroed_buffer;

void dfc_test_observed_secure_wipe(void* buffer, size_t length) {
    uint8_t* bytes = buffer;
    volatile uint8_t* wipe = buffer;
    for(size_t i = 0; i < length; i++) {
        wipe[i] = 0;
    }

    bool all_zero = true;
    for(size_t i = 0; i < length; i++) {
        all_zero = all_zero && bytes[i] == 0;
    }

    observed_wipe_count++;
    observed_zeroed_buffer = observed_zeroed_buffer && all_zero;
}

static MunitResult test_roll_wipes_complete_scratch(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;

    const size_t storage_widths[] = {DFC_AES_KEY_LENGTH, DFC_KEY_SET_MAXIMUM_24_BYTE};
    for(size_t width_index = 0; width_index < sizeof(storage_widths) / sizeof(storage_widths[0]);
        width_index++) {
        for(size_t rotations = 1; rotations <= 2; rotations++) {
            DfcCredential credential;
            memset(&credential, 0, sizeof(credential));
            dfc_credential_clear(&credential);

            const uint8_t aid[] = {0x01, 0x02, 0x03};
            DfcApplication* app = dfc_credential_create_application_desfire_order(
                &credential, aid, 0x0F, DFC_KEY_TYPE_AES | 2);
            munit_assert_not_null(app);
            munit_assert_true(dfc_credential_key_sets_resize(
                &credential, app, 3, 2, DFC_AES_KEY_LENGTH, storage_widths[width_index]));

            for(size_t set = 0; set < app->num_key_sets; set++) {
                for(size_t slot = 0; slot < app->num_keys; slot++) {
                    size_t block = set * app->num_keys + slot;
                    uint8_t key[DFC_MAX_KEY_LEN];
                    memset(key, (int)(0x40 + block), storage_widths[width_index]);
                    munit_assert_true(dfc_credential_set_key_in_set(
                        &credential, app, set, slot, key, storage_widths[width_index]));
                }
            }

            observed_wipe_count = 0;
            observed_zeroed_buffer = true;

            munit_assert_true(dfc_credential_roll_key_set(&credential, app, rotations));
            // Rotating key sets moves only metadata and interned references (never raw
            // key material on the stack) and wipes both temporary buffers per rotation.
            munit_assert_size(observed_wipe_count, ==, rotations * 2u);
            munit_assert_true(observed_zeroed_buffer);

            size_t shift = rotations * app->num_keys;
            size_t block_count = app->num_key_sets * app->num_keys;
            for(size_t set = 0; set < app->num_key_sets; set++) {
                for(size_t slot = 0; slot < app->num_keys; slot++) {
                    size_t block = set * app->num_keys + slot;
                    uint8_t expected = (uint8_t)(0x40 + (block + shift) % block_count);
                    const uint8_t* key =
                        dfc_credential_key_in_set_const(&credential, app, set, slot);
                    munit_assert_not_null(key);
                    for(size_t i = 0; i < storage_widths[width_index]; i++) {
                        munit_assert_uint8(key[i], ==, expected);
                    }
                }
            }
        }
    }

    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/complete-scratch",
     test_roll_wipes_complete_scratch,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {
    "/dfc_roll_key_set_wipe",
    tests,
    NULL,
    1,
    MUNIT_SUITE_OPTION_NONE,
};

int main(int argc, char* argv[MUNIT_ARRAY_PARAM(argc + 1)]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
