#include "munit/munit.h"
#include "dfc_credential.h"

#include <string.h>

static DfcApplication* add_app(DfcCredential* c, uint8_t aid0, uint8_t key_settings_2) {
    const uint8_t aid[] = {aid0, 0x02, 0x03};
    return dfc_credential_create_application_desfire_order(c, aid, 0x0F, key_settings_2);
}

static void fill_keys(DfcCredential* c, DfcApplication* app, uint8_t pattern) {
    size_t n = app ? app->num_keys : c->picc_num_keys;
    size_t len = app ? app->key_len : c->picc_key_len;
    for(size_t i = 0; i < n; i++) {
        uint8_t buf[DFC_MAX_KEY_LEN];
        memset(buf, (int)(pattern + i), len);
        munit_assert_true(dfc_credential_set_key(c, app, i, buf, len));
    }
}

static MunitResult test_resize_allocate_and_release(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);

    // A cleared credential holds an all-zero factory PICC master key using 0 B of pool.
    munit_assert_size(c.picc_num_keys, ==, 1);
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 0);

    DfcApplication* a = add_app(&c, 0x01, DFC_KEY_TYPE_AES | 3);
    munit_assert_not_null(a);
    munit_assert_size(a->num_keys, ==, 3);
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 0);

    DfcApplication* b = add_app(&c, 0x04, DFC_KEY_TYPE_3K3DES | 2);
    munit_assert_not_null(b);
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 0);

    fill_keys(&c, NULL, 0x10);
    fill_keys(&c, a, 0xA0);
    fill_keys(&c, b, 0xB0);
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 16 + 3 * 16 + 2 * 24);

    // Entries do not overlap: each key reads back exactly what was written.
    munit_assert_uint8(dfc_credential_key_const(&c, NULL, 0)[0], ==, 0x10);
    munit_assert_uint8(dfc_credential_key_const(&c, a, 2)[15], ==, 0xA2);
    munit_assert_uint8(dfc_credential_key_const(&c, b, 1)[23], ==, 0xB1);

    // Deleting the first application reclaims its unique keys and leaves the
    // survivors pointing at their own material.
    munit_assert_true(dfc_credential_delete_application_at(&c, 0));
    munit_assert_size(c.num_apps, ==, 1);
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 16 + 2 * 24);
    munit_assert_uint8(dfc_credential_key_const(&c, NULL, 0)[0], ==, 0x10);
    DfcApplication* survivor = dfc_credential_get_application(&c, 0);
    munit_assert_not_null(survivor);
    munit_assert_uint8(dfc_credential_key_const(&c, survivor, 0)[0], ==, 0xB0);
    munit_assert_uint8(dfc_credential_key_const(&c, survivor, 1)[23], ==, 0xB1);

    // Out-of-range slots are refused rather than reaching into a neighbour.
    munit_assert_null(dfc_credential_key_const(&c, survivor, 2));
    munit_assert_null(dfc_credential_key_const(&c, NULL, 1));

    return MUNIT_OK;
}

static MunitResult
    test_factory_and_shared_key_deduplication(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);

    // Creating DFC_MAX_APPS applications with DFC_MAX_KEYS factory keys each uses 0 B of key_pool.
    for(size_t i = 0; i < DFC_MAX_APPS; i++) {
        DfcApplication* app = add_app(&c, (uint8_t)(0x10 + i), DFC_KEY_TYPE_AES | DFC_MAX_KEYS);
        munit_assert_not_null(app);
    }
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 0);

    // Writing the same shared non-zero key to every slot across every application
    // occupies exactly one 16-byte pool entry.
    uint8_t shared[16];
    memset(shared, 0x42, sizeof(shared));
    for(size_t i = 0; i < c.num_apps; i++) {
        for(size_t slot = 0; slot < DFC_MAX_KEYS; slot++) {
            munit_assert_true(
                dfc_credential_set_key(&c, &c.apps[i], slot, shared, sizeof(shared)));
        }
    }
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 16);

    // Copy-on-write: changing one slot allocates a second entry without mutating siblings.
    uint8_t diverged[16];
    memset(diverged, 0x99, sizeof(diverged));
    munit_assert_true(dfc_credential_set_key(&c, &c.apps[0], 0, diverged, sizeof(diverged)));
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 32);
    munit_assert_memory_equal(16, dfc_credential_key_const(&c, &c.apps[0], 0), diverged);
    munit_assert_memory_equal(16, dfc_credential_key_const(&c, &c.apps[0], 1), shared);

    // Setting the diverged slot back to all zeros immediately reclaims its entry.
    const uint8_t zero[16] = {0};
    munit_assert_true(dfc_credential_set_key(&c, &c.apps[0], 0, zero, sizeof(zero)));
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 16);
    munit_assert_memory_equal(16, dfc_credential_key_const(&c, &c.apps[0], 0), zero);
    munit_assert_memory_equal(16, dfc_credential_key_const(&c, &c.apps[0], 1), shared);

    return MUNIT_OK;
}

static MunitResult
    test_resize_accepts_zero_initialized_model(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    for(size_t app_first = 0; app_first < 2; app_first++) {
        DfcCredential credential = {0};
        DfcApplication app = {0};
        DfcApplication* first = app_first ? &app : NULL;
        DfcApplication* second = app_first ? NULL : &app;

        uint8_t k1[16], k2[16];
        memset(k1, 0xA5, sizeof(k1));
        memset(k2, 0x5A, sizeof(k2));

        munit_assert_true(dfc_credential_keys_resize(&credential, first, 1, 16));
        munit_assert_true(dfc_credential_set_key(&credential, first, 0, k1, sizeof(k1)));

        munit_assert_true(dfc_credential_keys_resize(&credential, second, 1, 16));
        munit_assert_true(dfc_credential_set_key(&credential, second, 0, k2, sizeof(k2)));
        munit_assert_size(dfc_credential_key_pool_used(&credential), ==, 32);
        munit_assert_uint8(dfc_credential_key_const(&credential, first, 0)[0], ==, 0xA5);
        munit_assert_uint8(dfc_credential_key_const(&credential, first, 0)[15], ==, 0xA5);
        munit_assert_uint8(dfc_credential_key_const(&credential, second, 0)[0], ==, 0x5A);
        munit_assert_uint8(dfc_credential_key_const(&credential, second, 0)[15], ==, 0x5A);

        uint8_t guard[32];
        memcpy(guard, credential.key_pool, sizeof(guard));
        DfcApplication empty = {0};
        munit_assert_true(dfc_credential_keys_resize(&credential, &empty, 0, 16));
        munit_assert_size(empty.num_keys, ==, 0);
        munit_assert_size(dfc_credential_key_pool_used(&credential), ==, sizeof(guard));
        munit_assert_memory_equal(sizeof(guard), guard, credential.key_pool);

        DfcApplication oversized = {0};
        munit_assert_false(
            dfc_credential_keys_resize(&credential, &oversized, DFC_MAX_KEYS + 1, 16));
        munit_assert_size(oversized.num_keys, ==, 0);
        munit_assert_size(dfc_credential_key_pool_used(&credential), ==, sizeof(guard));
        munit_assert_memory_equal(sizeof(guard), guard, credential.key_pool);
    }

    return MUNIT_OK;
}

static MunitResult test_format_picc_keeps_picc_keys(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);

    fill_keys(&c, NULL, 0x77);
    DfcApplication* a = add_app(&c, 0x01, DFC_KEY_TYPE_AES | 4);
    munit_assert_not_null(a);
    fill_keys(&c, a, 0xC0);

    dfc_credential_format_picc(&c);
    munit_assert_size(c.num_apps, ==, 0);
    // The PICC record survives a format, so its unique key survives while app keys are wiped.
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 16);
    const uint8_t* picc_key = dfc_credential_key_const(&c, NULL, 0);
    munit_assert_not_null(picc_key);
    munit_assert_uint8(picc_key[0], ==, 0x77);

    return MUNIT_OK;
}

static MunitResult test_pool_exhaustion(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);

    // Fill key_pool with distinct 24-byte keys until exhausted, then verify a
    // uniquely-owned key can still rotate in place while a new distinct key fails.
    size_t unique_stored = 0;
    bool exhausted = false;
    for(size_t i = 0; i < DFC_MAX_APPS && !exhausted; i++) {
        DfcApplication* app = add_app(&c, (uint8_t)(0x10 + i), DFC_KEY_TYPE_3K3DES | DFC_MAX_KEYS);
        munit_assert_not_null(app);
        for(size_t slot = 0; slot < DFC_MAX_KEYS; slot++) {
            uint8_t key[24] = {0};
            key[0] = (uint8_t)(i + 1u);
            key[1] = (uint8_t)(slot + 1u);
            if(!dfc_credential_set_key(&c, app, slot, key, sizeof(key))) {
                exhausted = true;
                break;
            }
            unique_stored++;
        }
    }
    munit_assert_size(dfc_credential_key_pool_used(&c), <=, DFC_KEY_POOL_SIZE);
    munit_assert_size(unique_stored, >, 0);
    if(exhausted) {
        // Rotating an already-unique key succeeds in place even when pool is full.
        uint8_t rotated[24] = {0};
        rotated[0] = 0xFE;
        rotated[23] = 0xED;
        munit_assert_true(dfc_credential_set_key(&c, &c.apps[0], 0, rotated, sizeof(rotated)));
        munit_assert_memory_equal(24, dfc_credential_key_const(&c, &c.apps[0], 0), rotated);
    }

    return MUNIT_OK;
}

static MunitResult test_copy_model_carries_pool(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential src;
    memset(&src, 0, sizeof(src));
    dfc_credential_clear(&src);

    munit_assert_true(dfc_credential_keys_resize(&src, NULL, 2, 24));
    fill_keys(&src, NULL, 0x55);
    DfcApplication* app = add_app(&src, 0x01, DFC_KEY_TYPE_AES | 2);
    munit_assert_not_null(app);
    fill_keys(&src, app, 0xD0);
    src.picc_has_auth_commands = true;
    src.picc_auth_commands = DFC_AUTH_COMMAND_D40 | DFC_AUTH_COMMAND_ISO_NATIVE;
    src.picc_has_preferred_auth_command = true;
    src.picc_preferred_auth_command = DFC_AUTH_COMMAND_ISO_NATIVE;

    DfcCredential dst;
    memset(&dst, 0, sizeof(dst));
    dfc_credential_clear(&dst);
    dfc_credential_copy_model(&dst, &src);

    munit_assert_size(dst.num_apps, ==, 1);
    munit_assert_size(dfc_credential_key_pool_used(&dst), ==, dfc_credential_key_pool_used(&src));
    munit_assert_true(dst.picc_has_auth_commands);
    munit_assert_uint8(dst.picc_auth_commands, ==, src.picc_auth_commands);
    munit_assert_true(dst.picc_has_preferred_auth_command);
    munit_assert_uint8(dst.picc_preferred_auth_command, ==, src.picc_preferred_auth_command);

    for(size_t i = 0; i < 2; i++) {
        const uint8_t* copied_picc = dfc_credential_key_const(&dst, NULL, i);
        munit_assert_not_null(copied_picc);
        munit_assert_memory_equal(24, copied_picc, dfc_credential_key_const(&src, NULL, i));
    }

    for(size_t i = 0; i < 2; i++) {
        const uint8_t* copied = dfc_credential_key_const(&dst, &dst.apps[0], i);
        munit_assert_not_null(copied);
        munit_assert_memory_equal(16, copied, dfc_credential_key_const(&src, &src.apps[0], i));
    }

    return MUNIT_OK;
}

static MunitResult test_resize_moves_slice(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);

    DfcApplication* a = add_app(&c, 0x01, DFC_KEY_TYPE_AES | 1);
    DfcApplication* b = add_app(&c, 0x04, DFC_KEY_TYPE_AES | 1);
    munit_assert_not_null(a);
    munit_assert_not_null(b);
    fill_keys(&c, a, 0xA0);
    fill_keys(&c, b, 0xB0);
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 32);

    munit_assert_true(dfc_credential_keys_resize(&c, a, 5, 16));
    munit_assert_size(a->num_keys, ==, 5);
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 16);
    munit_assert_uint8(dfc_credential_key_const(&c, b, 0)[0], ==, 0xB0);

    munit_assert_true(dfc_credential_keys_resize(&c, a, 1, 16));
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 16);
    munit_assert_uint8(dfc_credential_key_const(&c, b, 0)[0], ==, 0xB0);

    dfc_credential_keys_release(&c, a);
    munit_assert_null(dfc_credential_key_const(&c, a, 0));
    munit_assert_uint8(dfc_credential_key_const(&c, b, 0)[0], ==, 0xB0);

    return MUNIT_OK;
}

static MunitResult test_failed_set_key_preserves_model(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);

    DfcApplication* app = add_app(&c, 0x01, DFC_KEY_TYPE_AES | 2);
    munit_assert_not_null(app);
    uint8_t shared[16];
    memset(shared, 0xA5, sizeof(shared));
    munit_assert_true(dfc_credential_set_key(&c, app, 0, shared, sizeof(shared)));
    munit_assert_true(dfc_credential_set_key(&c, app, 1, shared, sizeof(shared)));

    // Exhaust pool with distinct 24-byte keys.
    for(size_t i = 1; i < DFC_MAX_APPS; i++) {
        DfcApplication* filler =
            add_app(&c, (uint8_t)(0x20 + i), DFC_KEY_TYPE_3K3DES | DFC_MAX_KEYS);
        if(!filler) break;
        bool full = false;
        for(size_t s = 0; s < DFC_MAX_KEYS; s++) {
            uint8_t k[24] = {0};
            k[0] = (uint8_t)(i + 0x10u);
            k[1] = (uint8_t)(s + 1u);
            if(!dfc_credential_set_key(&c, filler, s, k, sizeof(k))) {
                full = true;
                break;
            }
        }
        if(full) break;
    }

    if(dfc_credential_key_pool_free(&c) < 16) {
        size_t used = dfc_credential_key_pool_used(&c);
        uint8_t novel[16];
        memset(novel, 0x7E, sizeof(novel));
        // Diverging a shared slot when pool is full fails without altering either slot.
        munit_assert_false(dfc_credential_set_key(&c, app, 0, novel, sizeof(novel)));
        munit_assert_size(dfc_credential_key_pool_used(&c), ==, used);
        munit_assert_memory_equal(16, shared, dfc_credential_key_const(&c, app, 0));
        munit_assert_memory_equal(16, shared, dfc_credential_key_const(&c, app, 1));
    }

    return MUNIT_OK;
}

static MunitResult
    test_resize_rejects_malformed_pool_metadata(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);
    DfcApplication* app = add_app(&c, 0x01, DFC_KEY_TYPE_AES | 1);
    munit_assert_not_null(app);

    DfcKeyRef saved16 = c.key_pool_16_count;
    c.key_pool_16_count = (DfcKeyRef)(DFC_KEY_POOL_SIZE / 16u + 1u);
    munit_assert_false(dfc_credential_keys_resize(&c, app, 1, 16));
    c.key_pool_16_count = saved16;

    munit_assert_false(dfc_credential_keys_resize(&c, app, DFC_MAX_KEYS + 1, 16));
    munit_assert_false(dfc_credential_keys_resize(&c, app, 1, DFC_MAX_KEY_LEN + 1));
    munit_assert_true(dfc_credential_keys_resize(&c, app, 1, 16));
    return MUNIT_OK;
}

static MunitResult test_can_apply_default_key(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);

    // Null and corrupt pool fail closed; unset default key always fits.
    munit_assert_false(dfc_credential_can_apply_default_key(NULL, NULL, 16));
    munit_assert_true(dfc_credential_can_apply_default_key(&c, NULL, 16));

    // Default key with zero material and non-zero version needs no pool entry.
    c.picc_default_key[DFC_MAX_KEY_LEN] = 0x07;
    munit_assert_true(dfc_credential_can_apply_default_key(&c, NULL, 16));

    // Fill the pool with distinct 16-byte keys across applications so < 16 B remain free.
    DfcApplication* first = add_app(&c, 0x01, DFC_KEY_TYPE_AES | 2);
    munit_assert_not_null(first);
    uint8_t shared[16];
    memset(shared, 0x41, sizeof(shared));
    munit_assert_true(dfc_credential_set_key(&c, first, 0, shared, sizeof(shared)));
    munit_assert_true(dfc_credential_set_key(&c, first, 1, shared, sizeof(shared)));

    DfcApplication* second = add_app(&c, 0x02, DFC_KEY_TYPE_AES | 2);
    munit_assert_not_null(second);
    munit_assert_true(dfc_credential_set_key(&c, second, 0, shared, sizeof(shared)));
    uint8_t unique[16];
    memset(unique, 0x42, sizeof(unique));
    munit_assert_true(dfc_credential_set_key(&c, second, 1, unique, sizeof(unique)));

    for(size_t aid = 3; aid < DFC_MAX_APPS && dfc_credential_key_pool_free(&c) >= 16; aid++) {
        DfcApplication* app = add_app(&c, (uint8_t)aid, DFC_KEY_TYPE_AES | DFC_MAX_KEYS);
        if(!app) break;
        for(size_t s = 0; s < DFC_MAX_KEYS && dfc_credential_key_pool_free(&c) >= 16; s++) {
            uint8_t key[16] = {0};
            key[0] = (uint8_t)(aid + 0x10);
            key[1] = (uint8_t)(s + 1);
            if(!dfc_credential_set_key(&c, app, s, key, sizeof(key))) break;
        }
    }

    if(dfc_credential_key_pool_free(&c) < 16) {
        // Already interned default key fits even when the pool is full.
        memcpy(c.picc_default_key, shared, sizeof(shared));
        munit_assert_true(dfc_credential_can_apply_default_key(&c, NULL, 16));

        // Novel default key fails without replacement or when replaced app shares all refs.
        memset(c.picc_default_key, 0x77, 16);
        munit_assert_false(dfc_credential_can_apply_default_key(&c, NULL, 16));
        munit_assert_false(dfc_credential_can_apply_default_key(&c, first, 16));

        // Replacing an app with a uniquely owned 16 B key reclaims enough for 16 B, not 24 B.
        munit_assert_true(dfc_credential_can_apply_default_key(&c, second, 16));
        munit_assert_false(dfc_credential_can_apply_default_key(&c, second, 24));
    }

    return MUNIT_OK;
}

#if DFC_ENABLE_KEY_SETS
static MunitResult
    test_failed_resize_preserves_key_set_metadata(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);

    DfcApplication* app = add_app(&c, 0x01, DFC_KEY_TYPE_AES | 1);
    munit_assert_not_null(app);
    munit_assert_true(dfc_credential_key_sets_resize(&c, app, 2, 1, 16, 16));
    *dfc_credential_key_set_version(&c, app, 0) = 0x31;
    *dfc_credential_key_set_version(&c, app, 1) = 0x42;
    *dfc_credential_key_set_type(&c, app, 0) = DFC_KEY_SET_TYPE_AES;
    *dfc_credential_key_set_type(&c, app, 1) = DFC_KEY_SET_TYPE_AES;
    munit_assert_true(dfc_credential_key_set_set_initialized(&c, app, 0, true));
    munit_assert_true(dfc_credential_key_set_set_initialized(&c, app, 1, false));
    *dfc_credential_key_version_in_set(&c, app, 1, 0) = 0x53;
    uint8_t k[16];
    memset(k, 0xA5, sizeof(k));
    munit_assert_true(dfc_credential_set_key(&c, app, 0, k, sizeof(k)));

    uint8_t metadata[32];
    size_t metadata_len = app->key_set_metadata_len;
    munit_assert_size(metadata_len, <=, sizeof(metadata));
    memcpy(metadata, c.key_set_metadata_pool + app->key_set_metadata_offset, metadata_len);

    // Oversized resize must leave existing key set and metadata intact.
    munit_assert_false(dfc_credential_keys_resize(&c, app, DFC_MAX_KEYS + 1, DFC_MAX_KEY_LEN));
    munit_assert_size(app->num_key_sets, ==, 2);
    munit_assert_size(app->max_key_size, ==, 16);
    munit_assert_memory_equal(sizeof(k), k, dfc_credential_key_const(&c, app, 0));
    munit_assert_size(app->key_set_metadata_len, ==, metadata_len);
    munit_assert_memory_equal(
        metadata_len, metadata, c.key_set_metadata_pool + app->key_set_metadata_offset);

    return MUNIT_OK;
}

static MunitResult
    test_corrupt_metadata_bounds_are_rejected(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);
    DfcApplication* app = add_app(&c, 0x01, DFC_KEY_TYPE_AES | 1);
    munit_assert_not_null(app);
    munit_assert_true(dfc_credential_key_sets_resize(&c, app, 2, 1, 16, 16));
    uint8_t before[DFC_KEY_SET_METADATA_POOL_SIZE];
    memcpy(before, c.key_set_metadata_pool, sizeof(before));

    c.key_set_metadata_pool_used = DFC_KEY_SET_METADATA_POOL_SIZE + 1u;
    munit_assert_null(dfc_credential_key_set_version(&c, app, 0));
    munit_assert_null(dfc_credential_key_set_type(&c, app, 0));
    munit_assert_null(dfc_credential_key_version_in_set(&c, app, 1, 0));
    munit_assert_false(dfc_credential_key_set_is_initialized(&c, app, 0));
    munit_assert_false(dfc_credential_key_set_set_initialized(&c, app, 0, false));
    munit_assert_memory_equal(sizeof(before), before, c.key_set_metadata_pool);

    c.key_set_metadata_pool_used = DFC_KEY_SET_METADATA_POOL_SIZE;
    app->key_set_metadata_offset = (uint16_t)DFC_KEY_SET_METADATA_POOL_SIZE;
    munit_assert_null(dfc_credential_key_set_version(&c, app, 0));
    munit_assert_false(dfc_credential_key_set_set_initialized(&c, app, 0, false));
    munit_assert_memory_equal(sizeof(before), before, c.key_set_metadata_pool);
    return MUNIT_OK;
}

static MunitResult test_metadata_boundary_layouts(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);
    munit_assert_true(dfc_credential_keys_resize(&c, NULL, 0, 0));
    DfcApplication* app = add_app(&c, 0x01, DFC_KEY_TYPE_AES | 1);
    munit_assert_not_null(app);

    // One key and two sets: 2*2 + 2 + (1 + sizeof(DfcKeyRef)) * 1 * 1.
    size_t expected_small = 2u * 2u + sizeof(uint16_t) + (1u + sizeof(DfcKeyRef));
    munit_assert_true(dfc_credential_key_sets_resize(&c, app, 2, 1, 16, 16));
    munit_assert_uint16(app->key_set_metadata_len, ==, (uint16_t)expected_small);
    munit_assert_size(c.key_set_metadata_pool_used, ==, expected_small);

    // Full 16 sets x DFC_MAX_KEYS fits in metadata pool with 0 B of key_pool for factory keys.
    size_t expected_full = 2u * DFC_MAX_KEY_SETS + sizeof(uint16_t) +
                           (1u + sizeof(DfcKeyRef)) * (DFC_MAX_KEY_SETS - 1u) * DFC_MAX_KEYS;
    if(expected_full <= DFC_KEY_SET_METADATA_POOL_SIZE) {
        munit_assert_true(dfc_credential_key_sets_resize(
            &c, app, DFC_MAX_KEY_SETS, DFC_MAX_KEYS, DFC_AES_KEY_LENGTH, DFC_AES_KEY_LENGTH));
        munit_assert_uint16(app->key_set_metadata_len, ==, (uint16_t)expected_full);
        munit_assert_size(dfc_credential_key_pool_used(&c), ==, 0);
    }
    return MUNIT_OK;
}

static MunitResult test_metadata_exhaustion_is_atomic(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static DfcCredential before;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);
    DfcApplication* app = add_app(&c, 0x01, DFC_KEY_TYPE_AES | 1);
    munit_assert_not_null(app);
    c.key_set_metadata_pool_used = DFC_KEY_SET_METADATA_POOL_SIZE;
    memset(c.key_set_metadata_pool, 0xA5, sizeof(c.key_set_metadata_pool));
    dfc_credential_copy_model(&before, &c);

    munit_assert_false(dfc_credential_key_sets_resize(&c, app, 2, 1, 16, 16));
    munit_assert_memory_equal(sizeof(c), &before, &c);
    return MUNIT_OK;
}

static MunitResult test_metadata_compacts_on_delete(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);
    for(size_t i = 0; i < 3; i++) {
        DfcApplication* app = add_app(&c, (uint8_t)(0x10 + i), DFC_KEY_TYPE_AES | 1);
        munit_assert_not_null(app);
        munit_assert_true(dfc_credential_key_sets_resize(&c, app, 2, 1, 16, 16));
        *dfc_credential_key_set_version(&c, app, 1) = (uint8_t)(0xA0 + i);
    }
    size_t used = c.key_set_metadata_pool_used;
    size_t removed = c.apps[1].key_set_metadata_len;
    munit_assert_true(dfc_credential_delete_application_at(&c, 1));
    munit_assert_size(c.key_set_metadata_pool_used, ==, used - removed);
    munit_assert_uint8(*dfc_credential_key_set_version(&c, &c.apps[1], 1), ==, 0xA2);
    return MUNIT_OK;
}

static MunitResult test_copy_and_clear_metadata_pool(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static DfcCredential copy;
    DfcCredential c;
    memset(&c, 0, sizeof(c));
    dfc_credential_clear(&c);
    DfcApplication* app = add_app(&c, 0x01, DFC_KEY_TYPE_AES | 2);
    munit_assert_not_null(app);
    munit_assert_true(dfc_credential_key_sets_resize(&c, app, 3, 2, 16, 24));
    *dfc_credential_key_set_version(&c, app, 2) = 0x5A;
    *dfc_credential_key_set_type(&c, app, 2) = DFC_KEY_SET_TYPE_3K3DES;
    *dfc_credential_key_version_in_set(&c, app, 2, 1) = 0xC3;

    dfc_credential_copy_model(&copy, &c);
    munit_assert_uint8(*dfc_credential_key_set_version(&copy, &copy.apps[0], 2), ==, 0x5A);
    munit_assert_uint8(
        *dfc_credential_key_set_type(&copy, &copy.apps[0], 2), ==, DFC_KEY_SET_TYPE_3K3DES);
    munit_assert_uint8(*dfc_credential_key_version_in_set(&copy, &copy.apps[0], 2, 1), ==, 0xC3);

    dfc_credential_clear(&c);
    munit_assert_size(c.key_set_metadata_pool_used, ==, 0);
    for(size_t i = 0; i < sizeof(c.key_set_metadata_pool); i++)
        munit_assert_uint8(c.key_set_metadata_pool[i], ==, 0);
    for(size_t i = 0; i < DFC_MAX_APPS; i++) {
        munit_assert_uint16(c.apps[i].key_set_metadata_offset, ==, DFC_KEY_SET_METADATA_POOL_NONE);
        munit_assert_uint16(c.apps[i].key_set_metadata_len, ==, 0);
    }
    return MUNIT_OK;
}
#endif

static MunitResult
    test_replace_application_does_not_inherit_old_keys(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static DfcCredential c;
    dfc_credential_clear(&c);
    const uint8_t aid[3] = {0x11, 0x22, 0x33};
    DfcApplication* app =
        dfc_credential_create_application_desfire_order(&c, aid, 0x0F, DFC_KEY_TYPE_AES | 2);
    munit_assert_not_null(app);
    uint8_t secret[16];
    memset(secret, 0xAB, sizeof(secret));
    munit_assert_true(dfc_credential_set_key(&c, app, 0, secret, sizeof(secret)));
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 16);

    DfcApplication* replaced = dfc_credential_replace_application_desfire_order(
        &c, 0, aid, 0x0F, DFC_KEY_TYPE_AES | 2, false, 0, 0);
    munit_assert_not_null(replaced);
    const uint8_t zeros[16] = {0};
    munit_assert_memory_equal(16, dfc_credential_key_const(&c, replaced, 0), zeros);
    munit_assert_memory_equal(16, dfc_credential_key_const(&c, replaced, 1), zeros);
    munit_assert_size(dfc_credential_key_pool_used(&c), ==, 0);
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/resize-allocate-and-release",
     test_resize_allocate_and_release,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/factory-and-shared-key-deduplication",
     test_factory_and_shared_key_deduplication,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/replace-application-does-not-inherit-old-keys",
     test_replace_application_does_not_inherit_old_keys,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/resize-accepts-zero-initialized-model",
     test_resize_accepts_zero_initialized_model,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/format-picc-keeps-picc-keys",
     test_format_picc_keeps_picc_keys,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/pool-exhaustion", test_pool_exhaustion, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/copy-model-carries-pool",
     test_copy_model_carries_pool,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/resize-moves-slice", test_resize_moves_slice, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/failed-set-key-preserves-model",
     test_failed_set_key_preserves_model,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/resize-rejects-malformed-pool-metadata",
     test_resize_rejects_malformed_pool_metadata,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/can-apply-default-key", test_can_apply_default_key, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if DFC_ENABLE_KEY_SETS
    {"/failed-resize-preserves-key-set-metadata",
     test_failed_resize_preserves_key_set_metadata,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/corrupt-metadata-bounds-are-rejected",
     test_corrupt_metadata_bounds_are_rejected,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/metadata-boundary-layouts",
     test_metadata_boundary_layouts,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/metadata-exhaustion-is-atomic",
     test_metadata_exhaustion_is_atomic,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/metadata-compacts-on-delete",
     test_metadata_compacts_on_delete,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/copy-and-clear-metadata-pool",
     test_copy_and_clear_metadata_pool,
     NULL,
     NULL,
     MUNIT_TEST_OPTION_NONE,
     NULL},
#endif
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {
    "/dfc_key_pool",
    tests,
    NULL,
    1,
    MUNIT_SUITE_OPTION_NONE,
};

int main(int argc, char* argv[MUNIT_ARRAY_PARAM(argc + 1)]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
