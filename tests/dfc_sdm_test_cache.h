#ifndef DFC_SDM_TEST_CACHE_H
#define DFC_SDM_TEST_CACHE_H

#include "dfc_emulator.h"
#include "dfc_port.h"
#include "munit/munit.h"

#include <string.h>

// Leaves the emulator as if a read of the file had rendered `length` octets.
static inline void fill_sdm_read_cache(
    DfcEmulator* emulator,
    uint8_t file_number,
    uint8_t family,
    uint8_t octet,
    size_t length) {
    munit_assert_null(emulator->sdm_read_cache);
    emulator->sdm_read_cache = dfc_platform_alloc(length, DfcAllocSdmRead);
    munit_assert_not_null(emulator->sdm_read_cache);
    memset(emulator->sdm_read_cache, octet, length);
    emulator->sdm_read_cache_len = length;
    emulator->sdm_read_cache_file_number = file_number;
    emulator->sdm_read_cache_family = family;
    emulator->sdm_read_cache_valid = true;
}

static inline void
    assert_sdm_read_cache_holds(const DfcEmulator* emulator, uint8_t octet, size_t length) {
    munit_assert_size(emulator->sdm_read_cache_len, ==, length);
    for(size_t i = 0; i < length; i++)
        munit_assert_uint8(emulator->sdm_read_cache[i], ==, octet);
}

#endif
