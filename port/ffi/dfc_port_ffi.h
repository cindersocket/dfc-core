/* Control over the FFI platform implementation, used by ffi/dfc_ffi.c. */
#pragma once

#include "dfc_ffi.h"

// Install the random source the engine draws from on this thread, or NULL for
// the operating system's generator.
void dfc_ffi_port_set_random(DfcFfiRandomCallback random, void* context);
bool dfc_ffi_port_random_failed(void);
bool dfc_ffi_port_system_random(uint8_t* buffer, size_t len);

#if defined(DFC_FFI_TEST_SYSTEM_RANDOM)
// Replace the OS source so tests can exercise its failure path deterministically.
void dfc_ffi_port_set_system_random_for_test(DfcFfiRandomCallback random, void* context);
#endif
