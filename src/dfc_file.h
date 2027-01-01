/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * What every credential file has in common, whichever card it holds.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_build_config.h"

#define DFC_FORMAT_VERSION          7
#define DFC_MIN_READ_FORMAT_VERSION 4

// One status vocabulary for the in-memory model and both credential codecs.
typedef enum {
    DfcModelOk = 0,
    DfcModelMalformed,
    DfcModelUnsupported,
    DfcModelCapacity,
} DfcModelStatus;

// Identifier octet every .dfcb credential opens with.
#define DFC_DER_CREDENTIAL_TAG 0x60u

// Largest .dfcb value, from section 2.2.1. Bounds every length to two octets.
#define DFC_DER_MAX_SIZE 65535

// Error classes from section 2.4. Conformance is on the class, not the message.
typedef DfcModelStatus DfcDerStatus;
#define DfcDerOk          DfcModelOk
#define DfcDerMalformed   DfcModelMalformed
#define DfcDerUnsupported DfcModelUnsupported
#define DfcDerCapacity    DfcModelCapacity

// Where the UID came from.
typedef enum {
    DfcUidProvenanceReal = 0,
    DfcUidProvenanceRandom = 1,
    DfcUidProvenanceUnknown = 2,
} DfcUidProvenance;

// Human-readable name of a status, for logs and test failures.
const char* dfc_der_status_name(DfcDerStatus status);

#if DFC_ENABLE_DER_DECODER
// Length of the first credential in a padded buffer, or zero for a bad header.
// Checks framing only; use dfc_der_decode to validate the credential.
size_t dfc_der_length(const uint8_t* data, size_t capacity);

#endif
