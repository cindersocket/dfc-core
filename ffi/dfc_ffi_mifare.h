/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * Flat interface to the MIFARE cards: to be one, and further down to talk to one.
 *
 * It is separate from dfc_ffi.h, whose ABI version does not cover it. Every
 * library exports these functions. One built without MIFARE reports no types and
 * answers DFC_FFI_UNSUPPORTED.
 */
#pragma once

#include "dfc_ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

// Raised whenever something below changes meaning.
#define DFC_FFI_MIFARE_ABI_VERSION 1

#define DFC_FFI_MIFARE_MINI           0
#define DFC_FFI_MIFARE_CLASSIC_1K     1
#define DFC_FFI_MIFARE_CLASSIC_4K     2
#define DFC_FFI_MIFARE_ULTRALIGHT     3
#define DFC_FFI_MIFARE_ULTRALIGHT_C   4
#define DFC_FFI_MIFARE_ULTRALIGHT_EV1 5
#define DFC_FFI_MIFARE_ULTRALIGHT_AES 6
#define DFC_FFI_MIFARE_PLUS           7
#define DFC_FFI_MIFARE_GEN4           8 // The Ultimate Magic Card

// The DfcModelStatus values that probing and loading a file report.
#define DFC_FFI_MODEL_OK          0
#define DFC_FFI_MODEL_MALFORMED   1
#define DFC_FFI_MODEL_UNSUPPORTED 2
#define DFC_FFI_MODEL_CAPACITY    3

// How a specimen differs from the usual silicon. An unknown bit is an error, and
// so is one that does not belong to the card.
// Classic family. Those up to SET_MOD_TYPE also apply to level 1 of a Plus:
#define DFC_FFI_MIFARE_WEAK_NONCE                0x0001
#define DFC_FFI_MIFARE_STATIC_NONCE              0x0002 // See `static_nonce`
#define DFC_FFI_MIFARE_READABLE_KEY_B_HAS_ACCESS 0x0004
#define DFC_FFI_MIFARE_CHALLENGE_PAST_END        0x0008
#define DFC_FFI_MIFARE_SET_MOD_TYPE              0x0010
#define DFC_FFI_MIFARE_REFUSES_WITH_5            0x0400 // Where NXP cards send 4
#define DFC_FFI_MIFARE_GEN1A_BACKDOOR            0x0800 // A magic card
#define DFC_FFI_MIFARE_SILENT_ON_DAMAGE          0x1000 // The four Fudan FM11RF08S marks
#define DFC_FFI_MIFARE_HAS_BACKDOOR_KEY          0x2000 // See `backdoor_key`
#define DFC_FFI_MIFARE_HIDDEN_SECTORS            0x4000 // Blocks 64 to 71 are addressed 128 to 135
#define DFC_FFI_MIFARE_LOOSE_OPCODES             0x8000
#define DFC_FFI_MIFARE_REFUSES_IN_CLEAR          0x10000 // Not with SILENT_ON_DAMAGE
#define DFC_FFI_MIFARE_FM11RF32N                 0x20000 // With LOOSE_OPCODES and SILENT_ON_DAMAGE
#define DFC_FFI_MIFARE_SAK_IN_CASCADE            0x40000 // SAK 0C, not 04, at the first level
// Classic family and Ultralight family:
#define DFC_FFI_MIFARE_REFUSES_FAILED_LOGIN      0x0020
// Plus:
#define DFC_FFI_MIFARE_HAS_LEVEL2                0x0080
// Ultralight C, marks of clones. The last two belong to the USCUID-UL:
#define DFC_FFI_MIFARE_IGNORES_UNKNOWN_COMMANDS  0x0040 // Where NXP's refuses them
#define DFC_FFI_MIFARE_REFUSES_READ_SIGNATURE    0x0100
#define DFC_FFI_MIFARE_FULL_COUNTER_TAKES_ZERO   0x0200

// A record holds what a card keeps outside its blocks or pages. Numbers in it are
// little-endian. Ultralight EV1 and AES: version (8), signature (48), signature
// lock (1), three counters (3 each), their torn flags (1 each), and failed logins
// for each AES key (2 each, of which EV1 uses the first). What a card does not have
// must be zero: EV1 has 32 signature octets and no lock, AES has no torn flags.
#define DFC_FFI_MIFARE_ULTRALIGHT_RECORD_LENGTH 73
// Plus: level (1), card keys written (1), then 16 octets each for card keys 9000
// to 9004, sector keys 4000 to 404F and settings B000 to B003. A 2K card has sector
// keys up to 403F.
#define DFC_FFI_MIFARE_PLUS_RECORD_LENGTH       1426
// Ultimate Magic Card: its settings, in the order that its command C6 reports them. They
// and the image decide the identity, so the options for that are ignored.
#define DFC_FFI_MIFARE_GEN4_RECORD_LENGTH       30

#define DFC_FFI_MIFARE_ATS_MAX 20

typedef struct DfcFfiMifare DfcFfiMifare;

typedef struct {
    uint32_t type;
    uint32_t behavior;
    uint32_t static_nonce; // For a login with Key A
    uint32_t static_nonce_b; // With Key B, usually the same
    uint8_t uid[7];
    uint8_t uid_length; // 4 or 7
    uint8_t atqa[2]; // In transmission order
    uint8_t sak; // A Plus derives its own from its level
    uint8_t ats[DFC_FFI_MIFARE_ATS_MAX]; // Plus only. All zero selects a default
    // The card's blocks or pages in order, keys included. Its length selects
    // among sizes of one type.
    const uint8_t* image;
    size_t image_length;
    const uint8_t* record; // NULL for the cards that keep none
    size_t record_length;
    uint8_t backdoor_key[6];
    // One for each sector of a Classic card whose nested challenge depends only on
    // this and the sector's key. NULL draws one like any other login.
    const uint16_t* nested_seeds;
    size_t nested_seed_count;
    // Draws the card's random octets. NULL uses the operating system.
    DfcFfiRandomCallback random;
    void* random_context;
} DfcFfiMifareOptions;

DFC_FFI_EXPORT uint32_t dfc_ffi_mifare_abi_version(void);
// One bit for each type this library emulates, at the position of its value.
DFC_FFI_EXPORT uint32_t dfc_ffi_mifare_types(void);

// Copies everything it is given. `*out` is NULL on failure.
DFC_FFI_EXPORT int32_t
    dfc_ffi_mifare_create(const DfcFfiMifareOptions* options, DfcFfiMifare** out);
DFC_FFI_EXPORT void dfc_ffi_mifare_free(DfcFfiMifare* card);
DFC_FFI_EXPORT int32_t dfc_ffi_mifare_type(const DfcFfiMifare* card, uint32_t* type);

// What a credential file holds, DESFire cards included, from its first octets.
// `card_type` is the value that docs/credential-format-v8.md lists.
typedef struct {
    uint8_t is_text;
    uint8_t version;
    uint8_t card_type;
} DfcFfiFileInfo;

// Every library offers this one. Returns a DfcModelStatus. Capacity means that
// `head` ends too early. Unsupported still reports what was read.
DFC_FFI_EXPORT int32_t
    dfc_ffi_mifare_probe_file(const uint8_t* head, size_t length, DfcFfiFileInfo* info);

// The card in a credential file, whichever encoding that is. Reports a
// DfcModelStatus besides the common failures. A DESFire card is unsupported here
// and belongs to dfc_ffi_credential_load. `error` may be NULL.
DFC_FFI_EXPORT int32_t dfc_ffi_mifare_load(
    const uint8_t* content,
    size_t length,
    DfcFfiRandomCallback random,
    void* random_context,
    DfcFfiMifare** out,
    DfcFfiError* error);
// A file of the card as it stands. With `out` NULL and `capacity` 0, `*length`
// receives the size without writing. Text is not NUL-terminated.
DFC_FFI_EXPORT int32_t
    dfc_ffi_mifare_encode(const DfcFfiMifare* card, uint8_t* out, size_t capacity, size_t* length);
DFC_FFI_EXPORT int32_t
    dfc_ffi_mifare_write_text(const DfcFfiMifare* card, char* out, size_t capacity, size_t* length);

// One frame each way, as it is on air: `bits` counts data bits without parity,
// and each whole octet has a parity bit, first octet in the most significant bit.
// A frame takes (bits + 7) / 8 octets and its parity (bits / 8 + 7) / 8. Neither side
// writes more than the capacity in octets and an eighth of it, rounded up, in parity.
// Silence is a reply of zero bits. DFC_FFI_BUFFER_TOO_SMALL leaves the card
// untouched: a reply never exceeds dfc_ffi_mifare_frame_capacity() octets.
DFC_FFI_EXPORT size_t dfc_ffi_mifare_frame_capacity(void);
DFC_FFI_EXPORT int32_t dfc_ffi_mifare_exchange(
    DfcFfiMifare* card,
    const uint8_t* request,
    const uint8_t* request_parity,
    size_t request_bits,
    uint8_t* reply,
    uint8_t* reply_parity,
    size_t reply_capacity,
    size_t* reply_bits);
DFC_FFI_EXPORT int32_t dfc_ffi_mifare_field_off(DfcFfiMifare* card);

// The card as it stands, in the form create() takes. `*length` is always set to
// the length needed.
DFC_FFI_EXPORT int32_t dfc_ffi_mifare_export_image(
    const DfcFfiMifare* card,
    uint8_t* out,
    size_t capacity,
    size_t* length);
DFC_FFI_EXPORT int32_t dfc_ffi_mifare_export_record(
    const DfcFfiMifare* card,
    uint8_t* out,
    size_t capacity,
    size_t* length);

// ---------------------------------------------------------------- reader ---
//
// Talks to a card through a radio of the caller's. Begin an operation, then pass each
// answer of the card to the step function, none at first, and send what it returns for as
// long as that is DFC_FFI_READER_PENDING. Any DfcReaderStatus but that and OK leaves the
// card unselected: select it again. The exception is a Plus after ACTIVATE. It is out of its
// session but still selected, and has to be sent DESELECT before SELECT finds it again.
// Take the field away when even that goes unanswered.
//
// The type is what the card acts as. An Ultimate Magic Card in its Ultralight mode is read
// as an Ultralight, and DFC_FFI_MIFARE_GEN4 adds its settings to a Classic.

typedef struct DfcFfiMifareReader DfcFfiMifareReader;

typedef struct {
    uint8_t uid[10];
    uint8_t uid_length; // 4, 7 or 10
    uint8_t atqa[2]; // In transmission order
    uint8_t sak;
} DfcFfiMifareIdentity;

// The longest result: 64 pages of a magic card.
#define DFC_FFI_MIFARE_READER_DATA_MAX 258

// Every card. SELECT looks for the card whose UID is in `data`, or for any when that is
// empty. `option` 1 then also wakes halted ones. A card that was in use drops out in
// silence and answers the next call. The result is the UID.
#define DFC_FFI_MIFARE_OP_SELECT              0
#define DFC_FFI_MIFARE_OP_HALT                1
// `address` is the block, page or key number, `count` how many blocks or pages: 1 for a
// Classic, 4 for an Ultralight, 1 to 15 for a Plus. `option` 1 leaves a Plus read plain.
#define DFC_FFI_MIFARE_OP_READ                2
// `data` is one block, one page, or up to three blocks of a Plus. `option` 1 writes an
// Ultralight page the way a Classic is written.
#define DFC_FFI_MIFARE_OP_WRITE               3
// `random` is a challenge nobody can predict.
// Classic: 6 octets of key, 4 of random, and in `address` any block of the sector.
// `option` is 0 for key A, 1 for key B, 4 and 5 for the backdoor key of some Fudan cards.
// Ultralight C: 16 and 8. Ultralight AES: 16 and 16, and `option` 1 when the card's
// settings ask for messages with a MAC.
// Plus: 16 and 16, with the key's number in `address`. `option` 1 opens a session.
#define DFC_FFI_MIFARE_OP_LOGIN               4
// Classic values, with `amount`. INCREMENT also counts up an Ultralight's counter.
#define DFC_FFI_MIFARE_OP_INCREMENT           5
#define DFC_FFI_MIFARE_OP_DECREMENT           6
#define DFC_FFI_MIFARE_OP_RESTORE             7
#define DFC_FFI_MIFARE_OP_TRANSFER            8
#define DFC_FFI_MIFARE_OP_MODULATION          9 // Classic EV1. `option` 1 is strong
#define DFC_FFI_MIFARE_OP_UNLOCK              10 // Gen 1a, halted or just powered
// Ultralight. `count` pages from `address`:
#define DFC_FFI_MIFARE_OP_FAST_READ           11
#define DFC_FFI_MIFARE_OP_PASSWORD            12 // Four octets in `key`
#define DFC_FFI_MIFARE_OP_VERSION             13
#define DFC_FFI_MIFARE_OP_READ_SIGNATURE      14
#define DFC_FFI_MIFARE_OP_READ_COUNTER        15
#define DFC_FFI_MIFARE_OP_CHECK_TEARING       16
#define DFC_FFI_MIFARE_OP_SELECT_VIRTUAL_CARD 17 // 16 octets and 4 in `data`
#define DFC_FFI_MIFARE_OP_WRITE_SIGNATURE     18 // Part `address`, four octets
#define DFC_FFI_MIFARE_OP_LOCK_SIGNATURE      19 // `option` 0 unlocks, 1 locks, 2 for good
// Plus. ACTIVATE starts ISO-DEP, which level 3 needs. `option` is the frame size the radio
// can take, 5 for 64 octets and 8 for 256. Without it a Plus is taken to be in level 1,
// or in level 0 for PERSONALIZE and COMMIT. The result is the ATS.
#define DFC_FFI_MIFARE_OP_ACTIVATE            20
#define DFC_FFI_MIFARE_OP_DESELECT            21
#define DFC_FFI_MIFARE_OP_MESSAGE             22 // Any other message over ISO-DEP
#define DFC_FFI_MIFARE_OP_PERSONALIZE         23
#define DFC_FFI_MIFARE_OP_COMMIT              24
// Ultimate Magic Card: function `address` with `data`, the password in `key`. The
// function that fixes the settings for good is refused.
#define DFC_FFI_MIFARE_OP_SETTINGS            25

typedef struct {
    uint32_t operation;
    uint32_t address;
    uint32_t count;
    uint32_t amount;
    uint32_t option;
    const uint8_t* key;
    size_t key_length;
    const uint8_t* random;
    size_t random_length;
    const uint8_t* data;
    size_t data_length;
} DfcFfiMifareOperation;

// Like dfc_ffi_mifare_types, for reading.
DFC_FFI_EXPORT uint32_t dfc_ffi_mifare_reader_types(void);
DFC_FFI_EXPORT int32_t dfc_ffi_mifare_reader_new(uint32_t type, DfcFfiMifareReader** out);
DFC_FFI_EXPORT void dfc_ffi_mifare_reader_free(DfcFfiMifareReader* reader);
// For a radio that selects cards itself, in place of SELECT.
DFC_FFI_EXPORT int32_t dfc_ffi_mifare_reader_assume_selected(
    DfcFfiMifareReader* reader,
    const DfcFfiMifareIdentity* identity);
// Copies what it is given. These two return a DfcReaderStatus.
DFC_FFI_EXPORT int32_t dfc_ffi_mifare_reader_begin(
    DfcFfiMifareReader* reader,
    const DfcFfiMifareOperation* operation);
// Frames as in dfc_ffi_mifare_exchange. `answer_parity` may be NULL when the radio checked
// it. It then counts as right, encrypted or not.
DFC_FFI_EXPORT int32_t dfc_ffi_mifare_reader_step(
    DfcFfiMifareReader* reader,
    const uint8_t* answer,
    const uint8_t* answer_parity,
    size_t answer_bits,
    uint8_t* request,
    uint8_t* request_parity,
    size_t request_capacity,
    size_t* request_bits);
// Ends an operation whose exchange failed on the way, such as when the radio did. The card
// then has to be selected again. Without an operation under way it does nothing.
DFC_FFI_EXPORT void dfc_ffi_mifare_reader_abort(DfcFfiMifareReader* reader);
// The card that is selected.
DFC_FFI_EXPORT int32_t
    dfc_ffi_mifare_reader_identity(const DfcFfiMifareReader* reader, DfcFfiMifareIdentity* out);
// What the last operation brought. `*length` is always set to the length needed. It is wiped
// when the next one begins and when the reader is freed.
DFC_FFI_EXPORT int32_t dfc_ffi_mifare_reader_result(
    const DfcFfiMifareReader* reader,
    uint8_t* out,
    size_t capacity,
    size_t* length);
// Why the card refused: its code or status, or FF for silence.
DFC_FFI_EXPORT uint8_t dfc_ffi_mifare_reader_refusal(const DfcFfiMifareReader* reader);
// How many times its usual limit a card asked to have for the next answer. Usually zero. It
// may ask without end: dfc_ffi_mifare_reader_abort stops waiting.
DFC_FFI_EXPORT uint32_t dfc_ffi_mifare_reader_extra_time(const DfcFfiMifareReader* reader);

#ifdef __cplusplus
}
#endif
