#include "dfc_mifare_follower.h"

#include <string.h>

#include "dfc_challenge.h"
#include "dfc_gen4_reader.h"
#include "dfc_mfc_reader.h"
#include "dfc_mfu_reader.h"
#include "dfc_type_a_reader.h"
#include "munit.h"

typedef enum {
    OperationNone,
    OperationSelect,
    OperationClassic,
    OperationUltralight,
    OperationSettings,
} Operation;

static DfcFollowedCard followed;
static DfcFollowed totals;
static Operation operation;
static DfcTypeAReader selecting;
static DfcMfcReader classic;
static DfcMfuReader ultralight;
#if DFC_ENABLE_MIFARE_GEN4
static DfcGen4Function function; // Of the magic card's settings
#endif
// The classic and ultralight readers know the session the card is in.
static bool in_session;
// The next request, or the answer it depends on when the recording has to supply a part.
static DfcTypeAFrame next, held;
static bool holding;

void dfc_follower_start(DfcFollowedCard card) {
    followed = card;
    operation = OperationNone;
    in_session = false;
    holding = false;
}

DfcFollowed dfc_follower_take_totals(void) {
    DfcFollowed taken = totals;
    memset(&totals, 0, sizeof(totals));
    return taken;
}

static bool same_frame(const DfcTypeAFrame* ours, const DfcTypeAFrame* recorded) {
    if(ours->bits != recorded->bits) return false;
    for(size_t i = 0; i < ours->bits; i++)
        if(((ours->data[i / 8] ^ recorded->data[i / 8]) >> (i % 8)) & 1) return false;
    for(size_t i = 0; i < ours->bits / 8u; i++)
        if(dfc_type_a_parity_bit(ours, i) != dfc_type_a_parity_bit(recorded, i)) return false;
    return true;
}

static DfcReaderStatus step(const DfcTypeAFrame* answer) {
    switch(operation) {
    case OperationSelect:
        return dfc_type_a_reader_step(&selecting, answer, &next);
    case OperationClassic:
        return dfc_mfc_reader_step(&classic, answer, &next);
    default:
        return dfc_mfu_reader_step(&ultralight, answer, &next);
    }
}

// The card, or the Classic that a magic card poses as.
static const DfcMfc* classic_card(void) {
    if(followed.classic) return followed.classic;
    const DfcGen4* card = followed.gen4;
    return card && card->config.settings[DfcGen4Ultralight] != 1 ? &card->classic : NULL;
}

// The request in plain, from a copy of the card's cipher. Zero for a damaged one.
static size_t open_classic(const DfcTypeAFrame* request, DfcTypeAFrame* plain) {
    *plain = *request;
    if(classic_card()->encrypted) {
        DfcCrypto1 cipher = classic_card()->cipher;
        if(!dfc_crypto1_open(&cipher, plain)) return 0;
    }
    size_t length = dfc_type_a_octets(plain);
    return length > 2 && dfc_type_a_crc_ok(plain->data, length) ? length - 2 : 0;
}

static bool is_login(uint8_t code) {
    return code == DfcMfcLoginA || code == DfcMfcLoginB || code == DfcMfcLoginBackdoorA ||
           code == DfcMfcLoginBackdoorB;
}

static DfcReaderStatus begin_classic(const DfcTypeAFrame* request) {
    const DfcMfc* card = classic_card();
    static const uint8_t unknown[DFC_MFC_BLOCK_LENGTH] = {0};
    if(request->bits == 7 && request->data[0] == 0x40) {
        dfc_mfc_reader_init(&classic, NULL);
        return dfc_mfc_reader_begin_unlock(&classic);
    }
    DfcTypeAFrame plain;
    size_t length = open_classic(request, &plain);
    uint8_t code = plain.data[0], block = plain.data[1];
    if(length != 2) return DfcReaderInvalid;
    if(is_login(code)) {
        const DfcMfcConfig* config = &card->config;
        if(!card->encrypted) {
            dfc_mfc_reader_init(&classic, &config->identity);
            in_session = true;
        }
        if(!in_session || block >= config->block_count) return DfcReaderInvalid;
        const uint8_t* key = code >= DfcMfcLoginBackdoorA ?
                                 config->behavior.backdoor_key :
                                 config->memory +
                                     dfc_mfc_trailer_of(block) * DFC_MFC_BLOCK_LENGTH +
                                     (code & 1 ? 10 : 0);
        return dfc_mfc_reader_begin_login(&classic, (DfcMfcLogin)code, block, key, unknown);
    }
    if(!card->encrypted && card->backdoor == DfcMfcBackdoorClosed) {
        dfc_mfc_reader_init(&classic, &card->config.identity);
        in_session = true;
    }
    if(!in_session) return DfcReaderInvalid;
    switch(code) {
    case 0x30:
        return dfc_mfc_reader_begin_read(&classic, block);
    case 0xA0:
        return dfc_mfc_reader_begin_write(&classic, block, unknown);
    case DfcMfcDecrement:
    case DfcMfcIncrement:
    case DfcMfcRestore:
        return dfc_mfc_reader_begin_value(&classic, (DfcMfcValueStep)code, block, 0);
    case 0xB0:
        return dfc_mfc_reader_begin_transfer(&classic, block);
    case 0x43:
        return dfc_mfc_reader_begin_modulation(&classic, block);
    case 0x50:
        return dfc_mfc_reader_begin_halt(&classic);
    default:
        return DfcReaderInvalid;
    }
}

// Fills in what only the recorded request tells. False when it cannot be the one.
static bool supply_classic(const DfcTypeAFrame* request) {
    if(classic.command[0] == 0xA0 || !is_login(classic.command[0])) {
        DfcTypeAFrame plain;
        size_t length = open_classic(request, &plain);
        if(length != 4 && length != 16) return false;
        memcpy(classic.data, plain.data, length);
        return true;
    }
    if(dfc_type_a_octets(request) != 8 || dfc_type_a_octets(&held) != 4) return false;
    // The reader's challenge is under the keystream that follows the card's.
    DfcCrypto1 cipher;
    dfc_crypto1_init(&cipher, classic.key);
    for(size_t i = 0; i < 4; i++)
        dfc_crypto1_byte(&cipher, held.data[i] ^ classic.uid[i], classic.encrypted);
    for(size_t i = 0; i < 4; i++)
        classic.random[i] = request->data[i] ^ dfc_crypto1_byte(&cipher, request->data[i], true);
    return true;
}

static DfcReaderStatus begin_ultralight(const DfcTypeAFrame* request) {
    const DfcMfu* card = followed.ultralight;
    size_t length = dfc_type_a_octets(request);
    const uint8_t* data = request->data;
    static const uint8_t unknown[16] = {0};
    if(length < 3 || !dfc_type_a_crc_ok(data, length)) return DfcReaderInvalid;
    length -= 2;
    bool messaging = false;
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    messaging = card->messaging;
#endif
    if(!in_session && !messaging) {
        dfc_mfu_reader_init(&ultralight, card->config.type);
        in_session = true;
    }
    if(!in_session) return DfcReaderInvalid;
    if(messaging && length > DFC_WIRE_MAC_LENGTH) length -= DFC_WIRE_MAC_LENGTH;
    if(length == 1)
        return data[0] == 0x60 ? dfc_mfu_reader_begin_version(&ultralight) : DfcReaderInvalid;
    switch(data[0]) {
    case 0x1A: {
        size_t key = data[1] < sizeof(card->keys) / sizeof(card->keys[0]) ? data[1] : 0;
        bool protects = false;
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
        protects = card->config.type == DfcMfuAes && card->messaging_enabled;
#endif
        return dfc_mfu_reader_begin_login(
            &ultralight, data[1], card->keys[key], unknown, protects);
    }
    case 0x1B:
        return dfc_mfu_reader_begin_password(&ultralight, data + 1);
    case 0x30:
        return dfc_mfu_reader_begin_read(&ultralight, data[1]);
    case 0x39:
        return dfc_mfu_reader_begin_read_counter(&ultralight, data[1]);
    case 0x3A:
        return dfc_mfu_reader_begin_fast_read(&ultralight, data[1], data[2]);
    case 0x3C:
        return dfc_mfu_reader_begin_read_signature(&ultralight);
    case 0x3E:
        return dfc_mfu_reader_begin_check_tearing(&ultralight, data[1]);
    case 0x4B:
        return dfc_mfu_reader_begin_select_virtual_card(&ultralight, data + 1, data + 17);
    case 0x50:
        return dfc_mfu_reader_begin_halt(&ultralight);
    case 0xA0:
        return dfc_mfu_reader_begin_compatible_write(&ultralight, data[1], unknown);
    case 0xA2:
        return dfc_mfu_reader_begin_write(&ultralight, data[1], data + 2);
    case 0xA5:
        return dfc_mfu_reader_begin_increment(
            &ultralight, data[1], data[2] | (uint32_t)data[3] << 8 | (uint32_t)data[4] << 16);
    case 0xA9:
        return dfc_mfu_reader_begin_write_signature(&ultralight, data[1], data + 2);
    case 0xAC:
        return dfc_mfu_reader_begin_lock_signature(&ultralight, (DfcMfuSignatureLock)data[1]);
    default:
        return DfcReaderInvalid;
    }
}

static bool supply_ultralight(const DfcTypeAFrame* request) {
    size_t length = dfc_type_a_octets(request);
    if(ultralight.message[0] == 0xA0) {
        if(length != 18) return false;
        memcpy(ultralight.message + 2, request->data, 4);
        return true;
    }
    size_t challenge = ultralight.type == DfcMfuC ? 8 : 16;
    if(length != 2 * challenge + 3) return false;
    // 3DES chains on from the card's challenge.
    uint8_t iv[16] = {0};
    if(ultralight.type == DfcMfuC) memcpy(iv, held.data + 1, challenge);
    return dfc_cipher_cbc(
        ultralight.type == DfcMfuC ? DfcCipherDes : DfcCipherAes,
        false,
        ultralight.key,
        sizeof(ultralight.key),
        iv,
        request->data + 1,
        ultralight.random_a,
        challenge);
}

static bool needs_recording(void) {
    if(operation == OperationClassic)
        return is_login(classic.command[0]) || classic.command[0] == 0xA0 ||
               classic.command[0] == DfcMfcDecrement || classic.command[0] == DfcMfcIncrement ||
               classic.command[0] == DfcMfcRestore;
    return operation == OperationUltralight &&
           (ultralight.message[0] == 0x1A || ultralight.message[0] == 0xA0);
}

#if DFC_ENABLE_MIFARE_GEN4
static bool begin_settings(const DfcTypeAFrame* request) {
    size_t length = dfc_type_a_octets(request);
    if(length < 8 || request->data[0] != DFC_GEN4_COMMAND ||
       !dfc_type_a_crc_ok(request->data, length))
        return false;
    function = (DfcGen4Function)request->data[5];
    operation = OperationSettings;
    return dfc_gen4_build_command(
        &next, request->data + 1, function, request->data + 6, length - 8);
}
#endif

static void lose(void) {
    operation = OperationNone;
    in_session = false;
    holding = false;
}

static void begin(const DfcTypeAFrame* request) {
    static const DfcTypeAFrame silence;
    if(request->bits == 7 && (request->data[0] == 0x26 || request->data[0] == 0x52)) {
        in_session = false;
        operation = OperationSelect;
        dfc_type_a_reader_begin(&selecting, request->data[0] == 0x52);
#if DFC_ENABLE_MIFARE_GEN4
    } else if(followed.gen4 && request->data[0] == DFC_GEN4_COMMAND) {
        if(!begin_settings(request)) lose();
        return;
#endif
    } else if(classic_card()) {
        operation = OperationClassic;
        if(begin_classic(request) != DfcReaderOk) return lose();
    } else if(followed.ultralight) {
        operation = OperationUltralight;
        if(begin_ultralight(request) != DfcReaderOk) return lose();
    } else {
        return lose();
    }
    if(step(&silence) != DfcReaderPending) lose();
}

void dfc_follower_request(const DfcTypeAFrame* request) {
    if(holding) {
        holding = false;
        bool supplied = operation == OperationClassic ? supply_classic(request) :
                                                        supply_ultralight(request);
        if(!supplied || step(&held) != DfcReaderPending) lose();
    }
    // A reader may give up at any point and start over.
    if(operation == OperationNone || !same_frame(&next, request)) begin(request);
    if(operation == OperationNone) return;
    if(same_frame(&next, request))
        totals.frames++;
    else
        lose();
}

static void finish(DfcReaderStatus status) {
    if(status == DfcReaderOk) {
        totals.finished++;
        if(operation == OperationSelect) {
            const DfcTypeAIdentity* identity = &selecting.identity;
            munit_assert_size(identity->uid_length, >=, 4);
        }
    } else if(status == DfcReaderCardError) {
        totals.refused++;
        in_session = false;
    } else {
        totals.puzzled++;
        in_session = false;
    }
    operation = OperationNone;
}

void dfc_follower_answer(const DfcTypeAFrame* answer) {
    if(operation == OperationNone) return;
#if DFC_ENABLE_MIFARE_GEN4
    if(operation == OperationSettings) {
        const uint8_t* data;
        size_t length;
        finish(dfc_gen4_read_answer(answer, function, &data, &length));
        return;
    }
#endif
    if(needs_recording()) {
        // See on copies whether another request follows.
        DfcMfcReader classic_before = classic;
        DfcMfuReader ultralight_before = ultralight;
        DfcReaderStatus status = step(answer);
        if(status != DfcReaderPending) {
            finish(status);
            return;
        }
        classic = classic_before;
        ultralight = ultralight_before;
        held = *answer;
        holding = true;
        return;
    }
    DfcReaderStatus status = step(answer);
    if(status != DfcReaderPending) finish(status);
}
