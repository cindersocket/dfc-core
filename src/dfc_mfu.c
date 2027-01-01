/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * MIFARE Ultralight family, card side. See dfc_mfu.h.
 *
 * A refusal always ends the session: the card answers, then waits to be woken.
 * A frame it does not understand ends the session in silence.
 */
#include "dfc_mfu.h"

#if DFC_ENABLE_ULTRALIGHT_FAMILY && DFC_ENABLE_EMULATOR

#include <string.h>

#include "dfc_base.h"
#include "dfc_challenge.h"
#include "dfc_port.h"
#include "dfc_mifare_protocol.h"

// Every difference from NXP's cards belongs to a copy of them.
#define COPIES(card, flag) (DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES && (card)->config.behavior.flag)

// NXP's own, on the AES card. Not public, so no login with it succeeds here.
#define KEY_ORIGINALITY 2
#define EARLY_PAGES_AES 16

#define NAK_ARGUMENT 0x00 // Also every other refusal
#define NAK_DAMAGED  0x01
#define NAK_LIMIT    0x04 // A counter is full, or a key is locked out

#define PAGE_STATIC_LOCKS 0x02
#define PAGE_OTP          0x03

// Ultralight C. The key pages close the memory and never read back.
#define C_PAGE_COUNTER 0x29
#define C_PAGE_AUTH0   0x2A
#define C_PAGE_AUTH1   0x2B
#define C_PAGE_KEY     0x2C

// Ultralight EV1, counted from the first configuration page.
#define EV1_SETTINGS 0
#define EV1_ACCESS   1
#define EV1_PASSWORD 2
#define EV1_ANSWER   3
#define EV1_PROT     0x80
#define EV1_CFGLCK   0x40
#define EV1_LIMIT    0x07

#define COUNTER_INTACT 0xBD

// Ultralight AES.
#define AES_PAGE_SETTINGS 0x29
#define AES_PAGE_ACCESS   0x2A
#define AES_PAGE_KEY_LOCK 0x2D
#define AES_PAGE_KEY0     0x30
#define AES_PAGE_KEY1     0x34
#define AES_PAGE_KEYS_END 0x38
#define AES_RANDOM_ID     0x01
#define AES_MESSAGING     0x02
#define AES_PROT          0x80
#define AES_LOCK_USER     0x40
#define AES_COUNT_OPEN    0x08
#define AES_READ_OPEN     0x04
#define AES_LOCK_KEY1     0x80
#define AES_LOCK_KEY0     0x40
#define AES_LOCKS_FROZEN  0x20
#define AES_LOCK_BITS     (AES_LOCK_KEY1 | AES_LOCK_KEY0 | AES_LOCKS_FROZEN)
#define AES_FAILURE_STEP  0x10

#define NO_PAGE 0xFF

#define ON_ORIGINAL (1 << DfcMfuOriginal)
#define ON_C        (1 << DfcMfuC)
#define ON_EV1      (1 << DfcMfuEv1)
#define ON_AES      (1 << DfcMfuAes)

#define HAS_RECORD (DFC_ENABLE_MIFARE_ULTRALIGHT_EV1 || DFC_ENABLE_MIFARE_ULTRALIGHT_AES)
#define HAS_LOGIN  (DFC_ENABLE_MIFARE_ULTRALIGHT_C || DFC_ENABLE_MIFARE_ULTRALIGHT_AES)

// Each is constant when its card is not built, which drops the code behind it.
static bool is_c(const DfcMfu* card) {
    return DFC_ENABLE_MIFARE_ULTRALIGHT_C && card->config.type == DfcMfuC;
}

static bool is_ev1(const DfcMfu* card) {
    return DFC_ENABLE_MIFARE_ULTRALIGHT_EV1 && card->config.type == DfcMfuEv1;
}

static bool is_aes(const DfcMfu* card) {
    return DFC_ENABLE_MIFARE_ULTRALIGHT_AES && card->config.type == DfcMfuAes;
}

static uint8_t* page_at(const DfcMfu* card, size_t page) {
    return card->config.memory + page * DFC_MFU_PAGE_LENGTH;
}

static uint8_t ev1_page(const DfcMfu* card, uint8_t offset) {
    return (uint8_t)(card->config.page_count - 4 + offset);
}

// ---------------------------------------------------------------- session ---

static void forget_session(DfcMfu* card) {
    card->phase = DfcMfuPhaseCommand;
    card->access = DfcMfuAccessNone;
#if HAS_LOGIN
    dfc_secure_wipe(card->random_b, sizeof(card->random_b));
    dfc_secure_wipe(card->iv, sizeof(card->iv));
#endif
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    card->messaging = false;
    card->message_counter = 0;
    dfc_secure_wipe(card->mac_key, sizeof(card->mac_key));
#endif
}

static void drop(DfcMfu* card, DfcTypeAFrame* reply) {
    forget_session(card);
    dfc_type_a_release(&card->selection);
    dfc_type_a_silent(reply);
}

static void refuse(DfcMfu* card, uint8_t code, DfcTypeAFrame* reply) {
    drop(card, reply);
    dfc_type_a_reply_short(reply, code);
}

// Under secure messaging a reply carries a MAC over its own counter value, and
// an acknowledgement is that MAC alone.
static void answer(DfcMfu* card, const uint8_t* data, size_t length, DfcTypeAFrame* reply) {
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    if(card->messaging) {
        uint8_t protected[DFC_TYPE_A_FRAME_MAX];
        if(length) memcpy(protected, data, length);
        if(!dfc_aes_counter_mac(
               card->mac_key, card->message_counter, data, length, protected + length)) {
            drop(card, reply);
        } else {
            // The last count goes to an answer. It stays there, so no command follows it.
            if(card->message_counter != UINT16_MAX) card->message_counter++;
            dfc_type_a_reply(reply, protected, length + DFC_WIRE_MAC_LENGTH, true);
        }
        return;
    }
#endif
    (void)card;
    dfc_type_a_reply(reply, data, length, true);
}

static void acknowledge(DfcMfu* card, DfcTypeAFrame* reply) {
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    if(card->messaging) {
        answer(card, NULL, 0, reply);
        return;
    }
#endif
    (void)card;
    dfc_type_a_reply_short(reply, DFC_TYPE_A_ACK);
}

// --------------------------------------------------------------- settings ---

// The second lock page, or NO_PAGE when static locks cover all user memory.
static uint8_t dynamic_lock_page(const DfcMfu* card) {
    if(is_c(card) || is_aes(card)) return 0x28;
    return is_ev1(card) && card->config.page_count == 41 ? 0x24 : NO_PAGE;
}

static void load_locks(DfcMfu* card) {
    memcpy(card->locks, page_at(card, PAGE_STATIC_LOCKS) + 2, 2);
    uint8_t page = dynamic_lock_page(card);
    if(page != NO_PAGE) memcpy(card->locks + 2, page_at(card, page), 3);
}

static void load_protection(DfcMfu* card) {
    if(is_c(card)) {
        card->auth0 = page_at(card, C_PAGE_AUTH0)[0];
        card->read_protected = (page_at(card, C_PAGE_AUTH1)[0] & 1) == 0;
    } else if(is_ev1(card)) {
        card->auth0 = page_at(card, ev1_page(card, EV1_SETTINGS))[3];
        card->read_protected = page_at(card, ev1_page(card, EV1_ACCESS))[0] & EV1_PROT;
    } else if(is_aes(card)) {
        card->auth0 = page_at(card, AES_PAGE_SETTINGS)[3];
        card->read_protected = page_at(card, AES_PAGE_ACCESS)[0] & AES_PROT;
    } else {
        card->auth0 = NO_PAGE;
        card->read_protected = false;
    }
}

// Each eight octets of a 3DES key, and all sixteen of an AES key, are stored
// last octet first.
static void load_keys(DfcMfu* card) {
#if HAS_LOGIN
    if(!is_c(card) && !is_aes(card)) return;
    const uint8_t* stored = page_at(card, is_c(card) ? C_PAGE_KEY : AES_PAGE_KEY0);
    size_t part = is_c(card) ? 8 : 16;
    for(size_t key = 0; key < (is_c(card) ? 1u : sizeof(card->keys) / sizeof(card->keys[0]));
        key++) {
        for(size_t i = 0; i < DFC_MFU_KEY_LENGTH; i++)
            card->keys[key][i] = stored[key * DFC_MFU_KEY_LENGTH + dfc_mfu_key_place(i, part)];
    }
#else
    (void)card;
#endif
}

static void power_up(DfcMfu* card) {
    card->selection.overlooks_crc = is_c(card);
    card->selection.keeps_check_whole = is_aes(card);
    load_locks(card);
    load_protection(card);
    load_keys(card);
    card->config_locked = is_ev1(card) &&
                          (page_at(card, ev1_page(card, EV1_ACCESS))[0] & EV1_CFGLCK);
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    uint8_t settings = is_aes(card) ? page_at(card, AES_PAGE_SETTINGS)[0] : 0;
    card->messaging_enabled = settings & AES_MESSAGING;
    card->random_id_enabled = settings & AES_RANDOM_ID;
    card->random_id_drawn = false;
#endif
}

// What a write changes at once. Ultralight C reads everything at activation
// instead, and the AES card its limits only at power-up.
static void settings_written(DfcMfu* card) {
    if(is_c(card)) return;
    load_locks(card);
    if(is_ev1(card)) load_protection(card);
    if(is_aes(card)) load_keys(card);
}

// The octets the card keeps outside its pages.
#if HAS_RECORD
static DfcMfuRecord* record_of(const DfcMfu* card) {
    return card->config.record;
}
#endif

static bool hides_identity(const DfcMfu* card) {
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    return card->random_id_enabled && card->access == DfcMfuAccessNone;
#else
    (void)card;
    return false;
#endif
}

// ------------------------------------------------------------------ pages ---

// The first page a read may not start at, and where it wraps to page 0.
static size_t read_end(const DfcMfu* card) {
    size_t end = is_c(card) ? C_PAGE_KEY : card->config.page_count;
    if(card->read_protected && card->access != DfcMfuAccessFull && card->auth0 < end)
        end = card->auth0;
    return end;
}

// Keys and passwords read as zero, and so does a UID hidden by a random one.
static void load_page(const DfcMfu* card, size_t page, uint8_t* output) {
    bool secret = (is_ev1(card) && page >= ev1_page(card, EV1_PASSWORD)) ||
                  (is_aes(card) && page >= AES_PAGE_KEY0 && page < AES_PAGE_KEYS_END);
    if(secret || (page < 2 && hides_identity(card))) {
        memset(output, 0, DFC_MFU_PAGE_LENGTH);
        return;
    }
    memcpy(output, page_at(card, page), DFC_MFU_PAGE_LENGTH);
    // The rest of the UID's check octets, and the internal octet with them
    if(page == 2 && hides_identity(card)) memset(output, 0, 2);
}

// The bit that locks a page and the bit that freezes it, counted across the
// five lock octets. False when no bit covers the page.
static bool lock_bits(const DfcMfu* card, size_t page, uint8_t* lock, uint8_t* freeze) {
    if(page < PAGE_OTP) return false;
    if(page < 16) {
        *lock = (uint8_t)page;
        *freeze = page == PAGE_OTP ? 0 : page < 10 ? 1 : 2;
        return true;
    }
    uint8_t lock_page = dynamic_lock_page(card);
    if(lock_page == NO_PAGE || page == lock_page) return false;
    if(!is_c(card)) {
        if(page > lock_page) return false;
        *lock = (uint8_t)(16 + (page - 16) / 2);
        *freeze = (uint8_t)(32 + (page - 16) / 4);
    } else if(page < lock_page) {
        // Three groups of four pages behind each freezing bit
        uint8_t group = (uint8_t)((page - 16) / 4);
        *freeze = group < 3 ? 16 : 20;
        *lock = (uint8_t)(*freeze + 1 + group % 3);
    } else {
        uint8_t setting = page < C_PAGE_KEY ? (uint8_t)(page - C_PAGE_COUNTER) : 3;
        *freeze = (uint8_t)(24 + setting);
        *lock = (uint8_t)(28 + setting);
    }
    return true;
}

static bool bit_set(const uint8_t* bits, uint8_t index) {
    return (bits[index / 8] >> (index % 8)) & 1;
}

// Adds lock bits. None can be cleared, and a frozen one cannot be added. The
// card acknowledges either way.
static void add_locks(DfcMfu* card, uint8_t* stored, const uint8_t* wanted, size_t first) {
    size_t count = first == 0 || is_c(card) ? 2 : 3;
    uint8_t current[5] = {0}, added[5] = {0};
    memcpy(current + first, stored, count);
    memcpy(added + first, wanted, count);
    for(size_t page = first == 0 ? PAGE_OTP : 16; page < card->config.page_count; page++) {
        uint8_t lock, freeze;
        if(first == 0 && page >= 16) break;
        if(lock_bits(card, page, &lock, &freeze) && bit_set(current, freeze))
            added[lock / 8] &= (uint8_t)~(1u << (lock % 8));
    }
    for(size_t i = 0; i < count; i++)
        stored[i] |= added[first + i];
}

static bool page_is_locked(const DfcMfu* card, size_t page) {
    uint8_t lock, freeze;
    if(lock_bits(card, page, &lock, &freeze) && bit_set(card->locks, lock)) return true;
    if(is_ev1(card) && card->config_locked)
        return page == ev1_page(card, EV1_SETTINGS) || page == ev1_page(card, EV1_ACCESS);
    if(is_aes(card)) {
        uint8_t locks = page_at(card, AES_PAGE_KEY_LOCK)[0];
        if(page == AES_PAGE_SETTINGS || page == AES_PAGE_ACCESS)
            return page_at(card, AES_PAGE_ACCESS)[0] & AES_LOCK_USER;
        if(page == AES_PAGE_KEY_LOCK) return locks & AES_LOCKS_FROZEN;
        if(page >= AES_PAGE_KEY0 && page < AES_PAGE_KEY1) return locks & AES_LOCK_KEY0;
        if(page >= AES_PAGE_KEY1 && page < AES_PAGE_KEYS_END) return locks & AES_LOCK_KEY1;
    }
    return false;
}

// The first write sets the counter and later ones add their low four bits. The
// captured NXP card refused every write once it was full, a zero step included.
static bool count_up(const DfcMfu* card, uint8_t* counter, const uint8_t* data) {
    uint32_t value = counter[0] | (uint32_t)counter[1] << 8;
    if(value == 0xFFFF && !COPIES(card, full_counter_takes_zero)) return false;
    value = value ? value + (data[0] & 0x0F) : data[0] | (uint32_t)data[1] << 8;
    if(value > 0xFFFF) return false;
    counter[0] = (uint8_t)value;
    counter[1] = (uint8_t)(value >> 8);
    return true;
}

static bool page_is_writable(const DfcMfu* card, size_t page) {
    return page >= PAGE_STATIC_LOCKS && page < card->config.page_count &&
           (page < card->auth0 || card->access == DfcMfuAccessFull) && !page_is_locked(card, page);
}

static bool store_page(DfcMfu* card, size_t page, const uint8_t* data) {
    if(!page_is_writable(card, page)) return false;
    uint8_t* stored = page_at(card, page);
    if(page == PAGE_STATIC_LOCKS) {
        add_locks(card, stored + 2, data + 2, 0);
    } else if(page == dynamic_lock_page(card)) {
        add_locks(card, stored, data, 2);
    } else if(page == PAGE_OTP) {
        for(size_t i = 0; i < DFC_MFU_PAGE_LENGTH; i++)
            stored[i] |= data[i];
    } else if(is_c(card) && page == C_PAGE_COUNTER) {
        if(!count_up(card, stored, data)) return false;
    } else if(is_aes(card) && page == AES_PAGE_KEY_LOCK) {
        stored[0] |= data[0] & AES_LOCK_BITS;
    } else {
        memcpy(stored, data, DFC_MFU_PAGE_LENGTH);
    }
    settings_written(card);
    return true;
}

// --------------------------------------------------------------- commands ---

static void read_until(DfcMfu* card, size_t page, size_t end, DfcTypeAFrame* reply) {
    if(page >= end) {
        refuse(card, NAK_ARGUMENT, reply);
        return;
    }
    uint8_t data[4 * DFC_MFU_PAGE_LENGTH];
    for(size_t i = 0; i < 4; i++)
        load_page(card, (page + i) % end, data + i * DFC_MFU_PAGE_LENGTH);
    answer(card, data, sizeof(data), reply);
}

static void read_pages(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    read_until(card, command[1], read_end(card), reply);
}

static void write_page(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    if(store_page(card, command[1], command + 2))
        acknowledge(card, reply);
    else
        refuse(card, NAK_ARGUMENT, reply);
}

static void begin_compatible_write(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    if(!page_is_writable(card, command[1])) {
        refuse(card, NAK_ARGUMENT, reply);
        return;
    }
    card->phase = DfcMfuPhaseWrite;
    card->page = command[1];
    acknowledge(card, reply);
}

static void finish_compatible_write(DfcMfu* card, const uint8_t* data, DfcTypeAFrame* reply) {
    card->phase = DfcMfuPhaseCommand;
    if(store_page(card, card->page, data))
        acknowledge(card, reply);
    else
        refuse(card, NAK_ARGUMENT, reply);
}

#if HAS_RECORD
static void fast_read(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    size_t first = command[1], last = command[2];
    if(first > last || last >= read_end(card)) {
        refuse(card, NAK_ARGUMENT, reply);
        return;
    }
    uint8_t data[DFC_MFU_PAGES_MAX * DFC_MFU_PAGE_LENGTH];
    size_t length = 0;
    for(size_t page = first; page <= last; page++, length += DFC_MFU_PAGE_LENGTH)
        load_page(card, page, data + length);
    answer(card, data, length, reply);
}

static void get_version(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    (void)command;
    answer(card, record_of(card)->version, sizeof(record_of(card)->version), reply);
}

static void read_signature(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    static const uint8_t hidden[sizeof(record_of(card)->signature)] = {0};
    if(command[1] != 0)
        refuse(card, NAK_ARGUMENT, reply);
    else
        answer(
            card,
            hides_identity(card) ? hidden : record_of(card)->signature,
            is_ev1(card) ? DFC_MFU_SIGNATURE_EV1 : DFC_MFU_SIGNATURE_AES,
            reply);
}

// Counter 2 of the AES card may need the data key.
static bool counter_open(const DfcMfu* card, uint8_t index, uint8_t open_bit) {
    if(index >= DFC_MFU_COUNTERS) return false;
    return !is_aes(card) || index != 2 || card->access == DfcMfuAccessFull ||
           (page_at(card, AES_PAGE_ACCESS)[0] & open_bit);
}

static void read_counter(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    if(!counter_open(card, command[1], AES_READ_OPEN)) {
        refuse(card, NAK_ARGUMENT, reply);
        return;
    }
    uint32_t value = record_of(card)->counters[command[1]];
    const uint8_t data[3] = {(uint8_t)value, (uint8_t)(value >> 8), (uint8_t)(value >> 16)};
    answer(card, data, sizeof(data), reply);
}

static void increment_counter(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    if(!counter_open(card, command[1], AES_COUNT_OPEN)) {
        refuse(card, NAK_ARGUMENT, reply);
        return;
    }
    uint32_t* counter = &record_of(card)->counters[command[1]];
    uint32_t step = command[2] | (uint32_t)command[3] << 8 | (uint32_t)command[4] << 16;
    if(step > DFC_MFU_COUNTER_MAX - *counter) {
        refuse(card, NAK_LIMIT, reply);
        return;
    }
    *counter += step;
    acknowledge(card, reply);
}

static void select_virtual_card(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    (void)command;
    if(is_aes(card) && card->access != DfcMfuAccessNone) {
        drop(card, reply);
        return;
    }
    uint8_t page = is_ev1(card) ? ev1_page(card, EV1_ACCESS) : AES_PAGE_ACCESS;
    answer(card, page_at(card, page) + 1, 1, reply);
}

static void count_failure(uint16_t* failures) {
    if(*failures != UINT16_MAX) (*failures)++;
}
#endif

#if DFC_ENABLE_MIFARE_ULTRALIGHT_EV1
static void check_tearing(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    if(command[1] >= DFC_MFU_COUNTERS) {
        refuse(card, NAK_ARGUMENT, reply);
        return;
    }
    // Any other value reports a torn write. Which one has not been captured.
    uint8_t flag = record_of(card)->counter_torn[command[1]] ? 0x00 : COUNTER_INTACT;
    answer(card, &flag, 1, reply);
}

static void check_password(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    uint8_t limit = page_at(card, ev1_page(card, EV1_ACCESS))[0] & EV1_LIMIT;
    uint16_t* failures = &record_of(card)->failed_logins[0];
    bool closed = limit != 0 && *failures >= limit;
    card->access = DfcMfuAccessNone;
    if(!closed && dfc_ct_equal(command + 1, page_at(card, ev1_page(card, EV1_PASSWORD)), 4)) {
        *failures = 0;
        card->access = DfcMfuAccessFull;
        answer(card, page_at(card, ev1_page(card, EV1_ANSWER)), 2, reply);
        return;
    }
    if(limit != 0 && !closed) count_failure(failures);
    if(COPIES(card, refuses_failed_login))
        refuse(card, NAK_ARGUMENT, reply);
    else
        drop(card, reply);
}
#endif

#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
static void write_signature(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    DfcMfuRecord* record = record_of(card);
    if(record->signature_lock != DfcMfuSignatureUnlocked ||
       command[1] >= sizeof(record->signature) / DFC_MFU_PAGE_LENGTH) {
        refuse(card, NAK_ARGUMENT, reply);
        return;
    }
    memcpy(record->signature + command[1] * DFC_MFU_PAGE_LENGTH, command + 2, DFC_MFU_PAGE_LENGTH);
    acknowledge(card, reply);
}

static void lock_signature(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    DfcMfuRecord* record = record_of(card);
    if(record->signature_lock == DfcMfuSignatureFrozen || command[1] > DfcMfuSignatureFrozen) {
        refuse(card, NAK_ARGUMENT, reply);
        return;
    }
    record->signature_lock = command[1];
    acknowledge(card, reply);
}

static uint16_t failure_limit(const DfcMfu* card) {
    const uint8_t* access = page_at(card, AES_PAGE_ACCESS);
    return (uint16_t)(access[2] | (access[3] & 3) << 8);
}

// Each key has its own count. The failure past the limit locks it out for good.
static bool key_locked_out(const DfcMfu* card, uint8_t number) {
    // A card with both its own keys locked out refuses the originality key too,
    // though nobody had tried it.
    if(number == KEY_ORIGINALITY) return key_locked_out(card, 0) && key_locked_out(card, 1);
    uint16_t limit = failure_limit(card);
    return limit != 0 && record_of(card)->failed_logins[number] > limit;
}
#endif

#if HAS_LOGIN
static DfcCipher login_cipher(const DfcMfu* card) {
    return is_aes(card) ? DfcCipherAes : DfcCipherDes;
}

static size_t challenge_length(const DfcMfu* card) {
    return is_aes(card) ? 16 : 8;
}

// 3DES chains through the whole login. AES starts every message from zero.
static void next_message(DfcMfu* card) {
    if(is_aes(card)) memset(card->iv, 0, sizeof(card->iv));
}

static void begin_login(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply) {
    uint8_t number = command[1];
    size_t length = challenge_length(card);
    forget_session(card);
    if(number > (is_aes(card) ? KEY_ORIGINALITY : 0)) {
        refuse(card, NAK_ARGUMENT, reply);
        return;
    }
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    if(is_aes(card) && key_locked_out(card, number)) {
        refuse(card, NAK_LIMIT, reply);
        return;
    }
#endif
    uint8_t message[1 + sizeof(card->random_b)] = {DFC_MFU_CONTINUE};
    bool drawn = dfc_random_fill(card->random_b, length);
    if(number == KEY_ORIGINALITY) {
        // Without the key, nobody can tell a random challenge from an encrypted one.
        memcpy(message + 1, card->random_b, length);
    } else if(drawn) {
        drawn = dfc_cipher_cbc(
            login_cipher(card),
            true,
            card->keys[number],
            DFC_MFU_KEY_LENGTH,
            card->iv,
            card->random_b,
            message + 1,
            length);
    }
    if(!drawn) {
        drop(card, reply);
        return;
    }
    card->phase = DfcMfuPhaseLogin;
    card->login_key = number;
    dfc_type_a_reply(reply, message, 1 + length, true);
}

// Judges the reader's token and, when it is right, opens the session.
static bool accept_token(DfcMfu* card, const uint8_t* token, uint8_t* message) {
    if(card->login_key == KEY_ORIGINALITY) return false;
    const uint8_t* key = card->keys[card->login_key];
    size_t length = challenge_length(card);
    uint8_t clear[2 * sizeof(card->random_b)];
    next_message(card);
    bool accepted = dfc_challenge_open_token(
                        login_cipher(card),
                        key,
                        DFC_MFU_KEY_LENGTH,
                        card->iv,
                        card->random_b,
                        length,
                        token,
                        clear) == DfcChallengeAccepted;
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    if(is_aes(card)) {
        uint16_t* failures = &record_of(card)->failed_logins[card->login_key];
        if(accepted)
            *failures = *failures > AES_FAILURE_STEP ? *failures - AES_FAILURE_STEP : 0;
        else if(failure_limit(card) != 0)
            count_failure(failures);
        card->messaging = accepted && card->messaging_enabled;
        if(card->messaging)
            accepted = dfc_aes_session_key(
                key, DFC_MFU_MAC_KEY_LABEL, clear, card->random_b, card->mac_key);
    }
#endif
    next_message(card);
    if(accepted)
        accepted = dfc_challenge_seal_answer(
            login_cipher(card), key, DFC_MFU_KEY_LENGTH, card->iv, clear, length, message);
    dfc_secure_wipe(clear, sizeof(clear));
    return accepted;
}

static void finish_login(DfcMfu* card, const uint8_t* token, DfcTypeAFrame* reply) {
    uint8_t message[1 + sizeof(card->random_b)] = {0};
    if(!accept_token(card, token, message + 1)) {
        refuse(card, NAK_ARGUMENT, reply);
        return;
    }
    card->phase = DfcMfuPhaseCommand;
    card->access = card->login_key == 0 ? DfcMfuAccessFull : DfcMfuAccessIdentity;
    dfc_type_a_reply(reply, message, 1 + challenge_length(card), true);
}
#endif

typedef struct {
    uint8_t opcode;
    uint8_t length; // Opcode included, MAC and CRC not
    uint8_t cards;
    void (*run)(DfcMfu* card, const uint8_t* command, DfcTypeAFrame* reply);
} Command;

static const Command commands[] = {
    {DFC_MF_READ, 2, ON_ORIGINAL | ON_C | ON_EV1 | ON_AES, read_pages},
    {0xA2, 6, ON_ORIGINAL | ON_C | ON_EV1 | ON_AES, write_page},
    {0xA0, 2, ON_ORIGINAL | ON_C | ON_EV1, begin_compatible_write},
#if HAS_LOGIN
    {DFC_MFU_AUTHENTICATE, 2, ON_C | ON_AES, begin_login},
#endif
#if HAS_RECORD
    {0x3A, 3, ON_EV1 | ON_AES, fast_read},
    {0x60, 1, ON_EV1 | ON_AES, get_version},
    {DFC_MFU_READ_SIGNATURE, 2, ON_EV1 | ON_AES, read_signature},
    {0x39, 2, ON_EV1 | ON_AES, read_counter},
    {0xA5, 6, ON_EV1 | ON_AES, increment_counter},
    {0x4B, 21, ON_EV1 | ON_AES, select_virtual_card},
#endif
#if DFC_ENABLE_MIFARE_ULTRALIGHT_EV1
    {0x3E, 2, ON_EV1, check_tearing},
    {0x1B, 5, ON_EV1, check_password},
#endif
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    {0xA9, 6, ON_AES, write_signature},
    {0xAC, 2, ON_AES, lock_signature},
#endif
};

static const Command* find_command(const DfcMfu* card, const uint8_t* data, size_t octets) {
    if(octets == 0) return NULL;
    uint8_t opcode = data[0];
    // Ultralight C knows AUTHENTICATE by both its octets, and only until a login
    // has begun.
    if(is_c(card) && opcode == DFC_MFU_AUTHENTICATE &&
       (card->phase == DfcMfuPhaseLogin || card->access != DfcMfuAccessNone ||
        (octets > 1 && data[1] != 0)))
        return NULL;
    for(size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        if(commands[i].opcode == opcode && (commands[i].cards & (1 << card->config.type)))
            return &commands[i];
    }
    return NULL;
}

// --------------------------------------------------------------- exchange ---

typedef enum {
    FrameIntact,
    FrameDamaged, // The right length, with a bad CRC or parity
    FrameMisshapen,
} FrameCheck;

// `length` counts what should come before the CRC.
static FrameCheck check_frame(const DfcTypeAFrame* request, size_t length) {
    if(dfc_type_a_octets(request) != length + 2) return FrameMisshapen;
    return dfc_type_a_parity_ok(request) && dfc_type_a_crc_ok(request->data, length + 2) ?
               FrameIntact :
               FrameDamaged;
}

// Whether the frame may go ahead. Otherwise the card has already answered.
static bool admit(DfcMfu* card, FrameCheck check, DfcTypeAFrame* reply) {
    if(check == FrameIntact) return true;
    if(check == FrameDamaged)
        refuse(card, NAK_DAMAGED, reply);
    else
        drop(card, reply);
    return false;
}

#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
static bool verify_message(DfcMfu* card, const uint8_t* command, size_t length) {
    uint8_t expected[DFC_WIRE_MAC_LENGTH];
    if(card->message_counter == UINT16_MAX ||
       !dfc_aes_counter_mac(card->mac_key, card->message_counter, command, length, expected) ||
       !dfc_ct_equal(expected, command + length, sizeof(expected)))
        return false;
    card->message_counter++;
    return true;
}
#endif

// A command the card does not have. NXP's Ultralight C refuses it whatever its
// length, down to a bare CRC. The other types stay silent.
static void reject_unknown(DfcMfu* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    size_t octets = dfc_type_a_octets(request);
    bool intact = octets >= 2 && check_frame(request, octets - 2) == FrameIntact;
    // HLTA is a command all the same, so only its right length is looked into. NXP's
    // AES card refuses it as well.
    bool halt = octets >= 2 && request->data[0] == DFC_MF_HALT;
    bool refused = halt ? octets == 4 && (is_c(card) || is_aes(card)) : octets >= 2 && is_c(card);
    if((refused && !COPIES(card, ignores_unknown_commands)) ||
       (intact && request->data[0] == DFC_MFU_READ_SIGNATURE &&
        COPIES(card, refuses_read_signature)))
        refuse(card, intact ? NAK_ARGUMENT : NAK_DAMAGED, reply);
    else
        drop(card, reply);
}

static void run_command(DfcMfu* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    size_t octets = dfc_type_a_octets(request);
    const Command* command = find_command(card, request->data, octets);
    if(!command) {
        reject_unknown(card, request, reply);
        return;
    }
    size_t length = command->length;
    // The original card overlooks an octet too many in READ.
    if(card->config.type == DfcMfuOriginal && command->opcode == DFC_MF_READ && octets == 5)
        length++;
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    // A login always travels plain, even to replace a protected session.
    bool protected = card->messaging && command->opcode != DFC_MFU_AUTHENTICATE;
    if(!admit(card, check_frame(request, length + (protected ? DFC_WIRE_MAC_LENGTH : 0)), reply))
        return;
    if(protected && !verify_message(card, request->data, length)) {
        refuse(card, NAK_ARGUMENT, reply);
        return;
    }
#else
    if(!admit(card, check_frame(request, length), reply)) return;
#endif
    command->run(card, request->data, reply);
}

#if HAS_LOGIN
// The frame after a login has begun.
static void continue_login(DfcMfu* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    size_t octets = dfc_type_a_octets(request);
    if(!is_c(card) || (octets && request->data[0] == DFC_MFU_CONTINUE)) {
        if(!admit(card, check_frame(request, 1 + 2 * challenge_length(card)), reply)) return;
        if(request->data[0] == DFC_MFU_CONTINUE)
            finish_login(card, request->data + 1, reply);
        else
            drop(card, reply);
        return;
    }
    // Ultralight C tells its other commands apart here, HLTA included, but does
    // not run them.
    const Command* command = find_command(card, request->data, octets);
    if(command) {
        if(admit(card, check_frame(request, command->length), reply)) drop(card, reply);
    } else if(dfc_type_a_is_halt(request->data, octets)) {
        drop(card, reply);
    } else {
        reject_unknown(card, request, reply);
    }
}
#endif

// READ of page 0 selects a card part-way through anticollision. An Ultralight C does
// not look at the CRC then. An AES card takes sixteen pages, and wraps at their end.
static size_t early_read_end(const DfcMfu* card) {
    size_t end = read_end(card);
    return is_aes(card) && end > EARLY_PAGES_AES ? EARLY_PAGES_AES : end;
}

static bool is_early_read(const DfcMfu* card, const DfcTypeAFrame* request) {
    if(dfc_type_a_octets(request) != 4 || request->data[0] != DFC_MF_READ) return false;
    if(is_aes(card) ? request->data[1] >= early_read_end(card) : request->data[1] != 0)
        return false;
    return is_c(card) ? dfc_type_a_parity_ok_up_to(request, 2) :
                        check_frame(request, 2) == FrameIntact;
}

// The identity in use, or NULL when a random one could not be drawn.
static const DfcTypeAIdentity* current_identity(DfcMfu* card) {
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    if(card->random_id_enabled) {
        if(!card->random_id_drawn) {
            card->random_id = (DfcTypeAIdentity){
                .uid = {0x08}, .uid_length = 4, .atqa = {0x04}, .sak = card->config.identity.sak};
            if(!dfc_random_fill(card->random_id.uid + 1, 3)) return NULL;
            card->random_id_drawn = true;
        }
        return &card->random_id;
    }
#endif
    return &card->config.identity;
}

void dfc_mfu_exchange(DfcMfu* card, const DfcTypeAFrame* request, DfcTypeAFrame* reply) {
    dfc_random_operation_begin();
    const DfcTypeAIdentity* identity = current_identity(card);
    if(!identity) {
        drop(card, reply);
        return;
    }
    DfcTypeASelection* selection = &card->selection;
    if((selection->state == DfcTypeALevel1 || selection->state == DfcTypeALevel2) &&
       is_early_read(card, request)) {
        selection->state = DfcTypeASelected;
        read_until(card, request->data[1], early_read_end(card), reply);
        return;
    }
    bool waiting = selection->state == DfcTypeAUnselected;
    if(dfc_type_a_receive(selection, identity, request, reply) != DfcTypeACommand) {
        if(selection->state != DfcTypeASelected) forget_session(card);
        // Ultralight C takes up written settings when it is woken.
        if(waiting && selection->state != DfcTypeAUnselected && is_c(card)) power_up(card);
        return;
    }
    if(card->phase == DfcMfuPhaseWrite) {
        if(admit(card, check_frame(request, 16), reply))
            finish_compatible_write(card, request->data, reply);
        return;
    }
#if HAS_LOGIN
    if(card->phase == DfcMfuPhaseLogin) {
        continue_login(card, request, reply);
        return;
    }
#endif
    // Only the AES card is known to look at the parity of HLTA.
    if(dfc_type_a_is_halt(request->data, dfc_type_a_octets(request)) &&
       (!is_aes(card) || dfc_type_a_parity_ok(request))) {
        forget_session(card);
        dfc_type_a_halt(selection);
        return;
    }
    run_command(card, request, reply);
}

void dfc_mfu_field_off(DfcMfu* card) {
    forget_session(card);
    dfc_type_a_reset(&card->selection);
    power_up(card);
}

static bool pages_suit(DfcMfuType type, size_t count) {
    switch(type) {
#if DFC_ENABLE_MIFARE_ULTRALIGHT
    case DfcMfuOriginal:
        return count == DFC_MFU_PAGES_ORIGINAL;
#endif
#if DFC_ENABLE_MIFARE_ULTRALIGHT_C
    case DfcMfuC:
        return count == DFC_MFU_PAGES_C;
#endif
#if DFC_ENABLE_MIFARE_ULTRALIGHT_EV1
    case DfcMfuEv1:
        return count == DFC_MFU_PAGES_EV1_SMALL || count == DFC_MFU_PAGES_EV1_LARGE;
#endif
#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
    case DfcMfuAes:
        return count == DFC_MFU_PAGES_AES;
#endif
    default:
        return false;
    }
}

bool dfc_mfu_init(DfcMfu* card, const DfcMfuConfig* config) {
    if(!card || !config || !config->memory || config->identity.uid_length != 7 ||
       !pages_suit(config->type, config->page_count))
        return false;
    if((config->type == DfcMfuEv1 || config->type == DfcMfuAes) && !config->record) return false;
    const DfcMfuBehavior* behavior = &config->behavior;
    if(!DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES &&
       (behavior->ignores_unknown_commands || behavior->refuses_failed_login ||
        behavior->refuses_read_signature || behavior->full_counter_takes_zero))
        return false;
    memset(card, 0, sizeof(*card));
    card->config = *config;
    power_up(card);
    return true;
}

#endif // DFC_ENABLE_ULTRALIGHT_FAMILY
