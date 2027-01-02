// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
//
// Limits of the two layers below a card's own commands, at their exact edges.

#include "munit/munit.h"

#include "dfc_iso_dep_card.h"
#include "dfc_type_a.h"

#include <string.h>

static MunitResult test_uid_lengths(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    munit_assert_false(dfc_type_a_identity_valid(NULL));
    for(unsigned length = 0; length <= UINT8_MAX; length++) {
        const DfcTypeAIdentity identity = {.uid_length = (uint8_t)length};
        munit_assert_int(
            dfc_type_a_identity_valid(&identity), ==, length == 4 || length == 7 || length == 10);
    }
    return MUNIT_OK;
}

static MunitResult test_reply_capacity(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const uint8_t octets[DFC_TYPE_A_FRAME_MAX + 1] = {0x30};
    struct {
        DfcTypeAFrame frame;
        uint8_t guard[8];
    } reply;
    for(unsigned crc = 0; crc < 2; crc++) {
        size_t most = DFC_TYPE_A_FRAME_MAX - 2 * crc;
        for(size_t length = most - 1; length <= DFC_TYPE_A_FRAME_MAX + 1; length++) {
            memset(&reply, 0xC5, sizeof(reply));
            dfc_type_a_reply(&reply.frame, octets, length, crc);
            munit_assert_size(reply.frame.bits, ==, length <= most ? 8 * (length + 2 * crc) : 0);
            for(size_t i = 0; i < sizeof(reply.guard); i++)
                munit_assert_uint8(reply.guard[i], ==, 0xC5);
        }
    }
    return MUNIT_OK;
}

// The smaller of what both sides take, and never more than the card's own buffer.
static MunitResult test_iso_dep_frame_size(const MunitParameter params[], void* data) {
    (void)params;
    (void)data;
    static const uint16_t sizes[] = {16, 24, 32, 40, 48, 64, 96, 128, 256};
    static DfcIsoDepCard link;
    for(uint8_t reader = 0; reader < 9; reader++) {
        for(uint8_t card = 0; card < 9; card++) {
            const uint8_t ats[] = {2, card};
            uint8_t output[DFC_ISO_DEP_CARD_FRAME_MAX + 8];
            memset(output, 0xC5, sizeof(output));
            dfc_iso_dep_card_activate(&link, (uint8_t)(reader << 4), ats);
            size_t frame = sizes[reader < card ? reader : card];
            // The CRC goes on after this layer, which leaves one octet of header.
            size_t room = frame - 3;
            if(room > DFC_ISO_DEP_CARD_FRAME_MAX - 1) room = DFC_ISO_DEP_CARD_FRAME_MAX - 1;
            munit_assert_size(link.max_inf, ==, room);
            size_t sent = dfc_iso_dep_card_answer(&link, 200, output);
            munit_assert_size(sent, ==, room + 1);
            for(size_t i = DFC_ISO_DEP_CARD_FRAME_MAX; i < sizeof(output); i++)
                munit_assert_uint8(output[i], ==, 0xC5);
        }
    }
    return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/uid-lengths", test_uid_lengths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/reply-capacity", test_reply_capacity, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/iso-dep-frame-size", test_iso_dep_frame_size, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
};

static const MunitSuite suite = {"/type-a", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[]) {
    return munit_suite_main(&suite, NULL, argc, argv);
}
